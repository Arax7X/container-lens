#!/usr/bin/env python3
import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import quote


def finding(severity: str, path: str, evidence: str, recommendation: str) -> dict:
    return {
        "severity": severity,
        "path": path,
        "evidence": evidence,
        "recommendation": recommendation,
    }


SHELL = r"(?:\S*/)?(?:ba|z|da)?sh\b"
DOWNLOAD_AND_RUN = re.compile(
    # curl ... | sh, also through sudo with options such as "sudo -E" or "sudo -u root", or through env
    r"\b(?:curl|wget)\b.*(?<!\|)\|(?!\|)\s*(?:sudo\s+(?:(?:-[ug]\s+\S+|-\S+)\s+)*)?"
    r"(?:(?:/usr/bin/)?env\s+(?:(?:-\S+|\w+=\S*)\s+)*)?" + SHELL +
    # bash <(curl ...)
    r"|(?<![\w.-])(?:ba|z|da)?sh\b\s+<\(\s*(?:curl|wget)\b"
    # sh -c "$(curl ...)"
    r"""|(?<![\w.-])(?:ba|z|da)?sh\b\s+-[a-z]*c\s+["']?(?:\$\(|`)\s*(?:curl|wget)\b"""
    # curl ... | python3 - runs the download too; "| python3 -c ..." or "| python3 x.py" only reads it.
    r"|\b(?:curl|wget)\b.*(?<!\|)\|(?!\|)\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?(?:python[0-9.]*|perl|ruby|node)"
    r"""(?:\s+-(?=\s|$|["'])|(?=["'])|\s*(?=$|[;&|)]))""",
    re.I,
)

# scheme://user:password@host, as in postgres://app:pw@db/app
URL_PASSWORD = re.compile(r"""(?<=[a-zA-Z0-9+.-])://[^/\s:@"']*:([^/\s@"']+)@([^/\s:"'?;|&]*)""")


def has_url_password(text):
    """A real password in an address: not a variable, a stand-in or one for a database on this machine."""
    return any(not password.startswith(("$", "<", "{", "%s", "*"))
               and host.lower() not in {"localhost", "127.0.0.1"}
               for password, host in URL_PASSWORD.findall(text))


def instructions(lines):
    """Yield (line_number, text), joining lines that end with a backslash.

    Lines of a heredoc that RUN executes are yielded as RUN instructions of their own.
    """
    start, parts = 0, []
    heredoc, runs = "", False
    # The same joining for the commands inside a heredoc.
    inner_start, inner = 0, []
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if heredoc:
            closed = stripped == heredoc
            if closed:
                heredoc = ""
            elif runs and stripped and not stripped.startswith("#"):
                inner_start = inner_start or number
                inner.append(stripped.removesuffix("\\").strip())
            if inner and (closed or not stripped.endswith("\\")):
                yield inner_start, "RUN " + " ".join(inner)
                inner_start, inner = 0, []
            continue
        if not stripped or stripped.startswith("#"):
            continue
        start = start or number
        if stripped.endswith("\\"):
            parts.append(stripped[:-1].strip())
            continue
        text = " ".join([*parts, stripped])
        opened = re.search(r"\s<<-?([\"']?)([A-Za-z_]\w*)\1(?=\s|$)", text)
        if opened and text.split()[0].upper() in {"RUN", "COPY", "ADD"}:
            heredoc = opened.group(2)
            # "RUN <<EOF" and "RUN bash <<EOF" run the lines; "cat <<EOF > file" writes them.
            runs = bool(re.match(r"(?i)RUN\s+(?:--\S+\s+)*(?:(?:/bin/)?(?:ba|da|z)?sh\s+)?<<", text))
        yield start, text
        start, parts = 0, []
    # A heredoc that is never closed still has its last command.
    if inner:
        yield inner_start, "RUN " + " ".join(inner)
    if parts:
        yield start, " ".join(parts)


# Files that nearly always hold a password, token or private key.
CREDENTIAL_FILES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "privkey.pem", "key.pem",
                    # Other *.key files are often public signing keys, so only these names count.
                    "server.key", "private.key", "tls.key", "ssl.key",
                    ".netrc", ".git-credentials", ".npmrc", ".pypirc"}
CREDENTIAL_PATHS = (".aws/credentials", ".docker/config.json", ".kube/config")


# Permissions that let every account write: 777 or 666, and symbolic ones such as a+rwX or o+w.
# 1777, as on /tmp, is not one of them.
WORLD_WRITABLE = r"(?:0?[0-7]{2}[2367]|(?:[ugo]*o[ugo]*|a)\+[rxX]*w[rwxX]*)(?=[\s;&|\"'\]]|$)"


def credential_sources(argument: str):
    """The files named by a COPY or ADD instruction that look like credentials."""
    words = [word for word in argument.split() if not word.startswith("--")]
    listed = " ".join(words)
    if listed.startswith("["):
        try:
            words = [str(word) for word in json.loads(listed)]
        except ValueError:
            return
    # The last word is where the files go.
    for word in words[:-1]:
        source = word.strip("\"'").rstrip("/")
        name = source.rsplit("/", 1)[-1]
        env_file = ((name == ".env" or name.startswith(".env."))
                    and name.rsplit(".", 1)[-1] not in {"example", "sample", "template", "dist", "defaults"})
        if (env_file or name in CREDENTIAL_FILES or name == ".ssh"
                or f"/{source}".endswith(tuple(f"/{path}" for path in CREDENTIAL_PATHS))):
            yield source


def audit_dockerfile(path: Path) -> dict:
    text = sys.stdin.read() if str(path) == "-" else path.read_text(encoding="utf-8", errors="replace")
    # Some Windows editors start a file with a byte order mark, which would hide the first line.
    text = text.removeprefix("\ufeff")
    lines = text.splitlines()
    findings = []
    user_declared = False
    healthcheck_declared = False

    stages = {"scratch"}
    root_at = ""
    # What a later "FROM <stage>" inherits: USER and HEALTHCHECK.
    inherited, stage = {}, None

    for line_number, line in instructions(lines):
        location = f"{path}:{line_number}"
        words = line.split(None, 1)
        instruction = words[0].upper()
        argument = words[1] if len(words) > 1 else ""
        # ONBUILD keeps a step for images built on this one. What it does is judged the same,
        # but its USER or HEALTHCHECK says nothing about this image.
        onbuild = False
        if instruction == "ONBUILD":
            words = argument.split(None, 1)
            if words and words[0].upper() in {"RUN", "COPY", "ADD", "ENV", "ARG"}:
                onbuild = True
                instruction = words[0].upper()
                argument = words[1] if len(words) > 1 else ""

        if instruction in {"ENV", "ARG", "RUN", "ADD"} and has_url_password(argument):
            findings.append(finding(
                "high",
                location,
                f"{instruction} has a password written inside a URL",
                "It stays in the image; pass the address at run time or use a build secret mount.",
            ))
        if instruction == "RUN" and re.fullmatch(r"\s*(?:apt-get|apt)(?:\s+-\S+)*\s+update(?:\s+-\S+)*\s*", argument):
            findings.append(finding(
                "low",
                location,
                "Package list is updated in its own layer",
                "Join it with the install in one RUN, or a cached old list gets used.",
            ))
        if instruction == "MAINTAINER":
            findings.append(finding(
                "low",
                location,
                "MAINTAINER is deprecated",
                "Use LABEL org.opencontainers.image.authors instead.",
            ))
        if instruction == "ADD" and not argument.lstrip().startswith("["):
            sources = [word for word in argument.split() if not word.startswith("--")][:-1]
            # Unpacking an archive and fetching an address are the things only ADD does.
            if sources and not any(re.search(r"://|^git@|\.(tar(\.\w+)?|tgz|tbz2?|txz)$|\$", s) for s in sources):
                findings.append(finding(
                    "low",
                    location,
                    "ADD is used to copy local files",
                    "Use COPY, which does only what it says.",
                ))
        if instruction == "FROM":
            parts = [word for word in argument.split() if not word.startswith("--")]
            if not parts:
                continue
            if stage:
                inherited[stage] = (user_declared, root_at, healthcheck_declared)
            # Only the last stage becomes the image.
            image = parts[0]
            # Images tagged "nonroot", such as distroless ones, already set a user.
            user_declared, root_at, healthcheck_declared = inherited.get(
                image.lower(), ("nonroot" in image.split("@")[0].rsplit("/", 1)[-1].partition(":")[2],
                                "", False))
            stage = parts[2].lower() if len(parts) >= 3 and parts[1].upper() == "AS" else None
            earlier_stage = image.lower() in stages
            if len(parts) >= 3 and parts[1].upper() == "AS":
                stages.add(parts[2].lower())
            # A colon before the last slash is a registry port, not a tag.
            name = image.rsplit("/", 1)[-1]
            if not earlier_stage and "$" not in image and (image.endswith(":latest") or ("@" not in image and ":" not in name)):
                findings.append(finding(
                    "medium",
                    location,
                    f"Unpinned base image: {image}",
                    "Pin the base image by an immutable digest or supported release tag.",
                ))
        elif instruction == "EXPOSE" and any(port.split("/")[0] == "22" for port in argument.split()):
            findings.append(finding(
                "medium",
                location,
                "EXPOSE opens the SSH port",
                "Use docker exec to get a shell instead of running SSH in the container.",
            ))
        elif instruction == "USER":
            user_declared = True
            user = argument.strip()
            root_at = location if user.split(":")[0].lower() in {"root", "0"} else ""
        elif instruction in {"ENV", "ARG"}:
            if instruction == "ENV" and re.search(
                    r"\b(?:NODE_TLS_REJECT_UNAUTHORIZED[= ][\"']?0|PYTHONHTTPSVERIFY[= ][\"']?0"
                    r"|GIT_SSL_NO_VERIFY[= ][\"']?(?:1|true))\b", argument, re.I):
                findings.append(finding(
                    "high",
                    location,
                    "ENV turns off certificate checking",
                    "Fix the CA certificates; this setting stays on when the container runs.",
                ))
            pairs = re.findall(r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)=([^\s]+)", argument)
            # The older "ENV NAME value" form has no equals sign.
            older = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s+(\S.*)", argument)
            if instruction == "ENV" and older:
                pairs = [older.groups()]
            for name, value in pairs:
                words = name.upper().split("_")
                secret = ({"PASSWORD", "PASSWD", "SECRET", "TOKEN", "APIKEY"} & set(words)
                          # API_KEY and friends; a value that is a path names a key file.
                          or (words[-2:] in (["API", "KEY"], ["ACCESS", "KEY"], ["PRIVATE", "KEY"])
                              and not value.lstrip("\"'").startswith("/")))
                # An empty value holds nothing, and "yes" or "false" is only a switch.
                switch = value.strip("\"'").lower() in {"", "true", "false", "yes", "no", "on", "off", "0", "1"}
                if secret and not switch and words[-1] not in {"FILE", "PATH", "NAME", "URL", "TTL", "EXPIRY", "EXPIRATION", "TIMEOUT", "LENGTH", "POLICY", "ENDPOINT", "DIR", "TYPE", "HEADER", "ENABLED"} and not value.startswith(("$", '"$')) \
                        and not re.match(r"[\"']?/(var|run|etc|mnt|opt|srv|usr|secrets|vault|app|tmp|home)/", value):
                    findings.append(finding(
                        "high",
                        location,
                        f"{instruction} stores {name} in the image",
                        "Pass it at run time or use a build secret mount.",
                    ))
        elif instruction in {"COPY", "ADD"}:
            if re.search(r"(?:^|\s)--chmod=" + WORLD_WRITABLE, argument):
                findings.append(finding(
                    "medium",
                    location,
                    f"{instruction} makes files writable by everyone",
                    "Give ownership to the runtime user instead.",
                ))
            for source in credential_sources(argument):
                findings.append(finding(
                    "high",
                    location,
                    f"{instruction} puts {source} into the image",
                    "Use a build secret mount, and list the file in .dockerignore.",
                ))
            # The list form, COPY [".", "/app"], means the same as COPY . /app.
            parts = [part.strip('[],"') for part in argument.split()]
            sources = [part for part in parts if not part.startswith("--")][:-1]
            # With ONBUILD the folder, and its .dockerignore, belong to the later build.
            if (str(path) != "-" and not onbuild and not any(part.startswith("--from=") for part in parts)
                    and any(source in (".", "./") for source in sources)
                    and not (path.parent / ".dockerignore").is_file()
                    and not Path(f"{path}.dockerignore").is_file()):
                findings.append(finding(
                    "low",
                    location,
                    f"{instruction} takes the whole folder and there is no .dockerignore",
                    "Add a .dockerignore so that .git, .env and local files stay out of the image.",
                ))
            # With --checksum, Docker refuses a download that does not match.
            # A repository pinned to a full commit cannot change either.
            fetched = [word for word in argument.split()
                       if re.match(r"(?i)https?://", word) and not re.search(r"\.git#[0-9a-f]{40}(?::|$)", word)]
            if instruction == "ADD" and fetched and "--checksum=" not in argument:
                findings.append(finding(
                    "medium",
                    location,
                    "ADD copies a remote URL",
                    "Download artifacts outside the build, verify checksums, and copy local files.",
                ))
        elif instruction == "RUN":
            if DOWNLOAD_AND_RUN.search(argument):
                findings.append(finding(
                    "high",
                    location,
                    "RUN downloads and pipes content to a shell",
                    "Verify downloaded content, use pinned artifacts, and avoid executing remote scripts.",
                ))
            if re.search(r"--no-check-certificate|\bcurl\b[^|;&]*\s(?:-[a-zA-Z]*k[a-zA-Z]*|--insecure)\b", argument):
                findings.append(finding(
                    "high",
                    location,
                    "RUN downloads without checking the certificate",
                    "Fix the CA certificates instead of turning the check off.",
                ))
            if re.search(r"\bchmod\b[^|;&]*\s[\"']?" + WORLD_WRITABLE, argument):
                findings.append(finding(
                    "medium",
                    location,
                    "RUN makes files writable by everyone",
                    "Give ownership to the runtime user instead.",
                ))
            if re.search(r"\bpip[0-9.]*\s[^|;&]*--trusted-host\b", argument):
                findings.append(finding(
                    "medium",
                    location,
                    "pip skips certificate checks for a trusted host",
                    "Use a package index with a valid certificate and drop --trusted-host.",
                ))
            if re.search(r"--allow-unauthenticated\b|--allow-untrusted\b|--no-?gpg-?check\b|--skippgpcheck\b|\[trusted=yes\]|AllowUnauthenticated[= ]+[\"']?(?:true|1)", argument):
                findings.append(finding(
                    "high",
                    location,
                    "RUN installs packages without checking their signature",
                    "Keep signature checks on and add the signing key of the repository.",
                ))
            if re.search(r"\|\s*(?:sudo\s+)?(?:/usr/s?bin/)?chpasswd\b|\bpasswd\b[^|;&]*--stdin", argument) and re.search(r"(?:echo|printf)\s+[^|]*:[^|$]+\|\s*(?:sudo\s+)?(?:/usr/s?bin/)?chpasswd|(?:echo|printf)\s+[^|$]+\|\s*passwd", argument):
                findings.append(finding(
                    "high",
                    location,
                    "RUN sets an account password that is written in the file",
                    "Do not give accounts a password in the image; run as a user without one.",
                ))
            # echo "//registry.npmjs.org/:_authToken=..." > .npmrc keeps the token in the layer.
            token = re.search(r"_(?:authToken|auth|password)\s*=\s*[\"']?(?![$\"'\s<])[^\s\"';&|]+", argument)
            if token or re.search(r"\bnpm\s+(?:config\s+)?set\s+\S*_(?:authToken|auth|password)[= ]+[\"']?(?![$\"'\s<])\S", argument):
                findings.append(finding(
                    "high",
                    location,
                    "RUN writes an npm token that is in the file",
                    "It stays in the image; mount the .npmrc as a build secret.",
                ))
            if re.search(r"\bstrict-ssl[= ]+false\b|\bhttp\.sslVerify[= ]+false\b|\bsslverify\s*=\s*(?:false|0)\b", argument, re.I):
                findings.append(finding(
                    "high",
                    location,
                    "RUN turns off certificate checking in a tool setting",
                    "Fix the CA certificates; the setting stays in the image.",
                ))
            # Judge each apt-get command of a chain on its own.
            installs = [c for c in re.split(r"&&|\|\||;|\|", argument)
                        if re.search(r"\bapt(?:-get)?\s+(?:-\S+\s+)*install\b", c)]
            if (any("--no-install-recommends" not in command for command in installs)
                    and not re.search(r"Install-Recommends\s*[= ]\s*[\"']?(?:false|0|no)\b", argument, re.I)):
                findings.append(finding(
                    "low",
                    location,
                    "apt-get installs recommended packages too",
                    "Add --no-install-recommends for a smaller image.",
                ))
            if re.search(r"\bchmod\b[^|;&]*\s(?:[ug]*\+[rwx]*s[rwx]*\b|0?[2467][0-7]{3}\b)", argument):
                findings.append(finding(
                    "high",
                    location,
                    "RUN sets the setuid or setgid bit",
                    "Do not ship programs that run as another user; drop the bit.",
                ))
            if re.search(r"\bgit\s+(?:-\S+\s+)*clone\b[^|;&]*\s(?:http|git)://", argument):
                findings.append(finding(
                    "medium",
                    location,
                    "RUN fetches a repository without encryption",
                    "Clone over https or ssh, so the code cannot be changed on the way.",
                ))
            if re.search(r"\b(?:pip[0-9.]*|npm|yarn|pnpm)\s[^|;&]*(?:--(?:extra-)?index-url|\s-i|--registry)[= ]+[\"\']?http://(?!localhost|127\.0\.0\.1)", argument):
                findings.append(finding(
                    "medium",
                    location,
                    "RUN installs packages from an unencrypted index",
                    "Use an https package index.",
                ))
            if re.search(r"\bcurl\b[^|;&]*\s(?:-u|--user)[ =]+[\"\']?[^\s:\"\'$]+:(?!\$)[^\s\"\']+|\bwget\b[^|;&]*\s--(?:http-|ftp-)?password[= ](?![\"\']?\$)\S+", argument):
                findings.append(finding(
                    "high",
                    location,
                    "RUN passes a password on the command line",
                    "It stays in the image history; use a build secret mount.",
                ))
            if re.search(r"\bNOPASSWD\b[^;&]*?(?:>|\btee\s+(?:-a\s+)?)\s*/etc/sudoers|\bsed\s+-i[^|;&]*NOPASSWD[^|;&]*/etc/sudoers", argument):
                findings.append(finding(
                    "high",
                    location,
                    "RUN lets an account use sudo without a password",
                    "Remove the NOPASSWD rule; run the task at build time as root instead.",
                ))
            if re.search(r"(?:^|[|;&]\s*)ssh-keygen\s+(?!-A\b)[^|;&]*-[tbfN]\b", argument):
                findings.append(finding(
                    "high",
                    location,
                    "RUN creates an SSH private key inside the image",
                    "Everyone with the image gets the key; create it when the container starts.",
                ))
            if re.search(r"(?i)\bStrictHostKeyChecking[ =]+no\b", argument):
                findings.append(finding(
                    "high",
                    location,
                    "RUN turns off SSH host key checking",
                    "Add the server's key to known_hosts instead.",
                ))
            if re.search(r"\bGIT_SSL_NO_VERIFY=[\"\']?(?:1|true|yes)\b", argument):
                findings.append(finding(
                    "high",
                    location,
                    "RUN sets GIT_SSL_NO_VERIFY",
                    "Fix the CA certificates instead of skipping the check.",
                ))
            # Installing the sudo package is not the same as running it.
            if re.search(r"(?:^|&&|\|\||[;|(])\s*(?:--\S+\s+)*sudo(?=\s)", argument):
                findings.append(finding(
                    "medium",
                    location,
                    "RUN uses sudo",
                    "Remove sudo from container builds and use the correct build stage user.",
                ))
        elif instruction == "HEALTHCHECK":
            healthcheck_declared = argument.strip().upper() != "NONE"

    if root_at:
        findings.append(finding(
            "high",
            root_at,
            "Container declares root user",
            "Run as a dedicated non-root UID and define a writable data volume explicitly.",
        ))
    if not user_declared:
        findings.append(finding(
            "low",
            str(path),
            "No USER instruction declared",
            "Declare an explicit non-root runtime user.",
        ))
    if not healthcheck_declared:
        findings.append(finding(
            "low",
            str(path),
            "No HEALTHCHECK instruction declared",
            "Add an application-level healthcheck for orchestration and monitoring.",
        ))

    score = 100
    score -= sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in findings)
    score = max(score, 0)
    return {"file": str(path), "score": score, "findings": findings}


def is_build_file(name):
    """Dockerfile, Dockerfile.prod or api.Dockerfile, but not Dockerfile.dockerignore."""
    parts = name.lower().split(".")
    kinds = {"dockerfile", "containerfile"}
    return parts[-1] != "dockerignore" and (parts[0] in kinds or parts[-1] in kinds)


def expand(names):
    """Files as given, and every matching file inside any folder."""
    found = []
    for name in names:
        path = Path(name)
        if not path.is_dir():
            found.append(name)
            continue
        inside = sorted(str(p) for p in path.rglob("*")
                        if p.is_file() and is_build_file(p.name))
        if not inside:
            raise ValueError(f"no Dockerfiles in {name}")
        found += inside
    return found


def rows(reports):
    """(file, line or None, place, finding) for each finding."""
    for report in reports:
        for item in report["findings"]:
            line = item["path"].removeprefix(report["file"]).removeprefix(":")
            yield report["file"], int(line) if line.isdigit() else None, item["path"], item


def markdown(found):
    cell = lambda text: str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    table = [f"| {item['severity']} | {cell(place)} | {cell(item['evidence'])} | {cell(item['recommendation'])} |"
             for _, _, place, item in found]
    if not table:
        return "No risky patterns found."
    return "\n".join(["| Severity | Where | Finding | What to do |", "|---|---|---|---|", *table])


def annotations(found):
    """GitHub Actions workflow commands, so findings show up on the pull request."""
    def escape(text, extra=""):
        for char in "%\r\n" + extra:
            text = text.replace(char, f"%{ord(char):02X}")
        return text

    for file, line, place, item in found:
        where = "file=" + escape(file, ":,") + (f",line={line}" if line else "")
        level = {"high": "error", "medium": "warning"}.get(item["severity"], "notice")
        yield f"::{level} {where}::{escape(place + ': ' + item['evidence'])}"


def sarif(found):
    """SARIF 2.1.0, which GitHub code scanning and most security dashboards read."""
    rules, results = {}, []
    for file, line, place, item in found:
        # The advice is the same for every hit of one check, so it names the rule.
        rule = re.sub(r"[^a-z0-9]+", "-", item["recommendation"].lower()).strip("-")[:60]
        rules[rule] = {"id": rule, "shortDescription": {"text": item["recommendation"]}}
        location = {"artifactLocation": {"uri": quote("stdin" if file == "-" else Path(file).as_posix())}}
        location["region"] = {"startLine": line or 1}
        results.append({
            "ruleId": rule,
            "level": {"high": "error", "medium": "warning"}.get(item["severity"], "note"),
            "message": {"text": f"{place}: {item['evidence']}"},
            "locations": [{"physicalLocation": location}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "container-lens", "rules": list(rules.values())}}, "results": results}],
    }


def finding_key(file, item):
    """What makes a finding the same one next week: line numbers are left out, as they move."""
    place = re.sub(r":\d+$", "", item["path"].replace("\\", "/"))
    evidence = re.sub(r" on line \d+$", "", item["evidence"])
    return (file.replace("\\", "/").removeprefix("./"), place.removeprefix("./"), evidence)


def read_baseline(path):
    try:
        entries = json.loads(Path(path).read_text(encoding="utf-8"))
        return Counter(tuple(map(str, entry)) for entry in entries)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{path} is not a baseline file: {error}") from None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Offline Dockerfile risk auditor.")
    parser.add_argument("files", nargs="+")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", dest="as_json")
    output.add_argument("--markdown", action="store_true", help="a table for pull requests and reports")
    output.add_argument("--github", action="store_true", help="GitHub Actions annotations")
    output.add_argument("--sarif", action="store_true", help="for code scanning dashboards")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="high",
                        help="lowest severity that gives exit status 1")
    parser.add_argument("--ignore", action="append", default=[], metavar="TEXT",
                        help="leave out findings whose path or evidence contains TEXT (repeatable)")
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument("--write-baseline", metavar="FILE", help="record today's findings, then exit")
    baseline.add_argument("--baseline", metavar="FILE", help="report only findings that are not in FILE")
    args = parser.parse_args(argv)

    reports = []
    try:
        for name in expand(args.files):
            reports.append(audit_dockerfile(Path(name)))
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    if args.ignore:
        ignored = 0
        for report in reports:
            kept = [f for f in report["findings"]
                    if not any(text in f"{f['path']} {f['evidence']}" for text in args.ignore if text)]
            removed = len(report["findings"]) - len(kept)
            if removed:
                ignored += removed
                report["findings"] = kept
                report["score"] = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}[f["severity"]] for f in kept))
        print(f"Ignored {ignored} finding(s)", file=sys.stderr)
    if args.write_baseline:
        keys = sorted(finding_key(report["file"], item) for report in reports for item in report["findings"])
        try:
            Path(args.write_baseline).write_text(json.dumps(keys, indent=2) + "\n", encoding="utf-8")
        except OSError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        print(f"Recorded {len(keys)} finding(s) in {args.write_baseline}", file=sys.stderr)
        return 0
    if args.baseline:
        try:
            known = read_baseline(args.baseline)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        for report in reports:
            new = []
            for item in report["findings"]:
                key = finding_key(report["file"], item)
                # Each record covers one finding, so a second identical one is still new.
                if known[key] > 0:
                    known[key] -= 1
                else:
                    new.append(item)
            report["findings"] = new
            report["score"] = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}.get(f["severity"], 0) for f in new))
    if args.as_json:
        print(json.dumps(reports, indent=2))
    elif args.sarif:
        print(json.dumps(sarif(rows(reports)), indent=2))
    elif args.github:
        for command in annotations(rows(reports)):
            print(command)
    elif args.markdown:
        print(markdown(rows(reports)))
    else:
        for report in reports:
            print(f"{report['file']}: score {report['score']}/100")
            if not report["findings"]:
                print("  No risky patterns found")
            for item in report["findings"]:
                print(f"  [{item['severity']}] {item['path']} — {item['evidence']}")
                print(f"    {item['recommendation']}")
    levels = {"high": {"high"}, "medium": {"high", "medium"},
              "low": {"high", "medium", "low"}, "never": set()}[args.fail_on]
    return 1 if any(item["severity"] in levels for item in [item for report in reports for item in report["findings"]]) else 0


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    raise SystemExit(run())
