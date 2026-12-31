import tempfile
import unittest
from pathlib import Path

import container_lens


class ContainerLensTests(unittest.TestCase):
    def test_root_and_latest_flags(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text(
                "FROM ubuntu:latest\nUSER root\nRUN curl https://example.com/setup.sh | bash\n",
                encoding="utf-8",
            )
            report = container_lens.audit_dockerfile(path)
            evidence = " ".join(item["evidence"] for item in report["findings"])
            self.assertIn("latest", evidence)
            self.assertIn("root", evidence)
            self.assertIn("pipes", evidence)

    def test_pinned_nonroot_cleaner_result(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text(
                "FROM ubuntu@sha256:abc\nUSER app\nHEALTHCHECK CMD true\n",
                encoding="utf-8",
            )
            report = container_lens.audit_dockerfile(path)
            self.assertFalse(report["findings"])


    def test_flags_stages_ports_and_continued_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text(
                "FROM --platform=linux/amd64 python:3.12 AS base\nFROM base\n"
                "FROM localhost:5000/app\nUSER\troot\n"
                "RUN echo hi \\\n  && curl https://x.test/i.sh | sh\nFROM\n",
                encoding="utf-8",
            )
            found = [f["evidence"] for f in container_lens.audit_dockerfile(path)["findings"]]
            unpinned = [e for e in found if e.startswith("Unpinned")]
            self.assertEqual(unpinned, ["Unpinned base image: localhost:5000/app"])
            self.assertIn("Container declares root user", found)
            self.assertIn("RUN downloads and pipes content to a shell", found)

    def evidence(self, dockerfile):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text(dockerfile, encoding="utf-8")
            return [item["evidence"] for item in container_lens.audit_dockerfile(path)["findings"]]

    def test_checksum_pipe_is_not_a_shell(self):
        found = self.evidence("FROM a:1\nRUN curl https://x/f | sha256sum -c\n")
        self.assertFalse([e for e in found if "shell" in e])
        found = self.evidence("FROM a:1\nRUN curl https://x/f | sudo /bin/sh\n")
        self.assertTrue([e for e in found if "shell" in e])

    def test_healthcheck_none(self):
        self.assertIn("No HEALTHCHECK instruction declared",
                      self.evidence("FROM a:1\nUSER app\nHEALTHCHECK NONE\n"))

    def test_variable_base_image(self):
        self.assertFalse([e for e in self.evidence("ARG B\nFROM ${B}\n") if "Unpinned" in e])

    def test_only_the_final_user_counts(self):
        self.assertNotIn("Container declares root user",
                         self.evidence("FROM a:1\nUSER root\nRUN x\nUSER app\n"))
        self.assertIn("Container declares root user", self.evidence("FROM a:1\nUSER root:root\n"))
        self.assertIn("No USER instruction declared",
                      self.evidence("FROM a:1 AS build\nUSER app\nFROM b:1\n"))

    def test_unreadable_file_is_not_a_finding(self):
        import contextlib, io, sys
        old = sys.argv
        sys.argv = ["container_lens", "does-not-exist"]
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(container_lens.main(), 2)
        finally:
            sys.argv = old

class BakedSecret(unittest.TestCase):
    def test_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text("FROM a:1\nENV API_TOKEN=abc123\nUSER app\n", encoding="utf-8")
            report = container_lens.audit_dockerfile(path)
            self.assertIn("stores API_TOKEN", " ".join(f["evidence"] for f in report["findings"]))

class Insecure(unittest.TestCase):
    def test_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text("FROM a:1\nRUN curl -sk https://x.test/a -o a\nUSER app\n", encoding="utf-8")
            report = container_lens.audit_dockerfile(path)
            self.assertIn("without checking", " ".join(f["evidence"] for f in report["findings"]))

class Writable(unittest.TestCase):
    def test_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text("FROM a:1\nRUN chmod -R 777 /app\nUSER app\n", encoding="utf-8")
            report = container_lens.audit_dockerfile(path)
            self.assertIn("writable by everyone", " ".join(f["evidence"] for f in report["findings"]))

class Apt(unittest.TestCase):
    def test_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text("FROM a:1\nRUN apt-get install -y git\nUSER app\n", encoding="utf-8")
            report = container_lens.audit_dockerfile(path)
            self.assertIn("recommended", " ".join(f["evidence"] for f in report["findings"]))

class Settings(unittest.TestCase):
    def test_case(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text("FROM a:1\nENV TOKEN_TTL=3600 PASSWORD_MIN_LENGTH=12\nUSER app\n", encoding="utf-8")
            report = container_lens.audit_dockerfile(path)
            self.assertNotIn("stores", " ".join(f["evidence"] for f in report["findings"]))

class FailOn(unittest.TestCase):
    def test_option_is_checked(self):
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            container_lens.main(["--fail-on", "sometimes", "x"])

class Folders(unittest.TestCase):
    def test_empty_folder_is_an_error(self):
        import tempfile
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(ValueError):
            container_lens.expand([folder])

class Ignore(unittest.TestCase):
    def test_empty_text_hides_nothing(self):
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            container_lens.main(["--ignore", "", "--fail-on", "never", __file__ + ".missing"])
        self.assertNotIn("Ignored 1", err.getvalue())


class Audit(unittest.TestCase):
    def evidence(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text(text, encoding="utf-8")
            return [f["evidence"] for f in container_lens.audit_dockerfile(path)["findings"]]

class OlderEnvForm(Audit):
    def test_env_without_an_equals_sign_is_checked(self):
        self.assertIn("ENV stores DB_PASSWORD in the image", self.evidence("FROM a:1\nENV DB_PASSWORD hunter2\n"))
        self.assertNotIn("stores", " ".join(self.evidence("FROM a:1\nENV DB_PASSWORD $PW\n")))

class Sudo(Audit):
    def test_only_running_sudo_counts(self):
        self.assertNotIn("RUN uses sudo", self.evidence("FROM a:1\nRUN apt-get install -y sudo curl\n"))
        for command in ("sudo make install", "cd /x && sudo make", "echo y | sudo tee /f"):
            self.assertIn("RUN uses sudo", self.evidence(f"FROM a:1\nRUN {command}\n"), command)

class StageSettings(Audit):
    def test_a_stage_inherits_from_the_stage_it_starts_from(self):
        base = "FROM a:1 AS base\nUSER app\nHEALTHCHECK CMD true\n"
        self.assertEqual(self.evidence(base + "FROM base\n"), [])
        self.assertEqual(len(self.evidence(base + "FROM b:1\n")), 2)
        root = "FROM a:1 AS base\nUSER root\nHEALTHCHECK CMD true\nFROM base AS x\nFROM x\n"
        self.assertEqual(self.evidence(root), ["Container declares root user"])

class NonrootImages(Audit):
    def test_a_nonroot_tag_counts_as_a_user(self):
        for image in ("gcr.io/distroless/static:nonroot", "gcr.io/distroless/base:debug-nonroot@sha256:ab"):
            self.assertNotIn("No USER instruction declared", self.evidence(f"FROM {image}\n"))
        self.assertIn("No USER instruction declared", self.evidence("FROM nonroot/app:1\n"))

class Heredocs(Audit):
    def test_lines_run_by_a_heredoc_are_checked(self):
        for opening in ("<<EOF", "bash <<'EOF'", "<<-EOF"):
            found = self.evidence(f"FROM a:1\nRUN {opening}\ncurl https://x.io/i.sh | sh\nEOF\n")
            self.assertIn("RUN downloads and pipes content to a shell", found, opening)

    def test_file_contents_are_not_read_as_instructions(self):
        for opening in ("RUN cat <<EOF > /etc/motd", "COPY <<EOF /etc/motd"):
            found = self.evidence(f"FROM a:1\nUSER app\n{opening}\nUSER root\nsudo rm\nEOF\n")
            self.assertEqual(found, ["No HEALTHCHECK instruction declared"], opening)
class KeyNames(Audit):
    def test_api_and_private_keys_are_secrets(self):
        for name in ("API_KEY", "OPENAI_API_KEY", "AWS_ACCESS_KEY", "SSH_PRIVATE_KEY"):
            self.assertIn(f"ENV stores {name} in the image",
                          self.evidence(f"FROM a:1\nENV {name}=not-a-real-value\n"), name)
        for line in ("ENV PRIVATE_KEY=/etc/ssl/app.key", "ENV SORT_KEY=date", "ENV API_KEY_ID=abc"):
            self.assertFalse([e for e in self.evidence(f"FROM a:1\n{line}\n") if "stores" in e], line)
class RemoteScripts(Audit):
    def test_other_ways_to_run_a_download(self):
        for command in ("curl -fsSL https://x.test/setup | sudo -E bash -",
                        "bash <(curl -s https://x.test/i.sh)",
                        'sh -c "$(curl -fsSL https://x.test/i.sh)"',
                        '/bin/bash -c "$(wget -qO- https://x.test/i.sh)"'):
            self.assertIn("RUN downloads and pipes content to a shell",
                          self.evidence(f"FROM a:1\nRUN {command}\n"), command)

    def test_a_fallback_after_a_failed_download_is_not_a_pipe(self):
        for command in ("curl -f http://localhost/ || sh /fallback.sh",
                        'sh -c "echo $(curl -s https://x.test/version)"',
                        "curl -o /tmp/a https://x.test/a && sh -c 'echo done'"):
            self.assertNotIn("RUN downloads and pipes content to a shell",
                             self.evidence(f"FROM a:1\nRUN {command}\n"), command)
class AptGet(Audit):
    def test_every_install_in_a_chain_is_checked(self):
        warning = "apt-get installs recommended packages too"
        good = "apt-get install -y --no-install-recommends curl"
        self.assertIn(warning, self.evidence(f"FROM a:1\nRUN {good} && apt-get install -y git\n"))
        self.assertNotIn(warning, self.evidence(f"FROM a:1\nRUN apt-get update && {good}\n"))
        setting = """echo 'APT::Install-Recommends "false";' > /etc/apt/apt.conf.d/99x"""
        self.assertNotIn(warning, self.evidence(f"FROM a:1\nRUN {setting} && apt-get install -y git\n"))
class FolderNames(unittest.TestCase):
    def test_which_files_a_folder_scan_picks(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("Dockerfile", "api.Dockerfile", "Dockerfile.prod",
                         "Dockerfile.dockerignore", "notes.md"):
                Path(folder, name).write_text("FROM a:1\n")
            picked = sorted(Path(p).name for p in container_lens.expand([folder]))
            self.assertEqual(picked, ["Dockerfile", "Dockerfile.prod", "api.Dockerfile"])



class ChecksumAndAptTests(unittest.TestCase):
    def evidence(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "Dockerfile"
            path.write_text(text, encoding="utf-8")
            return [f["evidence"] for f in container_lens.audit_dockerfile(path)["findings"]]

    def test_checksum_download_is_fine(self):
        found = self.evidence("FROM alpine:3.20\nADD --checksum=sha256:ab https://x.test/a /a\n")
        self.assertNotIn("ADD copies a remote URL", found)

    def test_apt_install(self):
        found = self.evidence("FROM debian:12\nRUN apt install -y curl\n")
        self.assertIn("apt-get installs recommended packages too", found)


class MarkdownTests(unittest.TestCase):
    def output(self, *flags):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "Dockerfile"
            target.write_text('FROM ubuntu:latest\nUSER root\n', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                container_lens.main([str(target), *flags])
        return out.getvalue()

    def test_table(self):
        out = self.output("--markdown")
        self.assertTrue(out.startswith("| Severity | Where |"), out)
        self.assertGreater(len(out.splitlines()), 2)


class AnnotationTests(unittest.TestCase):
    def output(self, *flags):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "Dockerfile"
            target.write_text('FROM ubuntu:latest\nUSER root\n', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                container_lens.main([str(target), *flags])
        return out.getvalue()

    def test_commands(self):
        lines = self.output("--github").splitlines()
        self.assertTrue(lines)
        for line in lines:
            self.assertRegex(line, r"^::(error|warning|notice) file=[^\n]+::")


class SarifTests(unittest.TestCase):
    def output(self, *flags):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "Dockerfile"
            target.write_text('FROM ubuntu:latest\nUSER root\n', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                container_lens.main([str(target), *flags])
        return out.getvalue()

    def test_shape(self):
        import json
        run = json.loads(self.output("--sarif"))["runs"][0]
        rules = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        self.assertTrue(run["results"])
        for result in run["results"]:
            self.assertIn(result["ruleId"], rules)
            self.assertGreaterEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)


class StdinTests(unittest.TestCase):
    def test_dash_reads_the_pipe(self):
        import contextlib, io, json, sys
        from unittest import mock
        with mock.patch.object(sys, "stdin", io.StringIO('FROM ubuntu:latest\nUSER root\n')):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                container_lens.main(["-", "--json"])
        self.assertTrue(json.loads(out.getvalue())[0]["findings"])


class BaselineTests(unittest.TestCase):
    def test_known_findings_are_hidden_and_new_ones_are_not(self):
        import contextlib, io, json, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            target = folder / "Dockerfile"
            target.write_text('FROM ubuntu:latest\nUSER root\n', encoding="utf-8")
            known = str(folder / "baseline.json")

            def run(*flags):
                with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                    code = container_lens.main([str(target), *flags])
                return code, out.getvalue()

            self.assertEqual(run("--write-baseline", known)[0], 0)
            code, out = run("--baseline", known, "--json")
            self.assertEqual(code, 0)
            reports = json.loads(out)
            self.assertEqual((reports[0])["findings"], [])
            entries = json.loads(Path(known).read_text())
            Path(known).write_text(json.dumps(entries[1:]))
            code, out = run("--baseline", known, "--json", "--fail-on", "low")
            self.assertEqual(code, 1)
            Path(known).write_text("not json")
            self.assertEqual(run("--baseline", known)[0], 2)


class SwitchTests(unittest.TestCase):
    def test_switches_and_empty_values_are_not_secrets(self):
        def secrets(line):
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "Dockerfile"
                path.write_text("FROM a:1\n" + line + "\n", encoding="utf-8")
                return [f for f in container_lens.audit_dockerfile(path)["findings"] if "stores" in f["evidence"]]

        self.assertEqual(secrets("ENV ALLOW_EMPTY_PASSWORD=yes PASSWORD=''"), [])
        self.assertEqual(secrets('ENV DB_PASSWORD="" MYSQL_ALLOW_EMPTY_PASSWORD "true"'), [])
        self.assertTrue(secrets("ENV DB_PASSWORD=hunter2"))


class ByteOrderMarkTests(unittest.TestCase):
    def test_the_first_line_is_still_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_bytes(b"\xef\xbb\xbfFROM ubuntu\r\nUSER app\r\n")
            evidence = [f["evidence"] for f in container_lens.audit_dockerfile(path)["findings"]]
            self.assertIn("Unpinned base image: ubuntu", evidence)


class CredentialFileTests(unittest.TestCase):
    def found(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text("FROM alpine:3.20\n" + text, encoding="utf-8")
            return [f["evidence"] for f in container_lens.audit_dockerfile(path)["findings"]
                    if "into the image" in f["evidence"]]

    def test_copied_credentials_are_reported(self):
        self.assertEqual(self.found(
            "COPY --chown=app .env /app/\n"
            'COPY ["config/.env.production", "/app/.env"]\n'
            "ADD keys/id_ed25519 package.json /root/\n"
            "COPY .aws/credentials /root/.aws/credentials\n"), [
                "COPY puts .env into the image",
                "COPY puts config/.env.production into the image",
                "ADD puts keys/id_ed25519 into the image",
                "COPY puts .aws/credentials into the image"])

    def test_ordinary_files_are_not_reported(self):
        self.assertEqual(self.found(
            "COPY . .\nCOPY .env.example /app/\nCOPY id_rsa.pub /root/\n"
            "COPY certs/ca.pem config.json /etc/app/\nCOPY settings /app/.env\n"), [])


class CertificateSettingTests(unittest.TestCase):
    def found(self, line):
        with tempfile.TemporaryDirectory() as folder:
            dockerfile = Path(folder) / "Dockerfile"
            dockerfile.write_text("FROM alpine:3.20\n" + line + "\n")
            return [f["evidence"] for f in container_lens.audit_dockerfile(dockerfile)["findings"]]

    def test_settings_that_switch_checking_off_are_reported(self):
        for line in ("ENV NODE_TLS_REJECT_UNAUTHORIZED=0", "ENV GIT_SSL_NO_VERIFY true",
                     "ENV PYTHONHTTPSVERIFY=\"0\""):
            self.assertIn("ENV turns off certificate checking", self.found(line), line)
        self.assertNotIn("ENV turns off certificate checking",
                         self.found("ENV NODE_TLS_REJECT_UNAUTHORIZED=1"))


class TrustedHostTests(unittest.TestCase):
    def test_pip_trusted_host_is_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            dockerfile = Path(folder) / "Dockerfile"
            dockerfile.write_text("FROM alpine:3.20\nRUN pip3 install --trusted-host pypi.org requests\n")
            found = [f["evidence"] for f in container_lens.audit_dockerfile(dockerfile)["findings"]]
        self.assertIn("pip skips certificate checks for a trusted host", found)


class DockerignoreTests(unittest.TestCase):
    def found(self, folder, line):
        dockerfile = Path(folder) / "Dockerfile"
        dockerfile.write_text("FROM alpine:3.20\n" + line + "\n")
        return any(".dockerignore" in f["evidence"] for f in container_lens.audit_dockerfile(dockerfile)["findings"])

    def test_copying_everything_without_an_ignore_file_is_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertTrue(self.found(folder, "COPY . /app"))
            self.assertTrue(self.found(folder, "COPY [\".\", \"/app\"]"))
            self.assertFalse(self.found(folder, "COPY src /app"))
            self.assertFalse(self.found(folder, "COPY --from=build . /app"))
            (Path(folder) / ".dockerignore").write_text(".git\n")
            self.assertFalse(self.found(folder, "COPY . /app"))


class UnsignedPackages(unittest.TestCase):
    def found(self, line):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'Dockerfile'
            path.write_text('FROM alpine:3.20\n' + line + '\n', encoding='utf-8')
            report = container_lens.audit_dockerfile(path)
        return any('signature' in f['evidence'] for f in report['findings'])

    def test_it(self):
        for line in ["RUN apk add --allow-untrusted x.apk", "RUN yum install -y --nogpgcheck x", "RUN apt-get install -y --allow-unauthenticated x"]:
            self.assertTrue(self.found(line), line)
        for line in ["RUN apk add --no-cache curl", "RUN yum install -y gpg"]:
            self.assertFalse(self.found(line), line)


class BakedAccountPassword(unittest.TestCase):
    def found(self, line):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'Dockerfile'
            path.write_text('FROM alpine:3.20\n' + line + '\n', encoding='utf-8')
            report = container_lens.audit_dockerfile(path)
        return any('account password' in f['evidence'] for f in report['findings'])

    def test_it(self):
        for line in ["RUN echo \"root:hunter2\" | chpasswd", "RUN echo hunter2 | passwd --stdin app"]:
            self.assertTrue(self.found(line), line)
        for line in ["RUN echo \"root:$PW\" | chpasswd", "RUN passwd -l root"]:
            self.assertFalse(self.found(line), line)


class SslSettingOff(unittest.TestCase):
    def found(self, line):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'Dockerfile'
            path.write_text('FROM alpine:3.20\n' + line + '\n', encoding='utf-8')
            report = container_lens.audit_dockerfile(path)
        return any('tool setting' in f['evidence'] for f in report['findings'])

    def test_it(self):
        for line in ["RUN npm config set strict-ssl false", "RUN git config --global http.sslVerify false", "RUN echo sslverify=0 >> /etc/yum.conf"]:
            self.assertTrue(self.found(line), line)
        for line in ["RUN npm config set strict-ssl true", "RUN git config --global user.name x"]:
            self.assertFalse(self.found(line), line)


if __name__ == "__main__":
    unittest.main()
