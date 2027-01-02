# Changelog

## Unreleased

- A `RUN` step that writes an npm token given in the Dockerfile is reported.
- `ADD` of a Git repository pinned to a full commit is no longer reported as an unchecked download.
- A download piped to a shell through `env` or `sudo -u root` is reported.
- Token mount paths and settings such as `TOKEN_TYPE`, `CSRF_TOKEN_HEADER` and `PASSWORD_AUTH_ENABLED` are no longer reported as secrets kept in the image.
- Copying `server.key`, `private.key`, `tls.key` or `ssl.key` into the image is reported.
- World-writable files are also found in `COPY --chmod=777` and in modes such as `666`, `a+rwX` and `o+w`.
- A download piped into `python3 -`, `perl`, `ruby` or `node` is reported, like one piped into a shell.
- `ONBUILD` steps such as `ONBUILD RUN curl ... | sh` are checked too.
- A pasted key or other very long word no longer makes the audit take minutes.
- Redirected output on Windows no longer crashes on names with letters outside its codepage.
- Cutting the output short, as with `| head`, no longer ends in an error.
- An account password written for `chpasswd` is reported once, not twice.
- ADD used to copy local files is reported.
- The deprecated MAINTAINER instruction is reported.
- A package list update in its own layer is reported.
- EXPOSE 22 is reported.
- A password inside a URL, as in `postgres://app:pw@db`, is reported.
- Commands split over several lines inside a `RUN <<EOF` block are read as one, so they are no longer missed or misreported.
- Report GIT_SSL_NO_VERIFY in RUN.
- Report disabled SSH host key checking.
- Report SSH keys created during the build.
- Adding a NOPASSWD sudo rule is reported.
- Passwords on a curl or wget command line are reported.
- Package indexes over plain http are reported.
- git clone over http or git:// is reported.
- Setting the setuid or setgid bit is reported.
- Settings such as npm strict-ssl false are reported.
- Account passwords set through chpasswd or passwd --stdin are reported.
- Packages installed with signature checks switched off are reported.
- The `.dockerignore` check also covers `COPY [".", "/app"]`.
- `COPY . .` without a `.dockerignore` next to the Dockerfile is reported.
- `pip install --trusted-host` is reported.
- `ENV` settings such as `NODE_TLS_REJECT_UNAUTHORIZED=0` are reported.
- Reports `COPY` and `ADD` of files that hold credentials, such as `.env` or an SSH private key.
- A Dockerfile saved with a byte order mark no longer has its first line, usually `FROM`, skipped.
- Switches such as `ENV ALLOW_EMPTY_PASSWORD=yes` and empty values such as `PASSWORD=''` are no longer reported as secrets.
- Can run as a pre-commit hook.
- `--write-baseline` and `--baseline` report only findings that are new.
- Can be used as a GitHub Action.
- Can be installed with pipx or pip, which adds a `container-lens` command.
- `-` reads from standard input.
- `--sarif` writes a report for GitHub code scanning.
- `--github` prints GitHub Actions annotations.
- `--markdown` prints a table of findings.
- A download verified with `ADD --checksum` is no longer reported.
- `apt install` is checked like `apt-get install`.
- A folder scan now includes files such as `api.Dockerfile` and skips `Dockerfile.dockerignore`.
- Each `apt-get install` in a chain is checked, not only the line as a whole.
- A download run through `sudo -E bash`, `bash <(curl ...)` or `sh -c "$(curl ...)"` is no longer missed, and `curl ... || sh` is no longer called a pipe.
- `API_KEY`, `ACCESS_KEY` and `PRIVATE_KEY` set with `ENV` or `ARG` are reported as secrets.
- Commands inside `RUN <<EOF` blocks are checked, and file contents in heredocs are no longer read as instructions.
- Base images tagged `nonroot` are no longer reported as having no `USER`.
- A final stage built `FROM` an earlier one now keeps its `USER` and `HEALTHCHECK`.
- Installing the `sudo` package is no longer reported as running `sudo`.
- A secret written as `ENV NAME value`, without `=`, is no longer missed.
- `--ignore TEXT` leaves out accepted findings.
- Settings such as `TOKEN_TTL` are no longer reported as secrets.
- Suggests `--no-install-recommends`.
- Flags `chmod 777`.
- Flags `curl -k` and `--no-check-certificate`.
- Flags secrets set with `ENV` or `ARG`, without printing them.
- A file that cannot be read gives exit code 2, not 1
- USER is judged on the final stage, and root:group counts as root
- A base image given by a variable is no longer called unpinned
- `HEALTHCHECK NONE` is reported as no health check
- A download piped into sha256sum is no longer reported as running a script

## 0.1.1

- Commands split over several lines are checked
- `--platform`, earlier build stages and registry ports no longer give wrong results
- A bare `FROM` line no longer crashes the tool

## 0.1.0

- Initial Dockerfile risk auditor
- Base-image, root-user, remote-fetch, sudo, and healthcheck checks
- Text and JSON reports
