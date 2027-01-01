# ContainerLens

ContainerLens is an offline Dockerfile risk auditor for local and CI use.

## Checks

- Unpinned base images
- Root runtime users
- Remote `ADD` instructions
- Download-and-pipe build commands
- Sudo in build instructions
- Missing `USER` and `HEALTHCHECK`
- `COPY` or `ADD` of files that hold credentials: `.env` files, SSH and TLS private keys, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, and AWS, Docker or Kubernetes login files. Files that only arrive through `COPY . .` are not seen, so list them in `.dockerignore`.

## Usage

```bash
python3 container_lens.py Dockerfile
python3 container_lens.py Dockerfile --json
python3 container_lens.py examples/Dockerfile
```

ContainerLens reads files locally and does not execute container builds.

## Development

```bash
python3 -m unittest test_container_lens.py
python3 -m py_compile container_lens.py
```

## Newer checks

Also flags secrets set with `ENV` or `ARG`, a password inside a URL such as `postgres://app:pw@db` (addresses on `localhost` are left alone), downloads that skip certificate checks, and `chmod 777`.

## In pipelines

```sh
container-lens . --fail-on low
```

`--fail-on` sets the lowest severity that gives exit status 1: high (default), medium, low or never.

## Accepted findings

`--ignore TEXT` leaves out findings whose path or evidence contains the text, and recalculates the score. Repeat it for more than one. The number left out is printed to standard error.

## Markdown report

`--markdown` prints the findings as a table, ready for a pull request comment or a ticket.

## GitHub annotations

In a GitHub Actions step, `--github` marks each finding on the run and the pull request.

## GitHub code scanning

`--sarif --fail-on never` writes SARIF 2.1.0 for your Dockerfile files. Upload the file with `github/codeql-action/upload-sarif` to see findings under code scanning. The job needs the `security-events: write` permission.

## Reading from a pipe

Use `-` as the file name:

```sh
cat Dockerfile | python3 container_lens.py -
```

## Install as a command

```sh
pipx install git+https://github.com/Arax7X/container-lens
container-lens --help
```

`pip install` works too, inside a virtual environment.

## As a GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: Arax7X/container-lens@main
  with:
    path: .
    fail-on: high
```

Findings show up on the pull request. For a fixed version, use a commit SHA instead of `main`.

## Only fail on new findings

An existing project often has many findings on day one. Record them once, commit the file, and later runs report only what is new:

```sh
python3 container_lens.py --write-baseline baseline.json .
python3 container_lens.py --baseline baseline.json .
```

Run both from the same folder, so the file names match.

## As a pre-commit hook

Add this to `.pre-commit-config.yaml`, then run `pre-commit autoupdate --bleeding-edge` to pin the newest commit (the older version tags have no hook):

```yaml
repos:
  - repo: https://github.com/Arax7X/container-lens
    rev: main
    hooks:
      - id: container-lens
```

By default it checks files matching `(^|/)([^/]*\.)?(Dockerfile|Containerfile)(\.[^/]*)?$`; set `files:` to change that.
