import tempfile
import unittest
from pathlib import Path

from container_lens import audit_dockerfile

EVIDENCE = "has a password written inside a URL"


def found(line):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "Dockerfile"
        path.write_text(f"FROM alpine:3.19\n{line}\n")
        return any(EVIDENCE in item["evidence"] for item in audit_dockerfile(path)["findings"])


class UrlPasswordTests(unittest.TestCase):
    def test_written_password_is_reported(self):
        for line in ("ENV DATABASE_URL=postgres://app:s3cret@db:5432/app",
                     'ARG REDIS_URL="redis://:hunter2@cache:6379"',
                     "RUN git clone https://oauth2:glpat-abc123@gitlab.com/a/b.git",
                     "RUN pip install --extra-index-url https://bot:pw123@pypi.corp.example/simple x"):
            self.assertTrue(found(line), line)

    def test_variables_stand_ins_and_local_addresses_are_not(self):
        for line in ("RUN git clone https://x-access-token:${TOKEN}@github.com/a/b.git",
                     'RUN git clone "https://x:$(cat /run/secrets/token)@github.com/a/b.git"',
                     "ENV DATABASE_URL=postgresql://dummy:dummy@localhost:5432/db",
                     "ENV EXAMPLE_URL=https://user:<password>@host",
                     "ENV PROXY_URL=http://proxy.example:3128/a@b",
                     "RUN git clone https://git@github.com/a/b.git",
                     "LABEL url=https://a:b@example.com"):
            self.assertFalse(found(line), line)


if __name__ == "__main__":
    unittest.main()
