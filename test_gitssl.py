import tempfile
import unittest
from pathlib import Path

import container_lens


def reported(line):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "Dockerfile"
        path.write_text("FROM alpine:3.20\n" + line + "\nUSER app\n", encoding="utf-8")
        return [f["evidence"] for f in container_lens.audit_dockerfile(path)["findings"]]


class GitsslTest(unittest.TestCase):
    def test_reported(self):
        for line in ['RUN GIT_SSL_NO_VERIFY=true git clone https://example.com/x', 'RUN export GIT_SSL_NO_VERIFY=1 && git fetch']:
            with self.subTest(line):
                self.assertIn('RUN sets GIT_SSL_NO_VERIFY', reported(line))

    def test_left_alone(self):
        for line in ['RUN GIT_SSL_NO_VERIFY=false git fetch']:
            with self.subTest(line):
                self.assertNotIn('RUN sets GIT_SSL_NO_VERIFY', reported(line))


if __name__ == "__main__":
    unittest.main()
