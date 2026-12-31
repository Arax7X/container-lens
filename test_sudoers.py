import tempfile
import unittest
from pathlib import Path

import container_lens


def reported(line):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "Dockerfile"
        path.write_text("FROM alpine:3.20\n" + line + "\nUSER app\n", encoding="utf-8")
        return [f["evidence"] for f in container_lens.audit_dockerfile(path)["findings"]]


class SudoersTest(unittest.TestCase):
    def test_reported(self):
        for line in ['RUN echo "app ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers', 'RUN echo "app ALL=(ALL) NOPASSWD: ALL" | tee -a /etc/sudoers.d/app']:
            with self.subTest(line):
                self.assertIn('RUN lets an account use sudo without a password', reported(line))

    def test_left_alone(self):
        for line in ['RUN grep -v NOPASSWD /etc/sudoers.orig']:
            with self.subTest(line):
                self.assertNotIn('RUN lets an account use sudo without a password', reported(line))


if __name__ == "__main__":
    unittest.main()
