import tempfile
import unittest
from pathlib import Path

import container_lens


def reported(line):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "Dockerfile"
        path.write_text("FROM alpine:3.20\n" + line + "\nUSER app\n", encoding="utf-8")
        return [f["evidence"] for f in container_lens.audit_dockerfile(path)["findings"]]


class SshkeyTest(unittest.TestCase):
    def test_reported(self):
        for line in ['RUN ssh-keygen -t rsa -f /root/.ssh/id_rsa -N ""', 'RUN mkdir /k && ssh-keygen -t ed25519 -f /k/id']:
            with self.subTest(line):
                self.assertIn('RUN creates an SSH private key inside the image', reported(line))

    def test_left_alone(self):
        for line in ['RUN ssh-keygen -F github.com', 'RUN apk add openssh-keygen']:
            with self.subTest(line):
                self.assertNotIn('RUN creates an SSH private key inside the image', reported(line))


if __name__ == "__main__":
    unittest.main()
