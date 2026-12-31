import tempfile
import unittest
from pathlib import Path

import container_lens


def reported(line):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "Dockerfile"
        path.write_text("FROM alpine:3.20\n" + line + "\nUSER app\n", encoding="utf-8")
        return [f["evidence"] for f in container_lens.audit_dockerfile(path)["findings"]]


class PasswordTest(unittest.TestCase):
    def test_reported(self):
        for line in ['RUN curl -u admin:hunter2x https://example.com/f', 'RUN wget --password=hunter2x https://example.com/f']:
            with self.subTest(line):
                self.assertIn('RUN passes a password on the command line', reported(line))

    def test_left_alone(self):
        for line in ['RUN curl -u "$USER:$PASS" https://example.com/f', 'RUN curl -u admin:$TOKEN https://example.com/f', 'RUN wget --password=$PASS https://example.com/f']:
            with self.subTest(line):
                self.assertNotIn('RUN passes a password on the command line', reported(line))


if __name__ == "__main__":
    unittest.main()
