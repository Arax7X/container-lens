import tempfile
import unittest
from pathlib import Path

import container_lens


def reported(line):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "Dockerfile"
        path.write_text("FROM alpine:3.20\n" + line + "\nUSER app\n", encoding="utf-8")
        return [f["evidence"] for f in container_lens.audit_dockerfile(path)["findings"]]


class CloneTest(unittest.TestCase):
    def test_reported(self):
        for line in ['RUN git clone http://example.com/x.git', 'RUN git clone --depth 1 git://example.com/x.git']:
            with self.subTest(line):
                self.assertIn('RUN fetches a repository without encryption', reported(line))

    def test_left_alone(self):
        for line in ['RUN git clone https://example.com/x.git']:
            with self.subTest(line):
                self.assertNotIn('RUN fetches a repository without encryption', reported(line))


if __name__ == "__main__":
    unittest.main()
