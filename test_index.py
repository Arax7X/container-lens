import tempfile
import unittest
from pathlib import Path

import container_lens


def reported(line):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "Dockerfile"
        path.write_text("FROM alpine:3.20\n" + line + "\nUSER app\n", encoding="utf-8")
        return [f["evidence"] for f in container_lens.audit_dockerfile(path)["findings"]]


class IndexTest(unittest.TestCase):
    def test_reported(self):
        for line in ['RUN pip install --index-url http://pypi.example.com/simple x', 'RUN npm ci --registry=http://npm.example.com']:
            with self.subTest(line):
                self.assertIn('RUN installs packages from an unencrypted index', reported(line))

    def test_left_alone(self):
        for line in ['RUN pip install --index-url https://pypi.example.com/simple x']:
            with self.subTest(line):
                self.assertNotIn('RUN installs packages from an unencrypted index', reported(line))


if __name__ == "__main__":
    unittest.main()
