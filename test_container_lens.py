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


if __name__ == "__main__":
    unittest.main()
