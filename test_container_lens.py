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


    def test_flags_stages_ports_and_continued_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text(
                "FROM --platform=linux/amd64 python:3.12 AS base\nFROM base\n"
                "FROM localhost:5000/app\nUSER\troot\n"
                "RUN echo hi \\\n  && curl https://x.test/i.sh | sh\nFROM\n",
                encoding="utf-8",
            )
            found = [f["evidence"] for f in container_lens.audit_dockerfile(path)["findings"]]
            unpinned = [e for e in found if e.startswith("Unpinned")]
            self.assertEqual(unpinned, ["Unpinned base image: localhost:5000/app"])
            self.assertIn("Container declares root user", found)
            self.assertIn("RUN downloads and pipes content to a shell", found)


if __name__ == "__main__":
    unittest.main()
