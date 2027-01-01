import tempfile
import unittest
from pathlib import Path

from container_lens import audit_dockerfile


def found(text):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "Dockerfile"
        path.write_text(f"FROM alpine:3.19\n{text}\nUSER app\nHEALTHCHECK CMD true\n")
        return [(item["path"].rsplit(":", 1)[1], item["evidence"]) for item in audit_dockerfile(path)["findings"]]


class HeredocTests(unittest.TestCase):
    def test_command_split_over_lines_is_read_as_one(self):
        self.assertEqual(found("RUN <<EOF\napt-get install -y \\\n    --no-install-recommends curl\nEOF"), [])
        self.assertEqual(found("RUN <<EOF\nset -e\ncurl -fsSL https://example.com/i.sh \\\n  | sh\nEOF"),
                         [("4", "RUN downloads and pipes content to a shell")])

    def test_unclosed_heredoc_keeps_its_last_command(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text("FROM alpine:3.19\nUSER app\nRUN <<EOF\nchmod 777 /app \\\n")
            self.assertIn("RUN makes files writable by everyone",
                          [item["evidence"] for item in audit_dockerfile(path)["findings"]])


if __name__ == "__main__":
    unittest.main()
