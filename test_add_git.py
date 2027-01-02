import tempfile
import unittest
from pathlib import Path

import container_lens


def remote(source):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "Dockerfile")
        path.write_text(f"FROM alpine:3.20\nADD {source} /src\n", encoding="utf-8")
        found = container_lens.audit_dockerfile(path)["findings"]
    return any(f["evidence"] == "ADD copies a remote URL" for f in found)


class AddGitTest(unittest.TestCase):
    def test_pinned_commit_is_fine(self):
        commit = "0123456789abcdef0123456789abcdef01234567"
        self.assertFalse(remote(f"https://github.com/a/b.git#{commit}"))
        self.assertFalse(remote(f"https://github.com/a/b.git#{commit}:docs"))

    def test_a_branch_can_move(self):
        self.assertTrue(remote("https://github.com/a/b.git#main"))
        self.assertTrue(remote("https://github.com/a/b.git"))


if __name__ == "__main__":
    unittest.main()
