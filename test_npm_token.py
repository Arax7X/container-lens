import tempfile
import unittest
from pathlib import Path

import container_lens


def written(command):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "Dockerfile")
        path.write_text(f"FROM alpine:3.20\nRUN {command}\n", encoding="utf-8")
        found = container_lens.audit_dockerfile(path)["findings"]
    return any("npm token" in f["evidence"] for f in found)


class NpmTokenTest(unittest.TestCase):
    def test_token_in_the_file(self):
        self.assertTrue(written('echo "//registry.npmjs.org/:_authToken=npm_abc123" > ~/.npmrc'))
        self.assertTrue(written("npm config set //registry.npmjs.org/:_authToken npm_abc123"))

    def test_token_from_a_secret_is_fine(self):
        self.assertFalse(written('echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}" > .npmrc'))
        self.assertFalse(written('echo "//registry.npmjs.org/:_authToken=$(cat /run/secrets/t)" > .npmrc'))
        self.assertFalse(written("npm config set //registry.npmjs.org/:_authToken $NPM_TOKEN"))
        self.assertFalse(written("npm ci --omit=dev"))


if __name__ == "__main__":
    unittest.main()
