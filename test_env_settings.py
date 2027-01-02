import tempfile
import unittest
from pathlib import Path

import container_lens


def stored(line):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "Dockerfile")
        path.write_text(f"FROM alpine:3.20\n{line}\n", encoding="utf-8")
        found = container_lens.audit_dockerfile(path)["findings"]
    return [f["evidence"] for f in found if " stores " in f["evidence"]]


class EnvSettingsTest(unittest.TestCase):
    def test_paths_and_settings_are_not_secrets(self):
        for line in ["ENV SERVICE_TOKEN=/var/run/secrets/token", "ENV TOKEN_TYPE=Bearer",
                     "ENV CSRF_TOKEN_HEADER=X-CSRF-Token", 'ENV PASSWORD_AUTH_ENABLED="enabled"']:
            self.assertEqual(stored(line), [], line)

    def test_real_values_still_are(self):
        self.assertEqual(stored("ENV SERVICE_TOKEN=abc123def456"), ["ENV stores SERVICE_TOKEN in the image"])
        self.assertEqual(stored("ENV DB_PASSWORD=/9xK2pq+zz"), ["ENV stores DB_PASSWORD in the image"])


if __name__ == "__main__":
    unittest.main()
