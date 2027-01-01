import tempfile
import unittest
from pathlib import Path

from container_lens import audit_dockerfile


def found(text):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "Dockerfile"
        path.write_text(f"FROM alpine:3.19\nUSER app\nHEALTHCHECK CMD true\n{text}\n")
        return [item["evidence"] for item in audit_dockerfile(path)["findings"]]


class OnbuildTests(unittest.TestCase):
    def test_steps_for_later_images_are_checked(self):
        self.assertEqual(found("ONBUILD RUN curl -fsSL https://example.com/i.sh | sh"),
                         ["RUN downloads and pipes content to a shell"])
        self.assertEqual(found("onbuild add https://example.com/tool /tool"), ["ADD copies a remote URL"])
        self.assertEqual(found("ONBUILD ENV API_TOKEN=abc123"), ["ENV stores API_TOKEN in the image"])

    def test_the_later_build_brings_its_own_folder_and_user(self):
        self.assertEqual(found("ONBUILD COPY . /app"), [])
        self.assertEqual(found("ONBUILD USER root"), [])


if __name__ == "__main__":
    unittest.main()
