import tempfile
import unittest
from pathlib import Path

from container_lens import audit_dockerfile


def found(line):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "Dockerfile"
        path.write_text(f"FROM alpine:3.19\nUSER app\nHEALTHCHECK CMD true\n{line}\n")
        return any("writable by everyone" in item["evidence"] for item in audit_dockerfile(path)["findings"])


class WorldWritableTests(unittest.TestCase):
    def test_reported(self):
        for line in ("COPY --chmod=777 app /app", "ADD --chmod=0666 app.tar /app", "RUN chmod -R a+rwX /app",
                     "RUN chmod -R ugo+rwx /app", "RUN chmod o+w /etc/passwd", "RUN chmod 666 /var/run/x",
                     'RUN ["chmod", "-R", "777", "/x"]', "RUN chmod 777 /a; echo"):
            self.assertTrue(found(line), line)

    def test_left_alone(self):
        for line in ("COPY --chmod=755 app /app", "COPY --chmod=0644 a /a", "RUN chmod 1777 /tmp",
                     "RUN chmod 775 /app", "RUN chmod u+w,go-w /app", "RUN chmod +x /app", "RUN chmod g+w /app"):
            self.assertFalse(found(line), line)


if __name__ == "__main__":
    unittest.main()
