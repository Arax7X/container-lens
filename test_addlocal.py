import unittest

from test_clone import reported


class AddLocalTest(unittest.TestCase):
    def test_local_file(self):
        self.assertIn("ADD is used to copy local files", reported("ADD app.py /srv/"))

    def test_archive_and_address(self):
        for line in ("ADD rootfs.tar.gz /", "ADD https://x.example/f /f"):
            self.assertNotIn("ADD is used to copy local files", reported(line), line)


if __name__ == "__main__":
    unittest.main()
