import unittest

from test_clone import reported


class MaintainerTest(unittest.TestCase):
    def test_reported(self):
        self.assertIn("MAINTAINER is deprecated", reported("MAINTAINER someone"))

    def test_label(self):
        self.assertNotIn("MAINTAINER is deprecated", reported('LABEL org.opencontainers.image.authors="x"'))


if __name__ == "__main__":
    unittest.main()
