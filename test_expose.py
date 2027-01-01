import unittest

from test_clone import reported


class ExposeTest(unittest.TestCase):
    def test_ssh_port(self):
        self.assertIn("EXPOSE opens the SSH port", reported("EXPOSE 80 22/tcp"))

    def test_other_ports(self):
        self.assertNotIn("EXPOSE opens the SSH port", reported("EXPOSE 2222 8022"))


if __name__ == "__main__":
    unittest.main()
