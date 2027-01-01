import unittest

from test_clone import reported


class ChpasswdTest(unittest.TestCase):
    def test_written_password(self):
        self.assertIn("RUN sets an account password that is written in the file",
                      reported("RUN echo 'root:toor' | chpasswd"))

    def test_from_a_variable(self):
        self.assertNotIn("RUN sets an account password that is written in the file",
                         reported('RUN echo "root:$PW" | chpasswd'))

    def test_reported_once(self):
        for line in ("RUN echo 'root:toor' | chpasswd", "RUN echo app:secret | /usr/sbin/chpasswd -e"):
            found = [item for item in reported(line) if "account password" in item]
            self.assertEqual(found, ["RUN sets an account password that is written in the file"], line)


if __name__ == "__main__":
    unittest.main()
