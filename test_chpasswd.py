import unittest

from test_clone import reported


class ChpasswdTest(unittest.TestCase):
    def test_written_password(self):
        self.assertIn("RUN sets an account password written in the file",
                      reported("RUN echo 'root:toor' | chpasswd"))

    def test_from_a_variable(self):
        self.assertNotIn("RUN sets an account password written in the file",
                         reported('RUN echo "root:$PW" | chpasswd'))


if __name__ == "__main__":
    unittest.main()
