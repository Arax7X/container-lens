import unittest

from test_clone import reported


class AptUpdateTest(unittest.TestCase):
    def test_alone(self):
        self.assertIn("Package list is updated in its own layer", reported("RUN apt-get update -q"))

    def test_joined(self):
        self.assertNotIn("Package list is updated in its own layer",
                         reported("RUN apt-get update && apt-get install -y curl"))


if __name__ == "__main__":
    unittest.main()
