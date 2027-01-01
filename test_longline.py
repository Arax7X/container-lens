import contextlib
import io
import tempfile
import time
import unittest
from pathlib import Path

import container_lens

class LongLineTest(unittest.TestCase):
    def test_a_very_long_word_is_checked_quickly(self):
        # Keys and certificates pasted into a build file make words this long.
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "Dockerfile"
            path.write_text("FROM a:1\nRUN echo " + "a" * 300000 + "\nENV " + "B" * 300000 + "\nRUN " + "A=" * 150000 + "\n", encoding="utf-8")
            start = time.monotonic()
            with contextlib.redirect_stdout(io.StringIO()):
                container_lens.main([str(path)])
        self.assertLess(time.monotonic() - start, 10)


if __name__ == "__main__":
    unittest.main()
