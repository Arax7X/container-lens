import unittest

from container_lens import DOWNLOAD_AND_RUN


class InterpreterTests(unittest.TestCase):
    def test_a_download_run_by_an_interpreter_is_reported(self):
        for command in ("curl -sSL https://install.python-poetry.org | python3 -",
                        "curl -sSL https://example.com/i.py | python && echo done",
                        "wget -qO- https://example.com/i.py | sudo -E python3.12 - --yes",
                        "curl -s https://example.com/i.pl | /usr/bin/perl",
                        '["sh", "-c", "curl -s https://example.com/i.rb | ruby"]'):
            self.assertTrue(DOWNLOAD_AND_RUN.search(command), command)

    def test_a_download_that_is_only_read_is_not(self):
        for command in ("curl -s https://example.com/a.json | python3 -c 'import json,sys'",
                        "curl -s https://example.com/a.json | python3 -m json.tool",
                        "curl -s https://example.com/a.json | python3 parse.py",
                        "curl -s https://example.com/a.json | node \"parse.js\"",
                        "curl -s https://example.com/a.json | perl -ne 'print'",
                        "curl -s https://example.com/a || python3 -"):
            self.assertFalse(DOWNLOAD_AND_RUN.search(command), command)


if __name__ == "__main__":
    unittest.main()
