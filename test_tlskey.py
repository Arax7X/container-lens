import unittest

from container_lens import credential_sources


class TlsKeyTests(unittest.TestCase):
    def test_private_key_names(self):
        self.assertEqual(list(credential_sources("certs/server.key /etc/ssl/private/")), ["certs/server.key"])
        self.assertEqual(list(credential_sources("tls.key private.key ssl.key /k/")), ["tls.key", "private.key", "ssl.key"])

    def test_signing_keys_of_package_sources_are_left_alone(self):
        self.assertEqual(list(credential_sources("nginx_signing.key docker.key /usr/share/keyrings/")), [])


if __name__ == "__main__":
    unittest.main()
