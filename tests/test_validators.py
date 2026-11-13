import os
import unittest

from core import validators as v


class ValidatorTests(unittest.TestCase):
    def test_option_injection_is_rejected_everywhere(self):
        for bad in ("-oX", "--script=x", "-f", "+short", "@8.8.8.8", "-", "--"):
            for fn in (v.validate_domain, v.validate_target, v.validate_hostname):
                with self.subTest(fn=fn.__name__, bad=bad), self.assertRaises(ValueError):
                    fn(bad)
        with self.assertRaises(ValueError):
            v.validate_username("-h")
        with self.assertRaises(ValueError):
            v.validate_interface_name("-h")

    def test_shell_metacharacters_rejected(self):
        for bad in ("a;b.com", "a b.com", "$(id).com", "a`id`.com", "a|b.com", "a&b.com", "a\nb.com", "a\x00b.com"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    v.validate_target(bad)
                with self.assertRaises(ValueError):
                    v.validate_url("https://" + bad)

    def test_valid_hosts(self):
        self.assertEqual(v.validate_domain("Example.COM"), "example.com")
        self.assertEqual(v.validate_domain("localhost"), "localhost")
        self.assertEqual(v.validate_domain("1.2.3.4"), "1.2.3.4")
        self.assertEqual(v.validate_target("::1"), "::1")
        self.assertEqual(v.validate_hostname("exämple.de"), "xn--exmple-cua.de")
        self.assertEqual(v.validate_hostname("host.example."), "host.example")
        self.assertEqual(v.validate_target("_dmarc.example.com"), "_dmarc.example.com")

    def test_invalid_hosts(self):
        for bad in ("a..b", "", " ", "-a.com", "a-.com", "x" * 64 + ".com", "1.2.3", "999.1.1.1", ".", "a" * 300):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                v.validate_domain(bad)

    def test_ip_and_subnet(self):
        self.assertEqual(v.validate_ip(" 192.168.1.1 "), "192.168.1.1")
        for bad in ("999.1.1.1", "abc", "-1", "1.2.3"):
            with self.assertRaises(ValueError):
                v.validate_ip(bad)
        self.assertEqual(v.validate_subnet("192.168.1.7/24"), "192.168.1.0/24")
        with self.assertRaises(ValueError):
            v.validate_subnet("10.0.0.0/33")
        self.assertEqual(v.subnet_size("10.0.0.0/16"), 65536)
        self.assertTrue(v.is_private_target("192.168.1.0/24"))
        self.assertFalse(v.is_private_target("8.8.8.8"))

    def test_ports(self):
        self.assertEqual(v.validate_port("443"), "443")
        for bad in ("0", "65536", "x", "", "-1"):
            with self.assertRaises(ValueError):
                v.validate_port(bad)
        self.assertEqual(v.validate_port_spec("22, 80,8000-8100"), "22,80,8000-8100")
        for bad in ("0", "70000", "10-5", "a", "22,,80", "", "1-2-3"):
            with self.assertRaises(ValueError):
                v.validate_port_spec(bad)

    def test_url_rules(self):
        self.assertEqual(v.validate_url("example.com"), "https://example.com")
        self.assertEqual(v.validate_url("http://example.com:8080/a?b=1"), "http://example.com:8080/a?b=1")
        self.assertEqual(v.validate_url("https://[::1]:8443/"), "https://[::1]:8443/")
        for bad in ("ftp://x.com", "file:///etc/passwd", "javascript:alert(1)", "https://u:p@x.com",
                    "https://x.com:0", "https://x.com:99999", "https://exa mple.com", "https://x.com\\@evil.com",
                    "https://-bad.com", "", "https://", "data:text/html,x", "gopher://x.com", "//x.com"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                v.validate_url(bad)

    def test_file_paths_raise_value_error_only(self):
        self.assertTrue(os.path.isabs(v.validate_file_path(__file__)))
        for bad in ("/nonexistent/file", "/etc", "/dev/null", "a\0b"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                v.validate_file_path(bad)
        with self.assertRaises(ValueError):
            v.validate_file_path(__file__, max_size=10)

    def test_username_email_interface(self):
        self.assertEqual(v.validate_username(" john.doe_1 "), "john.doe_1")
        for bad in ("", "a b", "a;b", "x" * 51, "-x"):
            with self.assertRaises(ValueError):
                v.validate_username(bad)
        self.assertEqual(v.validate_email("a@b.com"), "a@b.com")
        for bad in ("a b@c.com", "@x.com", "a@", "a@-x.com", "a@b@c.com"):
            with self.assertRaises(ValueError):
                v.validate_email(bad)
        self.assertEqual(v.validate_interface_name("wlp2s0"), "wlp2s0")
        for bad in ("a/b", "x" * 16, "", "a b", "a;b"):
            with self.assertRaises(ValueError):
                v.validate_interface_name(bad)

    def test_proxy_rules_and_masking(self):
        self.assertEqual(v.validate_proxy_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080")
        v.validate_proxy_url("socks5h://user:pw@proxy.example:1080")
        for bad in ("ftp://x:1", "http://x", "http://x:80/path", "x y", "", "http://:80", "http://x:0"):
            with self.assertRaises(ValueError):
                v.validate_proxy_url(bad)
        masked = v.mask_proxy_url("socks5://user:s3cret@host.example:1080")
        self.assertNotIn("s3cret", masked)
        self.assertIn("user", masked)
        self.assertEqual(v.mask_proxy_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080")

    def test_misc(self):
        self.assertEqual(v.validate_int_range("5", 1, 10), 5)
        for bad in ("0", "11", "x", ""):
            with self.assertRaises(ValueError):
                v.validate_int_range(bad, 1, 10)
        self.assertEqual(v.validate_choice("a", ["a", "b"]), "a")
        with self.assertRaises(ValueError):
            v.validate_choice("c", ["a", "b"])


if __name__ == "__main__":
    unittest.main()
