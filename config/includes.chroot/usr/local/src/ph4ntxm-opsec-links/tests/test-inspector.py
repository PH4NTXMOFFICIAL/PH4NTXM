# Copyright (C) PH4NTXM
# Licensed under the GNU General Public License v3.0.

import importlib.util
from pathlib import Path
import socket
import unittest
from unittest.mock import patch
from urllib.parse import quote


MODULE = Path(__file__).resolve().parents[1] / "inspector.py"
SPEC = importlib.util.spec_from_file_location("inspector", MODULE)
inspector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inspector)


class InspectorTests(unittest.TestCase):
    def labels(self, result):
        return " ".join(label for label, value in result["findings"])

    def test_original_and_contract(self):
        raw = "HTTPS://Example.COM:443/a?x=1#f"
        result = inspector.inspect_url(raw)
        self.assertEqual(result["original"], raw)
        self.assertEqual(set(result), {"original", "fields", "findings", "candidates", "summary"})
        self.assertIn(("Scheme", "https"), result["fields"])
        self.assertNotIn("Nonstandard", self.labels(result))

    def test_explicit_scheme_and_limit(self):
        for raw in ("example.com", "//example.com", "ftp://example.com", " https://example.com", "https://", "https://" + "a" * 16384, None):
            with self.subTest(raw=str(raw)[:40]), self.assertRaises(ValueError):
                inspector.inspect_url(raw)

    def test_userinfo(self):
        result = inspector.inspect_url("https://bank.example@other.example/path")
        self.assertIn("User information", self.labels(result))
        self.assertIn(("Parsed hostname (not ownership or registrable domain)", "other.example"), result["fields"])

    def test_idna(self):
        for host in ("bücher.example", "xn--bcher-kva.example"):
            result = inspector.inspect_url("https://" + host)
            self.assertIn("Internationalized", self.labels(result))
            self.assertIn(("Hostname ASCII (UTS46 / STD3)", "xn--bcher-kva.example"), result["fields"])
            self.assertIn(("Hostname Unicode (UTS46 / STD3)", "bücher.example"), result["fields"])
        self.assertIn("Invalid IDNA", self.labels(inspector.inspect_url("https://bad_host.example")))

    def test_ip_and_numeric_hosts(self):
        for host in ("127.0.0.1", "[2001:db8::1]"):
            self.assertIn("IP literal", self.labels(inspector.inspect_url("https://" + host)))
        for host in ("2130706433", "127.1", "0177.0.0.1", "0x7f000001", "0x7f.1"):
            self.assertIn("Numeric hostname", self.labels(inspector.inspect_url("https://" + host)))

    def test_invalid_ports_and_ipv6(self):
        for host in ("example.com:wrong", "example.com:65536", "example.com:-1", "[::1", "[wrong]", "::1", "[::1]junk", "example.com:", "[::1]:"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                inspector.inspect_url("https://" + host)
        self.assertIn("Nonstandard port", self.labels(inspector.inspect_url("https://example.com:8443")))
        self.assertIn("Plaintext HTTP", self.labels(inspector.inspect_url("http://example.com")))

    def test_controls_and_display(self):
        raw = "https://example.com/a\n\u202e\ud800?x=%00%0a%7f%EF%BB%BF"
        result = inspector.inspect_url(raw)
        self.assertEqual(result["original"], raw)
        self.assertIn("Whitespace or control", self.labels(result))
        self.assertEqual(inspector.display_text("\x00\n\x7f\u202e\ud800"), "\\x00\\x0a\\x7f\\u202e\\ud800")
        values = " ".join(value for label, value in result["fields"])
        self.assertIn("\\x00\\x0a\\x7f\\ufeff", values)
        self.assertNotIn("\u202e", values)

    def test_parser_ambiguities(self):
        result = inspector.inspect_url("https://trusted.example\\@other.example/%252e")
        self.assertIn("Backslashes", self.labels(result))
        self.assertIn("Percent-encoded authority", self.labels(inspector.inspect_url("https://%65xample.com")))
        self.assertIn(("Path decoded view 2 (informational)", "/."), result["fields"])

    def test_embedded_candidates(self):
        result = inspector.inspect_url("https://example.com/?url=" + quote("https://other.example/a+b", safe="") + "&next=%2F%2Fnext.example&other=https://ignored.example")
        self.assertEqual([value for label, value in result["candidates"]], ["https://other.example/a+b", "//next.example"])
        self.assertIn("protocol-relative", result["candidates"][1][0])
        self.assertIn("not an observed redirect chain", dict(result["findings"])["Embedded targets"])

    def test_bounds(self):
        target = "https://other.example"
        for unused in range(4):
            target = quote(target, safe="")
        self.assertEqual(inspector.inspect_url("https://example.com/?url=" + target)["candidates"], [])
        many = "&".join("url=https://e%d.example" % n for n in range(140))
        result = inspector.inspect_url("https://example.com/?" + many)
        self.assertEqual(len(result["candidates"]), 8)
        self.assertIn("Query limit", self.labels(result))
        hidden = "&".join(["x=1"] * 128 + ["url=https://other.example"])
        self.assertEqual(inspector.inspect_url("https://example.com/?" + hidden)["candidates"], [])

    def test_plus_views(self):
        result = inspector.inspect_url("https://example.com/?url=https://other.example/a+b&x=%2B+")
        self.assertEqual(result["candidates"][0][1], "https://other.example/a+b")
        self.assertIn("Query plus handling", self.labels(result))
        self.assertTrue(any("x=++" in value for label, value in result["fields"]))

    def test_no_network(self):
        with patch.object(socket, "socket", side_effect=AssertionError("network")), patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS")):
            inspector.inspect_url("https://example.com/?url=https://other.example")


if __name__ == "__main__":
    unittest.main()
