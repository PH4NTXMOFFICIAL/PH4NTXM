# Copyright (C) PH4NTXM
# Licensed under the GNU General Public License v3.0.

import importlib.util
from pathlib import Path
import threading
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("online", Path(__file__).resolve().parents[1] / "online.py")
online = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(online)
REAL_ACTIVE_MODE = online.active_mode


def response(status=200, headers="Content-Type: text/html", body="<title>Example &amp; title</title>"):
    return ("HTTP/1.1 %d Status\r\n%s\r\n\r\n%s" % (status, headers, body)).encode(), False


class OnlineTests(unittest.TestCase):
    def setUp(self):
        self.mode = patch.object(online, "active_mode", return_value="linux")
        self.mode.start()
        self.addCleanup(self.mode.stop)

    def scan(self, responses):
        self.urls = []
        def fetch(url, cancel, timeout, identity):
            self.urls.append(url)
            self.assertLessEqual(timeout, 15)
            return responses[len(self.urls) - 1]
        return online.analyze_online("https://example.org/start", threading.Event(), fetch)

    def test_title_and_redirect(self):
        result = self.scan([response(302, "Location: /final"), response()])
        self.assertEqual(self.urls, ["https://example.org/start", "https://example.org/final"])
        self.assertIn(("Page title (untrusted server text)", "Example & title"), result)

    def test_refuse_ambiguous_or_local(self):
        for url in ("file:///etc/passwd", "https://name:password@example.org", "https://%65xample.org", "https://example.org/\n", "https://example.org\\x", "https://127.0.0.1", "https://[::1]", "https://192.168.1.1", "https://localhost", "https://host.local", "https://2130706433", "https://example.org:", "https://example.org:wrong"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                online.network_url(url)

    def test_idna_fragment(self):
        self.assertEqual(online.network_url("https://bücher.example/café#fragment"), "https://xn--bcher-kva.example/caf%C3%A9")

    def test_stop_downgrade_or_private(self):
        for location in ("http://example.org/final", "http://127.0.0.1/"):
            result = self.scan([response(302, "Location: " + location)])
            self.assertEqual(len(self.urls), 1)
            self.assertIn("Stopped before redirect", str(result))

    def test_loop_and_limit(self):
        self.assertIn("Redirect loop", str(self.scan([response(302, "Location: /start")])))
        result = self.scan([response(302, "Location: /%d" % n) for n in range(9)])
        self.assertEqual(len(self.urls), 9)
        self.assertIn("limit of 8 redirects", str(result))

    def test_duplicate_location(self):
        self.assertIn("multiple Location", str(self.scan([response(302, "Location: /a\r\nLocation: /b")])))
        self.assertEqual(len(self.urls), 1)

    def test_cancel_and_error(self):
        event = threading.Event()
        event.set()
        with self.assertRaises(online.Cancelled):
            online.analyze_online("https://example.org", event, lambda *args: self.fail())
        def fetch(*args):
            raise ValueError("TLS verification failed")
        result = online.analyze_online("https://example.org", threading.Event(), fetch)
        self.assertIn("Request failed", str(result))
        self.assertNotIn("TLS certificate and hostname verified", str(result))

    def test_interim_and_binary(self):
        status, headers, body = online.response_parts(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\nContent-Type: application/octet-stream\r\n\r\n\x00\xff")
        self.assertEqual((status, body), (200, b"\x00\xff"))
        result = self.scan([response(200, "Content-Type: application/octet-stream", "<title>Ignored</title>")])
        self.assertNotIn("Page title", str(result))

    def test_mode_file_validation(self):
        with patch.object(online, "MODE_FILE") as mode_file:
            for mode in ("linux", "windows", "lonewolf"):
                mode_file.read_text.return_value = mode + "\n"
                self.assertEqual(REAL_ACTIVE_MODE(), mode)
            for value in ("", "linux", "other\n", "lonewolf\nlinux\n"):
                mode_file.read_text.return_value = value
                with self.assertRaises(ValueError):
                    REAL_ACTIVE_MODE()
            mode_file.read_text.side_effect = FileNotFoundError()
            with self.assertRaises(ValueError):
                REAL_ACTIVE_MODE()

    def test_mode_change_stops_redirects(self):
        with patch.object(online, "active_mode", side_effect=["linux", "linux", "windows"]):
            result = self.scan([response(302, "Location: /final")])
        self.assertEqual(len(self.urls), 1)
        self.assertIn("mode changed", str(result))

    def test_resolved_local_addresses_are_refused(self):
        from types import SimpleNamespace
        import socket
        for host in ("127.0.0.1", "192.168.1.1", "10.0.0.1", "169.254.169.254", "0.0.0.0", "::1", "fc00::1", "::ffff:127.0.0.1"):
            address = SimpleNamespace(family=socket.AF_INET6 if ":" in host else socket.AF_INET, socktype=socket.SOCK_STREAM, protocol=socket.IPPROTO_TCP, addr=(host, 80))
            with patch.object(online.socket, "socket") as factory:
                self.assertEqual(online.open_public_socket(0, address), online.pycurl.SOCKET_BAD)
                factory.assert_not_called()
        address = SimpleNamespace(family=socket.AF_INET, socktype=socket.SOCK_STREAM, protocol=socket.IPPROTO_TCP, addr=("8.8.8.8", 80))
        with patch.object(online.socket, "socket") as factory:
            self.assertIs(online.open_public_socket(0, address), factory.return_value)

    def test_transport_selection_and_tor_failure(self):
        class Handle:
            def __init__(self):
                self.options = {}
            def setopt(self, option, value):
                self.options[option] = value
            def close(self):
                pass
        class Multi:
            error = False
            def add_handle(self, handle):
                self.handle = handle
            def remove_handle(self, handle):
                pass
            def perform(self):
                self.handle.options[online.pycurl.HEADERFUNCTION](b"HTTP/1.1 200 OK\r\n\r\n")
                return 0, 0
            def info_read(self):
                return (0, [], [(self.handle, online.pycurl.E_COULDNT_CONNECT, "Proxy unavailable")]) if self.error else (0, [self.handle], [])
            def close(self):
                pass
        for mode in ("linux", "windows", "lonewolf"):
            handle = Handle()
            with patch.object(online, "active_mode", return_value=mode), patch.object(online.pycurl, "Curl", return_value=handle), patch.object(online.pycurl, "CurlMulti", Multi), patch.dict("os.environ", {"ALL_PROXY": "socks5h://wrong.invalid:9999"}):
                online.transfer("https://example.org", threading.Event(), 1, "test", mode)
            self.assertEqual(handle.options[online.pycurl.PROXY], "socks5h://127.0.0.1:9050" if mode == "lonewolf" else "")
            self.assertEqual(online.pycurl.OPENSOCKETFUNCTION in handle.options, mode != "lonewolf")
            self.assertTrue(handle.options[online.pycurl.SSL_VERIFYPEER])
            self.assertEqual(handle.options[online.pycurl.SSL_VERIFYHOST], 2)
        handle = Handle()
        Multi.error = True
        with patch.object(online, "active_mode", return_value="lonewolf"), patch.object(online.pycurl, "Curl", return_value=handle) as factory, patch.object(online.pycurl, "CurlMulti", Multi):
            with self.assertRaisesRegex(ValueError, "lonewolf"):
                online.transfer("https://example.org", threading.Event(), 1, "test", "lonewolf")
            self.assertEqual(factory.call_count, 1)
            self.assertEqual(handle.options[online.pycurl.PROXY], "socks5h://127.0.0.1:9050")


if __name__ == "__main__":
    unittest.main()
