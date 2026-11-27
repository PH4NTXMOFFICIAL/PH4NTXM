# Copyright (C) PH4NTXM
# Licensed under the GNU General Public License v3.0.

import ipaddress
import re
import secrets
import socket
from pathlib import Path
import time
import unicodedata
from html.parser import HTMLParser
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import idna
import pycurl


MODE_FILE = Path("/run/ph4ntxm/mode")


def active_mode():
    try:
        value = MODE_FILE.read_text()
    except OSError as error:
        raise ValueError("Cannot read the active PH4NTXM mode. Online analysis was not started.") from error
    if value not in ("linux\n", "windows\n", "lonewolf\n"):
        raise ValueError("Unknown PH4NTXM mode. Online analysis was not started.")
    return value.rstrip("\n")


def route_description(mode):
    if mode == "lonewolf":
        return "Lone Wolf: Tor SOCKS with remote DNS. No direct fallback."
    if mode in ("linux", "windows"):
        return mode.capitalize() + ": system network and DNS, subject to the active firewall and Net Guard policy."
    raise ValueError("Unknown PH4NTXM mode.")


def open_public_socket(purpose, address):
    if address.family not in (socket.AF_INET, socket.AF_INET6):
        return pycurl.SOCKET_BAD
    try:
        destination = ipaddress.ip_address(address.addr[0])
        if not destination.is_global:
            return pycurl.SOCKET_BAD
        return socket.socket(address.family, address.socktype, address.protocol)
    except (OSError, ValueError):
        return pycurl.SOCKET_BAD


class Cancelled(Exception):
    pass


class TitleParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.inside = False
        self.done = False
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag == "title" and not self.done:
            self.inside = True

    def handle_endtag(self, tag):
        if tag == "title" and self.inside:
            self.inside = False
            self.done = True

    def handle_data(self, data):
        if self.inside and not self.done:
            self.parts.append(data)


def network_url(raw):
    if len(raw) > 16384 or not re.match(r"(?i)^https?://", raw):
        raise ValueError("Online inspection requires an explicit HTTP(S) URL under 16,385 characters.")
    if "\\" in raw or any(c.isspace() or unicodedata.category(c) in ("Cc", "Cf", "Cs") for c in raw):
        raise ValueError("Remove whitespace, controls or backslashes before online inspection.")
    parsed = urlsplit(raw)
    if not parsed.hostname or "@" in parsed.netloc or "%" in parsed.netloc:
        raise ValueError("Online inspection refuses credentials and encoded authority. Inspect this URL offline.")
    port = parsed.port
    if parsed.netloc.startswith("[") and not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", parsed.netloc):
        raise ValueError("Invalid bracketed hostname or port.")
    if parsed.netloc.endswith(":"):
        raise ValueError("An explicit port cannot be empty.")
    host = parsed.hostname
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        host = idna.encode(host, uts46=True, std3_rules=True).decode("ascii")
        last = host.rstrip(".").split(".")[-1]
        if re.fullmatch(r"(?i)(?:0x[0-9a-f]+|[0-9]+)", last):
            raise ValueError("Ambiguous numeric hostnames cannot be contacted.")
        if host.rstrip(".").lower() == "localhost" or host.lower().endswith((".localhost", ".local", ".internal")):
            raise ValueError("Local destinations cannot be contacted.")
    else:
        if not address.is_global:
            raise ValueError("Private, loopback and reserved addresses cannot be contacted.")
        host = "[" + str(address) + "]" if address.version == 6 else str(address)
    authority = host + (":" + str(port) if port is not None else "")
    return urlunsplit((parsed.scheme.lower(), authority, quote(parsed.path, safe="/%:@!$&'()*+,;=-._~"), quote(parsed.query, safe="/%?:@!$&'()*+,;=-._~"), ""))


def transfer(url, cancel, timeout, identity, mode):
    headers, body = bytearray(), bytearray()
    limited = False
    header_limit = False

    def receive_header(data):
        nonlocal header_limit
        if len(headers) + len(data) > 65536:
            header_limit = True
            return 0
        headers.extend(data)
        return len(data)

    def receive_body(data):
        nonlocal limited
        remaining = 65536 - len(body)
        body.extend(data[:remaining])
        if len(data) > remaining:
            limited = True
            return 0
        return len(data)

    handle = pycurl.Curl()
    multi = pycurl.CurlMulti()
    try:
        handle.setopt(pycurl.URL, url)
        if mode == "lonewolf":
            handle.setopt(pycurl.PROXY, "socks5h://127.0.0.1:9050")
            handle.setopt(pycurl.PROXYUSERPWD, identity + ":opsec-links")
        elif mode in ("linux", "windows"):
            handle.setopt(pycurl.PROXY, "")
            handle.setopt(pycurl.OPENSOCKETFUNCTION, open_public_socket)
        else:
            raise ValueError("Unknown PH4NTXM mode.")
        handle.setopt(pycurl.NOPROXY, "")
        handle.setopt(pycurl.PROTOCOLS, pycurl.PROTO_HTTP | pycurl.PROTO_HTTPS)
        handle.setopt(pycurl.FOLLOWLOCATION, False)
        handle.setopt(pycurl.SSL_VERIFYPEER, True)
        handle.setopt(pycurl.SSL_VERIFYHOST, 2)
        handle.setopt(pycurl.NOSIGNAL, True)
        handle.setopt(pycurl.CONNECTTIMEOUT_MS, min(10000, max(1, int(timeout * 1000))))
        handle.setopt(pycurl.TIMEOUT_MS, max(1, int(timeout * 1000)))
        handle.setopt(pycurl.RANGE, "0-65535")
        handle.setopt(pycurl.USERAGENT, "PH4NTXM-OpSec-Links/1")
        handle.setopt(pycurl.HTTPHEADER, ["Accept: text/html,application/xhtml+xml,*/*;q=0.1"])
        handle.setopt(pycurl.HEADERFUNCTION, receive_header)
        handle.setopt(pycurl.WRITEFUNCTION, receive_body)
        multi.add_handle(handle)
        deadline = time.monotonic() + timeout + 1
        while True:
            if cancel.is_set():
                raise Cancelled()
            if active_mode() != mode:
                raise ValueError("PH4NTXM mode changed. Start a new analysis in the active mode.")
            if time.monotonic() >= deadline:
                raise ValueError("Online request timed out.")
            result, active = multi.perform()
            if result == pycurl.E_CALL_MULTI_PERFORM:
                continue
            if not active:
                break
            multi.select(0.1)
        queued, successful, failed = multi.info_read()
        if header_limit:
            raise ValueError("Server returned oversized HTTP headers.")
        if failed and not (limited and failed[0][1] == pycurl.E_WRITE_ERROR):
            raise ValueError("Request failed in " + mode + " mode: " + failed[0][2] + ". If Net Guard is enabled, approve OpSec Links and retry. Local and reserved destination addresses are refused.")
        return bytes(headers + body), limited
    finally:
        multi.remove_handle(handle)
        handle.close()
        multi.close()


def response_parts(data):
    while True:
        end = data.find(b"\r\n\r\n")
        if end < 0 or end > 65536:
            raise ValueError("Server returned missing or oversized HTTP headers.")
        lines = data[:end].decode("iso-8859-1").split("\r\n")
        match = re.match(r"^HTTP/\S+ ([0-9]{3})(?: |$)", lines[0])
        if not match:
            raise ValueError("Server returned an invalid HTTP response.")
        status = int(match.group(1))
        data = data[end + 4:]
        if 100 <= status < 200 and status != 101:
            continue
        headers = {}
        for line in lines[1:]:
            name, separator, value = line.partition(":")
            if separator:
                headers.setdefault(name.lower(), []).append(value.strip())
        return status, headers, data[:65536]


def analyze_online(raw, cancel, fetch=None):
    mode = active_mode()
    fetch = (lambda url, event, timeout, identity: transfer(url, event, timeout, identity, mode)) if fetch is None else fetch
    current = network_url(raw)
    identity = secrets.token_hex(16)
    deadline = time.monotonic() + 60
    seen, details = set(), [("Route", route_description(mode)), ("Request", "GET with a bounded response. No cookies, credentials, JavaScript or subresources.")]
    for hop in range(9):
        if cancel.is_set():
            raise Cancelled()
        if current in seen:
            details.append(("Stopped", "Redirect loop detected."))
            return details
        seen.add(current)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            details.append(("Stopped", "The 60 second analysis limit was reached."))
            return details
        try:
            if active_mode() != mode:
                raise ValueError("PH4NTXM mode changed. Start a new analysis in the active mode.")
            data, limited = fetch(current, cancel, min(15, remaining), identity)
            status, headers, body = response_parts(data)
        except (ValueError, OSError) as error:
            details.append(("Request failed", current + "\n" + str(error)))
            return details
        details.append(("Response %d" % (hop + 1), current + "\nHTTP " + str(status) + (" · TLS certificate and hostname verified" if current.startswith("https:") else " · Unencrypted HTTP")))
        for name in ("content-type", "content-length", "content-disposition", "strict-transport-security", "content-security-policy", "x-content-type-options", "referrer-policy"):
            if name in headers:
                details.append((name, "\n".join(headers[name])))
        locations = headers.get("location", [])
        if status in (301, 302, 303, 307, 308) and locations:
            details.append(("Location", "\n".join(locations)))
            if len(locations) != 1:
                details.append(("Stopped", "Ambiguous multiple Location headers."))
                return details
            if hop == 8:
                details.append(("Stopped", "The limit of 8 redirects was reached."))
                return details
            try:
                target = network_url(urljoin(current, locations[0]))
            except (ValueError, idna.IDNAError) as error:
                details.append(("Stopped before redirect", str(error)))
                return details
            if current.startswith("https:") and target.startswith("http:"):
                details.append(("Stopped before redirect", "HTTPS would be downgraded to unencrypted HTTP: " + target))
                return details
            current = target
            continue
        details.append(("Final response URL", current))
        if limited:
            details.append(("Response limit", "Only a bounded response was read. The page may be incomplete."))
        content_type = headers.get("content-type", [""])[0].lower()
        if "text/html" in content_type or "application/xhtml+xml" in content_type:
            charset = re.search(r"charset\s*=\s*[\"']?([a-zA-Z0-9._-]+)", content_type)
            try:
                text = body.decode(charset.group(1) if charset else "utf-8", "replace")
            except LookupError:
                text = body.decode("utf-8", "replace")
            parser = TitleParser()
            parser.feed(text)
            title = " ".join("".join(parser.parts).split())[:512]
            if title:
                details.append(("Page title (untrusted server text)", title))
        details.append(("Scope", "HTTP response chain, final response URL, TLS verification, selected response headers and available page title from bounded GET requests."))
        return details
