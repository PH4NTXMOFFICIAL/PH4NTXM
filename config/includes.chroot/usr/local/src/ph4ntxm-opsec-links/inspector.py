# Copyright (C) PH4NTXM
# Licensed under the GNU General Public License v3.0.

import ipaddress
import re
import unicodedata
from urllib.parse import unquote, unquote_plus, urlsplit

import idna


REDIRECT_KEYS = frozenset("url u uri target dest destination redirect redirect_url redirect_uri next continue return returnto return_url to".split())


def display_text(value):
    result = []
    for character in value:
        number = ord(character)
        if number < 32 or number == 127 or unicodedata.category(character) in ("Cf", "Cs", "Cc", "Zl", "Zp"):
            result.append(("\\x%02x" if number <= 255 else "\\u%04x" if number <= 65535 else "\\U%08x") % number)
        else:
            result.append(character)
    return "".join(result)


def inspect_url(raw):
    if not isinstance(raw, str):
        raise ValueError("Enter a URL as text.")
    if len(raw) > 16384:
        raise ValueError("URL exceeds the 16384 character limit. Inspect a shorter URL.")
    if not re.match(r"(?i)^https?://", raw):
        raise ValueError("Enter an explicit http:// or https:// URL without leading whitespace.")
    fields, findings, candidates = [], [], []

    def field(label, value):
        fields.append((label, display_text(str(value))))

    def finding(label, value):
        findings.append((label, display_text(str(value))))

    authority = re.split(r"[/?#]", raw.split("://", 1)[1], maxsplit=1)[0]
    if not authority:
        raise ValueError("URL has no authority. Enter a hostname after the scheme.")
    if any(c.isspace() or unicodedata.category(c) in ("Cc", "Cf", "Cs") for c in raw):
        finding("Whitespace or control characters", "Present in the original. URL parsers may remove or interpret these differently.")
    if "\\" in raw:
        finding("Backslashes", "Browser parsing may interpret backslashes as separators and differ from this inspection.")
    if "%" in authority:
        finding("Percent-encoded authority", "Authority contains percent signs. Host interpretation may differ after decoding.")
    if "@" in authority:
        finding("User information before @", "Text before the final @ is user information, not the destination hostname: " + authority.rsplit("@", 1)[0])
    host_port = authority.rsplit("@", 1)[-1]
    if host_port.startswith("["):
        closing = host_port.find("]")
        if closing < 0 or (host_port[closing + 1:] and not re.fullmatch(r":[0-9]+", host_port[closing + 1:])):
            raise ValueError("Invalid bracketed hostname or port. Use [IPv6-address]:port.")
    elif host_port.endswith(":"):
        raise ValueError("Explicit port is empty. Enter a port number or remove the colon.")
    try:
        parsed = urlsplit(raw)
        hostname, port = parsed.hostname, parsed.port
    except ValueError as error:
        raise ValueError("Invalid URL authority or port: " + str(error)) from None
    if not hostname:
        raise ValueError("URL has no hostname. Enter a hostname after the scheme.")
    field("Scheme", parsed.scheme.lower())
    field("Authority (original)", authority)
    field("Parsed hostname (not ownership or registrable domain)", hostname)
    if parsed.scheme.lower() == "http":
        finding("Plaintext HTTP", "The explicit scheme does not request TLS encryption.")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address:
        finding("IP literal", "Destination hostname is an IPv%d address." % address.version)
    else:
        if re.fullmatch(r"(?i)(?:0x[0-9a-f]+|[0-9]+)", hostname.rstrip(".").split(".")[-1]):
            finding("Numeric hostname ambiguity", "A browser may interpret this as an alternate IPv4 address. No DNS lookup was performed.")
        try:
            ascii_host = idna.encode(hostname, uts46=True, std3_rules=True).decode("ascii")
            unicode_host = idna.decode(ascii_host, uts46=True, std3_rules=True)
            field("Hostname ASCII (UTS46 / STD3)", ascii_host)
            field("Hostname Unicode (UTS46 / STD3)", unicode_host)
            if any(ord(c) > 127 for c in hostname) or "xn--" in hostname.lower():
                finding("Internationalized hostname", "Compare the ASCII and Unicode forms. Similar-looking characters do not establish ownership.")
            if hostname.lower() != ascii_host.lower():
                finding("Hostname normalization", "UTS46 normalization changes the hostname representation.")
        except idna.IDNAError as error:
            finding("Invalid IDNA hostname", "UTS46 / STD3 validation failed: " + str(error))
    if port is not None:
        field("Explicit port", port)
        if port != (443 if parsed.scheme.lower() == "https" else 80):
            finding("Nonstandard port", "Explicit port differs from the scheme's default.")
    for name, value in (("Path", parsed.path), ("Query", parsed.query), ("Fragment", parsed.fragment)):
        field(name + " (encoded)", value)
        if name == "Fragment":
            continue
        current = value
        for number in range(1, 4):
            decoded = unquote(current, errors="replace")
            if decoded == current:
                break
            field("%s decoded view %d (informational)" % (name, number), decoded)
            current = decoded
    parts = parsed.query.split("&") if parsed.query else []
    if len(parts) > 128:
        finding("Query limit", "Only the first 128 query fields were inspected.")
    if "+" in parsed.query:
        finding("Query plus handling", "Some servers treat + as a space in query values. Whole-query decoded views and explicit targets preserve +. The original URL is unchanged.")
    seen = set()
    for part in parts[:128]:
        key, separator, current = part.partition("=")
        key = unquote_plus(key, errors="replace")
        if key.lower() not in REDIRECT_KEYS:
            continue
        for number in range(4):
            if re.match(r"(?i)^https?://", current) or current.startswith("//"):
                if current not in seen and len(candidates) < 8:
                    label = "Embedded target (%s, %d decoding passes)" % (display_text(key), number)
                    if current.startswith("//"):
                        label += " — protocol-relative, scheme unspecified"
                    candidates.append((label, display_text(current)))
                    seen.add(current)
                break
            if number == 3:
                break
            decoded = unquote_plus(current, errors="replace") if number == 0 else unquote(current, errors="replace")
            if decoded == current:
                break
            current = decoded
    if candidates:
        finding("Embedded targets", "Candidates are query text, not an observed redirect chain. At most 8 targets and 3 decoding passes are shown.")
    return {"original": raw, "fields": fields, "findings": findings, "candidates": candidates, "summary": "Offline analysis of URL components, hostname representations, encoded values and embedded targets."}
