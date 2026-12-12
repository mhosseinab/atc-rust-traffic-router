"""Loopback-only wire probes for paired S13 workload cases."""

from dataclasses import dataclass
import http.client
import socket
import ssl
import struct
import sys


LOOPBACK = "127.0.0.1"
LIMIT = 1024 * 1024


@dataclass(frozen=True)
class HttpWire:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    certificate: bytes | None


def request_http(port, request, *, timeout=4, tls=None, server_name=None, address=LOOPBACK):
    """Call the identical listening path on both engines without DNS or redirects."""
    method = request.split(b" ", 1)[0].decode("ascii")
    with socket.create_connection((LOOPBACK, port), timeout, (address, 0)) as plain:
        if tls is None:
            return read_http(plain, request, method, None)
        with tls.wrap_socket(plain, server_hostname=server_name) as secure:
            return read_http(secure, request, method, secure.getpeercert(binary_form=True))


def read_http(sock, request, method, certificate):
    sock.sendall(request)
    with http.client.HTTPResponse(sock, method=method) as response:
        try:
            response.begin()
            payload = response.read(LIMIT + 1)
        except http.client.HTTPException as error:
            raise ValueError("invalid bounded HTTP response") from error
        if len(payload) > LIMIT:
            raise ValueError("HTTP response exceeded the local bound")
        return HttpWire(response.status, tuple(response.getheaders()), payload, certificate)


def validate_http(reply, expected):
    """Use the declared stable ordered headers and body from a pinned case."""
    relevant = {name.lower() for name, _ in expected.headers}
    selected = tuple((name, value) for name, value in reply.headers if name.lower() in relevant)
    if (reply.status, selected, reply.body, reply.certificate) != (
        expected.status, expected.headers, expected.body, expected.certificate
    ):
        raise ValueError("paired HTTP status, header, body or certificate mismatch")


def tls_context(ca_file):
    return ssl.create_default_context(cafile=str(ca_file))


def dns_probe(repo):
    """Use the pinned independent decoder directly, without an extra parser."""
    if str(repo / "oracle/cases/09") not in sys.path:
        sys.path.insert(0, str(repo / "oracle/cases/09"))
    from probe import decode, exact
    return decode, exact


class DnsWireMismatch(ValueError):
    def __init__(self, decoded, expected):
        super().__init__("ordered decoded DNS response or query ID mismatch")
        self.decoded = decoded
        self.expected = expected


def dns(decoder, port, query, expected, *, transport, timeout=4, additional_expected=()):
    decode, exact = decoder
    if transport == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((LOOPBACK, port))
            sock.sendall(query)
            packet = sock.recv(65535)
    elif transport == "tcp":
        with socket.create_connection((LOOPBACK, port), timeout) as sock:
            sock.sendall(struct.pack("!H", len(query)) + query)
            try:
                packet = exact(sock, int.from_bytes(exact(sock, 2), "big"))
            except EOFError as error:
                raise ValueError("short DNS response frame") from error
            if sock.recv(1):
                raise ValueError("bytes after one DNS response")
    else:
        raise ValueError(f"unknown DNS transport {transport}")
    try:
        decoded = decode(packet)
    except (IndexError, struct.error, UnicodeError) as error:
        raise ValueError("invalid DNS packet") from error
    identifier = int.from_bytes(query[:2], "big")
    envelopes = [{**value, "id": identifier} for value in (expected, *additional_expected)]
    if decoded not in envelopes:
        raise DnsWireMismatch(decoded, envelopes)
    return decoded
