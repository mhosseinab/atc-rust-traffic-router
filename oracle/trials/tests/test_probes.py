from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from copy import deepcopy
import json
from pathlib import Path
import socket
import struct
from threading import Thread
import unittest

from probes import HttpWire, dns, dns_probe, request_http, validate_http


ROOT = Path(__file__).resolve().parents[3]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "http://cache-a.example.test/a")
        self.send_header("X-Ordered", "a")
        self.send_header("X-Ordered", "b")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


class ProbeChecks(unittest.TestCase):
    def test_http_negative_changed_order_and_destination(self):
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as instance:
            worker = Thread(target=instance.serve_forever)
            worker.start()
            try:
                response = request_http(instance.server_port, b"GET /a HTTP/1.1\r\nHost: synthetic\r\nConnection: close\r\n\r\n")
            finally:
                instance.shutdown()
                worker.join()
        ordered = (("Location", "http://cache-a.example.test/a"), ("X-Ordered", "a"), ("X-Ordered", "b"))
        validate_http(response, HttpWire(302, ordered, b"", None))
        with self.assertRaises(ValueError):
            validate_http(response, HttpWire(302, (ordered[0], ordered[2], ordered[1]), b"", None))
        with self.assertRaises(ValueError):
            validate_http(response, HttpWire(302, (("Location", "http://cache-b.example.test/a"), *ordered[1:]), b"", None))

    def test_dns_changes_id_but_rejects_bad_ttl_or_id(self):
        envelope = json.loads((ROOT / "oracle/cases/09/java-dynamic-wire.jsonl").read_text().splitlines()[0])
        query = bytes.fromhex(envelope["request_hex"])
        wire_reply = bytes.fromhex(envelope["response_hex"])
        identifier = 49000
        expected = envelope["decoded"]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))

            def respond():
                received, address = server.recvfrom(1024)
                server.sendto(received[:2] + wire_reply[2:], address)
                received, address = server.recvfrom(1024)
                server.sendto(wire_reply, address)
                received, address = server.recvfrom(1024)
                server.sendto(received[:2] + wire_reply[2:], address)

            thread = Thread(target=respond)
            thread.start()
            parser = dns_probe(ROOT)
            request = struct.pack("!H", identifier) + query[2:]
            try:
                actual = dns(parser, server.getsockname()[1], request, expected, transport="udp")
                self.assertEqual(actual["id"], identifier)
                with self.assertRaises(ValueError):
                    dns(parser, server.getsockname()[1], request, expected, transport="udp")
                altered_ttl = deepcopy(expected)
                altered_ttl["answer"][0]["ttl"] += 1
                with self.assertRaises(ValueError):
                    dns(parser, server.getsockname()[1], request, altered_ttl, transport="udp")
            finally:
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
