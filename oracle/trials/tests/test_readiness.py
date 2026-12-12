from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from probes import DnsWireMismatch, HttpWire
from readiness import CLIENT, EXPECTED_FEDERATION, TARGET, management_federation, wait_for_dns_federation


def response(payload, *, status=200, media="application/json", client=CLIENT):
    document = {"requestIp": client, "locationByFederation": payload, "locationByGeo": "not found"}
    return HttpWire(status, (("Content-Type", media),), json.dumps(document).encode(), None)


class FederationReadiness(unittest.TestCase):
    def test_exact_management_mapping(self):
        self.assertEqual(management_federation(response(EXPECTED_FEDERATION)), EXPECTED_FEDERATION)
        self.assertIsNone(management_federation(response("not found")))
        self.assertIsNone(management_federation(response(None, status=503)))

        for replacement in (-1, 30.0, "30"):
            incorrect = deepcopy(EXPECTED_FEDERATION)
            incorrect[0]["federationMappings"][0]["ttl"] = replacement
            with self.assertRaisesRegex(ValueError, "different service or mapping"):
                management_federation(response(incorrect))

        wrong_service = deepcopy(EXPECTED_FEDERATION)
        wrong_service[0]["deliveryService"] = "wrong"
        wrong_cname = deepcopy(EXPECTED_FEDERATION)
        wrong_cname[0]["federationMappings"][0]["cname"] = "wrong.example.test."
        for invalid in (response(wrong_service), response(wrong_cname), response(None)):
            with self.assertRaisesRegex(ValueError, "different service or mapping"):
                management_federation(invalid)
        with self.assertRaisesRegex(ValueError, "synthetic client"):
            management_federation(response(EXPECTED_FEDERATION, client="192.0.2.1"))
        with self.assertRaisesRegex(ValueError, "HTTP response"):
            management_federation(response(EXPECTED_FEDERATION, media="text/html"))

    @patch("readiness.sleep")
    @patch("readiness.federation_case")
    @patch("readiness.request_http")
    def test_management_acceptance_precedes_exact_wire_and_records_mismatch(self, http, make_dns, _):
        http.side_effect = [response("not found"), response(EXPECTED_FEDERATION)]
        expected = {"answer": [{"type": "CNAME", "value": TARGET}]}
        actual = {"answer": [{"type": "A", "value": "192.0.2.90"}]}
        probe = Mock(side_effect=[DnsWireMismatch(actual, [expected]), TARGET])
        make_dns.return_value = Mock(name="case", run=probe)
        make_dns.return_value.name = "federation-cname"
        with TemporaryDirectory() as output:
            artifact = Path(output) / "readiness.json"
            evidence = wait_for_dns_federation(Path("."), {"management": 1, "dns_udp": 2}, "dns_udp", artifact)
            self.assertEqual(json.loads(artifact.read_bytes()), evidence)
        self.assertEqual([attempt["result"] for attempt in evidence["attempts"]],
                         ["pending", "accepted", "wire_mismatch", "accepted"])
        self.assertEqual(evidence["attempts"][2]["decoded"], actual)
        self.assertEqual(evidence["attempts"][2]["expected"], [expected])
        self.assertEqual(evidence["accepted_target"], TARGET)
        make_dns.assert_called_once_with(Path("."), 2, "udp", TARGET)

    @patch("readiness.federation_case")
    @patch("readiness.request_http", return_value=response("not found"))
    def test_missing_management_mapping_fails_readiness(self, _, make_dns):
        make_dns.return_value.name = "federation-cname"
        ticks = [0]

        def advance(seconds):
            ticks[0] += int(seconds * 1_000_000_000)

        with (TemporaryDirectory() as output,
              patch("readiness.monotonic_ns", side_effect=lambda: ticks[0]),
              patch("readiness.sleep", side_effect=advance)):
            artifact = Path(output) / "readiness.json"
            with self.assertRaisesRegex(ValueError, "did not become ready"):
                wait_for_dns_federation(Path("."), {"management": 1, "dns_tcp": 2}, "dns_tcp", artifact,
                                        timeout=0.005)
            evidence = json.loads(artifact.read_bytes())
        self.assertIsNone(evidence["accepted_target"])
        self.assertEqual([attempt["result"] for attempt in evidence["attempts"]], ["pending"])
        make_dns.return_value.run.assert_not_called()
