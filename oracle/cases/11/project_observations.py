"""Verify disposable certificate fingerprints and produce stable S11 golden fields."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import ssl


CERTIFICATES = {101: "issuing", 102: "fallback", 103: "exact-a", 104: "exact-b", 105: "wildcard"}


def project(output):
    runtime = json.loads((output / "observations.json").read_bytes())
    config = json.loads((output / "config-observations.json").read_bytes())
    fingerprints = {}
    for serial, name in CERTIFICATES.items():
        der = ssl.PEM_cert_to_DER_cert((output / f"{name}.pem").read_text(encoding="ascii"))
        fingerprints[serial] = hashlib.sha256(der).hexdigest()
    for row in runtime["cases"]:
        if "chain" not in row:
            continue
        serials = []
        for item in row.pop("chain"):
            serial_value, fingerprint = item.split(":", 1)
            serial = int(serial_value)
            if fingerprints.get(serial) != fingerprint:
                raise ValueError(f"{row['case']}: chain fingerprint differs from its generated certificate")
            serials.append(serial)
        row["chain_serials"] = serials
    sanitized = [output / "observations.json", output / "config-observations.json",
                 output / "java.log", output / "generation.log", output / "config-probe/java.log"]
    for private_key in output.glob("*.key"):
        raw = private_key.read_bytes()
        for artifact in sanitized:
            observed = artifact.read_bytes()
            if raw in observed or base64.b64encode(raw) in observed:
                raise ValueError(f"Private key bytes appeared in {artifact.name}")
    return {"config": config, **runtime}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(json.dumps(project(args.output), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
