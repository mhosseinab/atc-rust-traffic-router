"""Recompute the S13 report from local samples and their recorded digests."""

import argparse
import json
from pathlib import Path

from manifest import dump, score


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    scored = score(args.manifest.parent, manifest)
    dump(args.out, scored)
    return int(scored["status"] == "failed")


if __name__ == "__main__":
    raise SystemExit(main())
