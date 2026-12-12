#!/usr/bin/env python3
"""Package an existing Traffic Router lab executable for an offline rehearsal."""

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tomllib

SCOPE = "synthetic-loopback-only"
EXE = "bin/traffic-router-lab"
LOCK = "Cargo.lock"
SBOM = "sbom.spdx.json"
MANIFEST = "manifest.json"
NOTICE = "THIRD-PARTY-NOTICES.json"
LIMIT = 64 * 1024 * 1024
DIGEST = re.compile(r"[a-f0-9]{64}")


def command(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd)


def identity(repo, revision="HEAD"):
    return command("git", "rev-parse", revision, cwd=repo).decode().strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def notices_for(package):
    base = Path(package["manifest_path"]).parent
    prefixes = ("license", "licence", "notice", "copying", "copyright", "unlicense")
    files = [
        path for path in base.rglob("*")
        if path.name.lower().startswith(prefixes) and not path.is_symlink() and path.is_file()
    ]
    if package["license_file"]:
        license = base / package["license_file"]
        if not license.is_symlink() and license.is_file() and license.resolve().is_relative_to(base):
            files.append(license)
    return {path.relative_to(base).as_posix(): path.read_bytes() for path in sorted(set(files))}


def dependency_data(repo, executable, source, lock):
    rustc = command("rustc", "-vV").decode().splitlines()
    host = next(line.split(": ", 1)[1] for line in rustc if line.startswith("host: "))
    metadata = json.loads(command("cargo", "metadata", "--offline", "--locked", "--format-version",
                                  "1", "--filter-platform", host,
                                  "--manifest-path", str(repo / "rust/Cargo.toml"), cwd=repo))
    locked = {(p["name"], p["version"], p.get("source")): p for p in tomllib.loads(lock.decode())["package"]}
    resolved = metadata["resolve"]
    package_index = {package["id"]: package for package in metadata["packages"]}
    edges = {
        node["id"]: {dep["pkg"] for dep in node["deps"]
                     if any(kind["kind"] != "dev" for kind in dep["dep_kinds"])}
        for node in resolved["nodes"]
    }
    package_ids = set()
    remaining = [resolved["root"]]
    while remaining:
        package_id = remaining.pop()
        if package_id not in package_ids:
            package_ids.add(package_id)
            remaining.extend(edges[package_id])

    def coordinates(package_id):
        entry = package_index[package_id]
        return entry["name"], entry["version"], entry["source"] or ""

    package_ids = sorted(package_ids, key=coordinates)
    identifiers = {package_id: f"SPDXRef-Component-{index}" for index, package_id in enumerate(package_ids)}
    document = "SPDXRef-DOCUMENT"
    root_id = identifiers[resolved["root"]]
    components = []
    notice_index = []
    entries = {}
    relations = [{"spdxElementId": document, "relationshipType": "DESCRIBES", "relatedSpdxElement": root_id}]
    for package_id in package_ids:
        package = package_index[package_id]
        name, version, _ = coordinates(package_id)
        package_ref = identifiers[package_id]
        root = package_id == resolved["root"]
        license = package["license"]
        bundled = {} if root else notices_for(package)
        prefix = f"notices/{package_ref}"
        entries.update({f"{prefix}/{path}": contents for path, contents in bundled.items()})
        notice_index.append({"name": name, "version": version, "declared": license,
                             "paths": [f"{prefix}/{path}" for path in bundled]})
        component = {
            "SPDXID": package_ref,
            "name": name,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": license.replace("/", " OR ") if license else "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
        checksum = (sha(executable) if root else
                    locked[(name, version, package["source"])].get("checksum"))
        if checksum:
            component["checksums"] = [{"algorithm": "SHA256", "checksumValue": checksum}]
        components.append(component)
        relations.extend({"spdxElementId": package_ref, "relationshipType": "DEPENDS_ON",
                          "relatedSpdxElement": identifiers[dep]}
                         for dep in sorted(edges[package_id], key=coordinates))

    created = int(command("git", "show", "-s", "--format=%ct", source, cwd=repo))
    export_name = "traffic-router-lab"
    document_id = sha(encode([SCOPE, source, host, sha(executable), sha(lock), notice_index]))
    entries[SBOM] = encode({
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": document,
        "name": export_name,
        "documentNamespace": f"https://example.invalid/{export_name}/{document_id}",
        "creationInfo": {"creators": ["Tool: package_lab"],
                         "created": datetime.fromtimestamp(created, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
        "packages": components, "relationships": relations,
    })
    entries[NOTICE] = encode(notice_index)
    return entries, rustc


def seal(args):
    repo = args.repo.resolve()
    output = args.out.resolve()
    if output.is_relative_to(repo):
        raise ValueError("use an output file outside the source checkout")
    if command("git", "status", "--porcelain", "--untracked-files=normal", cwd=repo):
        raise ValueError("use a clean committed source checkout")
    source = identity(repo)
    lock = command("git", "show", "HEAD:rust/Cargo.lock", cwd=repo)
    executable = args.binary.read_bytes()
    if not executable.startswith(b"\x7fELF"):
        raise ValueError("use the Linux lab executable")
    entries, rustc = dependency_data(repo, executable, source, lock)
    entries.update({EXE: executable, LOCK: lock})
    manifest = {
        "scope": SCOPE,
        "build_provenance": "existing executable with caller-supplied source association",
        "source_commit": source,
        "source_tree": identity(repo, "HEAD^{tree}"),
        "rust_tree": identity(repo, "HEAD:rust"),
        "packager_rustc": rustc,
        "packager_cargo": command("cargo", "--version").decode().strip(),
        "native_runtime_sonames": re.findall(r"\(NEEDED\).*?\[([^]]+)\]",
                                            command("readelf", "-d", str(args.binary)).decode()),
        "files": {name: sha(data) for name, data in entries.items()},
    }
    entries[MANIFEST] = encode(manifest)
    if sum(map(len, entries.values())) > LIMIT:
        raise ValueError("package payload exceeds its local rehearsal size limit")
    with output.open("xb") as destination, gzip.GzipFile(
        filename="", mode="wb", fileobj=destination, mtime=0
    ) as compressed, tarfile.open(fileobj=compressed, mode="w") as archive:
        for name, data in sorted(entries.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name == EXE else 0o644
            archive.addfile(info, BytesIO(data))
    return {"package_sha256": sha(output.read_bytes()), "component_count": len(json.loads(entries[SBOM])["packages"]),
            "scope": SCOPE, "source_commit": source, "source_tree": manifest["source_tree"],
            "build_provenance": manifest["build_provenance"],
            "binary_sha256": sha(executable), "lock_sha256": sha(lock)}


def verify(args):
    if not DIGEST.fullmatch(args.sha256):
        raise ValueError("expected a SHA-256 anchor from independent evidence")
    if args.package.stat().st_size > LIMIT or sha(args.package.read_bytes()) != args.sha256:
        raise ValueError("package SHA-256 differs from the external anchor")
    entries = {}
    remaining = LIMIT
    with tarfile.open(args.package, "r:gz") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            expected_mode = 0o755 if member.name == EXE else 0o644
            if (not member.isfile() or path.is_absolute() or ".." in path.parts
                or str(path) != member.name or member.name in entries
                or (member.uid, member.gid, member.mtime, member.mode) != (0, 0, 0, expected_mode)
                or not 0 <= member.size <= remaining):
                raise ValueError(f"invalid archive member: {member.name}")
            remaining -= member.size
            entries[member.name] = archive.extractfile(member).read()
    manifest = json.loads(entries.pop(MANIFEST))
    if (set((EXE, LOCK, NOTICE, SBOM)).difference(entries)
        or manifest["scope"] != SCOPE or manifest["source_commit"] != args.commit
        or manifest["source_tree"] != args.tree
        or manifest["files"] != {name: sha(data) for name, data in entries.items()}):
        raise ValueError("source binding or archive member hashes do not match")
    sbom = json.loads(entries[SBOM])
    components = sbom["packages"]
    notices = json.loads(entries[NOTICE])
    notice_files = [path for item in notices for path in item["paths"]]
    if (sbom["spdxVersion"] != "SPDX-2.3" or
        {(item["name"], item["versionInfo"]) for item in components}
        != {(item["name"], item["version"]) for item in notices}
        or sorted(notice_files) != sorted(name for name in entries if name.startswith("notices/"))):
        raise ValueError("SBOM and notice payload disagree")
    return {"package_sha256": args.sha256, "source_commit": args.commit, "scope": SCOPE,
            "component_count": len(components), "notice_file_count": len(notice_files)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="action", required=True)
    pack = modes.add_parser("pack")
    pack.add_argument("--repo", type=Path, required=True)
    pack.add_argument("--binary", type=Path, required=True)
    pack.add_argument("--out", type=Path, required=True)
    check = modes.add_parser("verify")
    check.add_argument("--package", type=Path, required=True)
    for name in ("sha256", "commit", "tree"):
        check.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    try:
        result = seal(args) if args.action == "pack" else verify(args)
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"package check failed: {error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
