"""Independent, fixture-specific validation of signed Java DNS wire replies."""

import argparse
import base64
import json
import struct
from collections import defaultdict
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

A, NS, SOA, AAAA, SIG, NSEC, DNSKEY, CNAME, OPT = 1, 2, 6, 28, 46, 47, 48, 5, 41


def name(packet, offset):
    start = end = None
    labels = []
    while True:
        length = packet[offset]
        if length == 0:
            return tuple(labels), (end if end is not None else offset + 1)
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack_from('!H', packet, offset)[0] & 0x3FFF
            assert pointer < offset and (start is None or pointer < start)
            if end is None:
                end = offset + 2
            offset = start = pointer
        else:
            offset += 1
            labels.append(packet[offset:offset + length].lower())
            offset += length


def nw(labels):
    return b''.join(bytes([len(label)]) + label for label in labels) + b'\x00'


def message(path):
    data = path.read_bytes()
    _, flags, qcount, *sizes = struct.unpack_from('!HHHHHH', data)
    assert qcount == 1
    question, offset = name(data, 12)
    qtype, _ = struct.unpack_from('!HH', data, offset)
    offset += 4
    sections = []
    for size in sizes:
        records = []
        for _ in range(size):
            owner, offset = name(data, offset)
            kind, cls, ttl, length = struct.unpack_from('!HHIH', data, offset)
            begin = offset + 10
            offset = begin + length
            raw = data[begin:offset]
            if kind in (NS, CNAME, NSEC) and length:
                target, tail = name(data, begin)
                raw = nw(target) + data[tail:offset]
            elif kind == SOA:
                master, tail = name(data, begin)
                mailbox, tail = name(data, tail)
                raw = nw(master) + nw(mailbox) + data[tail:offset]
            elif kind == SIG:
                signer, tail = name(data, begin + 18)
                raw = data[begin:begin + 18] + nw(signer) + data[tail:offset]
            if kind != OPT:
                records.append((owner, kind, cls, ttl, raw))
        sections.append(records)
    assert offset == len(data)
    return flags & 15, question, qtype, sections


def rr_name(labels):
    return ".".join(label.decode("ascii") for label in labels) + "."


def summarize_capture(directory):
    summary = {}
    for case in ("key", "positive", "positive-no-do", "wildcard", "nodata", "nxdomain", "empty-nonterminal", "sigonly"):
        rcode, question, qtype, sections = message(directory / f"{case}.wire")
        rows = []
        for section in sections[:2]:
            rendered = []
            for owner, kind, _, ttl, raw in section:
                row = {"owner": rr_name(owner), "type": kind, "ttl": ttl}
                if kind == SIG:
                    covered, algorithm, labels, original_ttl, expires, starts, _ = struct.unpack_from("!HBBIIIH", raw)
                    signer, _ = name(raw, 18)
                    row["signature"] = {"covered": covered, "algorithm": algorithm, "labels": labels,
                                        "original_ttl": original_ttl, "expires": expires, "starts": starts,
                                        "signer": rr_name(signer)}
                elif kind == NSEC:
                    successor, end = name(raw, 0)
                    row["next"] = rr_name(successor)
                    row["bitmap"] = raw[end:].hex()
                elif kind == DNSKEY:
                    row["flags"], row["protocol"], row["algorithm"] = struct.unpack_from("!HBB", raw)
                rendered.append(row)
            rows.append(rendered)
        # Java sorts DNSKEY RDATA including the random public key; use role flags
        # as the stable order when comparing the normalized key inventory.
        if case == "key":
            rows[0].sort(key=lambda row: (row["type"], row.get("flags", 0)))
        summary[case] = {"rcode": rcode, "qname": rr_name(question), "qtype": qtype,
                         "answer": rows[0], "authority": rows[1]}
    return summary


def tag(key):
    total = sum(byte << (8 if index % 2 == 0 else 0) for index, byte in enumerate(key))
    return (total + (total >> 16)) & 0xFFFF


def rsa_key(key):
    assert key[2:4] == b'\x03\x08'
    endpoint = key[4] + 5
    assert endpoint > 5
    e = int.from_bytes(key[5:endpoint], 'big')
    n = int.from_bytes(key[endpoint:], 'big')
    return rsa.RSAPublicNumbers(e, n).public_key()


def validate(sections, keys, now, require_sets=True):
    data = defaultdict(list)
    signatures = []
    for records in sections:
        for owner, kind, cls, ttl, raw in records:
            if kind == SIG:
                signatures.append((owner, cls, raw))
            else:
                data[owner, kind, cls].append((ttl, raw))
    validated = set()
    for owner, cls, raw in signatures:
        covered, algorithm, labels, original_ttl, expires, starts, key_tag = struct.unpack_from('!HBBIIIH', raw)
        signer, end = name(raw, 18)
        assert algorithm == 8
        assert starts <= now <= expires, f'outside signature window: {starts} <= {now} <= {expires}'
        if len(owner) == labels:
            canonical_owner = owner
        else:
            assert len(owner) > labels
            canonical_owner = (b'*',) + owner[-labels:]
        identifier = (owner, covered, cls)
        if identifier not in data and not require_sets:
            continue
        records = sorted({entry for ttl, entry in data[identifier] if ttl <= original_ttl})
        assert records, f'no covered RRset for {identifier}'
        payload = raw[:end] + b''.join(nw(canonical_owner) + struct.pack('!HHIH', covered, cls, original_ttl, len(entry)) + entry for entry in records)
        public_key = rsa_key(keys[signer, key_tag])
        public_key.verify(raw[end:], payload, padding.PKCS1v15(), hashes.SHA256())
        validated.add(identifier)
    if require_sets:
        assert validated == data.keys(), f'unvalidated sets {set(data) - validated}'
    return validated, data


def includes_interval(owner, after, denied):
    first, end, target = tuple(reversed(owner)), tuple(reversed(after)), tuple(reversed(denied))
    return first < target < end if first < end else target > first or target < end


def bitmap_has(data, kind):
    offset = 0
    while offset < len(data):
        window, length = data[offset:offset + 2]
        start = offset + 2
        byte, bit = divmod(kind % 256, 8)
        if window == kind // 256 and byte < length:
            return bool(data[start + byte] & (0x80 >> bit))
        offset = start + length
    return False


def trusted_keys(path, anchor, now):
    origin = (b's9', b'example', b'test')
    rcode, question, _, sections = message(path)
    assert question == origin and rcode == 0
    assert anchor[:2] == b'\x01\x01' and len(anchor) > 4
    raw_set = [rr for rr in sections[0] if rr[0] == origin and rr[1] == DNSKEY]
    signatures = [rr for rr in sections[0] if rr[0] == origin and rr[1] == SIG
                  and struct.unpack_from('!H', rr[-1], 16)[0] == tag(anchor)]
    assert len(signatures) == 1 and anchor in [rr[-1] for rr in raw_set], 'trust anchor missing from DNSKEY response'
    validate([raw_set + signatures], {(origin, tag(anchor)): anchor}, now)
    keys = {(origin, tag(rr[-1])): rr[-1] for rr in raw_set}
    assert len(keys) == len(raw_set), 'DNSKEY tag collision'
    return origin, keys


def verify_rollover(directory, origin, anchor, previous_keys, now):
    new_anchor = base64.b64decode((directory / 'trust-anchor-rotated.rdata').read_text())
    assert anchor != new_anchor
    _, overlap_with_old = trusted_keys(directory / 'overlap-key.wire', anchor, now)
    _, overlap_with_new = trusted_keys(directory / 'overlap-key.wire', new_anchor, now)
    _, rotated_keys = trusted_keys(directory / 'rotated-key.wire', new_anchor, now)
    assert len(overlap_with_old) == 4 and len(rotated_keys) == 2
    assert overlap_with_old == overlap_with_new == {**previous_keys, **rotated_keys}
    assert not (rotated_keys.keys() & previous_keys.keys())
    for case, keys in (('overlap', overlap_with_old), ('rotated', rotated_keys), ('pinned', previous_keys)):
        filename = 'pinned-positive-after-rotation.wire' if case == 'pinned' else f'{case}-positive.wire'
        rcode, question, _, sections = message(directory / filename)
        assert question == (b'alpha',) + origin and rcode == 0
        validate(sections, keys, now)
        zsk_tags = {key_tag for (_, key_tag), key in keys.items() if key[:2] == b'\x01\x00'}
        signature_tags = {struct.unpack_from('!H', raw, 16)[0] for _, kind, _, _, raw in sections[0] if kind == SIG}
        assert signature_tags == zsk_tags
    try:
        trusted_keys(directory / 'rotated-key.wire', anchor, now)
    except AssertionError as error:
        assert str(error) == 'trust anchor missing from DNSKEY response'
    else:
        raise AssertionError('rotated response accepted retired anchor')
    print('rollover verified old, overlapping, rotated, and pinned views; retired anchor rejected')


def verify_run(directory, now, require_wildcard_proof):
    anchor = base64.b64decode((directory / 'trust-anchor.rdata').read_text())
    origin, keys = trusted_keys(directory / 'key.wire', anchor, now)
    assert len(keys) == 2
    print(f'DNSKEY RRset validated against explicit KSK tag {tag(anchor)}')
    for label in ('positive', 'wildcard', 'nodata', 'nxdomain'):
        rcode, question, qtype, sections = message(directory / f'{label}.wire')
        validated, records = validate(sections, keys, now)
        if label == 'positive':
            assert rcode == 0 and records[question, A, 1][0][1] == b'\xc0\x00\x02\x01'
        elif label == 'wildcard':
            assert rcode == 0 and records[question, A, 1][0][1] == b'\xc0\x00\x02\x63'
            label_counts = [raw[3] for owner, kind, _, _, raw in sections[0]
                            if owner == question and kind == SIG and int.from_bytes(raw[:2], 'big') == A]
            assert label_counts and all(labels < len(question) for labels in label_counts)
            for labels in label_counts:
                next_closer = question[-(labels + 1):]
                if not any(includes_interval(owner, name(raw, 0)[0], next_closer)
                           for owner, kind, _, _, raw in sections[1] if kind == NSEC):
                    detail = 'wildcard signature validates, next-closer denial proof missing'
                    if require_wildcard_proof:
                        raise AssertionError(detail)
                    print(detail)
        elif label == 'nodata':
            assert rcode == 0 and not sections[0]
            _, nsec = records[question, NSEC, 1][0]
            _, end = name(nsec, 0)
            assert not bitmap_has(nsec[end:], qtype) and not bitmap_has(nsec[end:], CNAME)
        else:
            assert rcode == 3 and not sections[0]
            intervals = [(owner, name(record, 0)[0]) for (owner, kind, _), [(_, record)] in records.items() if kind == NSEC]
            assert any(includes_interval(*pair, question) for pair in intervals)
            assert any(includes_interval(*pair, (b'*',) + origin) for pair in intervals)
        print(f'{label} rcode={rcode}, validated_rrsets={len(validated)}')
        if label == 'nxdomain':
            # Keep all headers equal and change one public signature byte.
            mutated = [[rr[:-1] + (rr[-1][:-1] + bytes([rr[-1][-1] ^ 1]),) if section is sections[1] and rr[1] == SIG else rr for rr in section] for section in sections]
            try:
                validate(mutated, keys, now)
            except InvalidSignature:
                print('negative control rejected altered denial signature')
            else:
                raise AssertionError('mutated denial validated')


def verify_java_extras(directory, now):
    anchor = base64.b64decode((directory / 'trust-anchor.rdata').read_text())
    origin, keys = trusted_keys(directory / 'key.wire', anchor, now)
    verify_rollover(directory, origin, anchor, keys, now)
    rcode, question, _, sections = message(directory / 'empty-nonterminal.wire')
    assert rcode == 3 and not sections[0]
    validate(sections, keys, now)
    endpoints = [name(raw, 0)[0] for _, kind, _, _, raw in sections[1] if kind == NSEC]
    assert any(len(endpoint) > len(question) and endpoint[-len(question):] == question for endpoint in endpoints)
    print('pinned Java signs an NXDOMAIN for an empty nonterminal whose descendant is in its NSEC chain')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--epoch', type=int, required=True)
    parser.add_argument('--require-wildcard-proof', action='store_true')
    parser.add_argument('--check-java-expected', type=Path)
    args = parser.parse_args()
    verify_run(args.capture, args.epoch, args.require_wildcard_proof)
    if args.check_java_expected:
        verify_java_extras(args.capture, args.epoch)
        observed = summarize_capture(args.capture)
        expected = json.loads(args.check_java_expected.read_text())
        for case, wanted in expected.items():
            if observed.get(case) != wanted:
                raise AssertionError(f"different normalized Java observation for {case}: {observed.get(case)}")
        assert observed.keys() == expected.keys()
        print(f"matched {len(observed)} normalized Java wire observations")


if __name__ == '__main__':
    main()
