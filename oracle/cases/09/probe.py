from collections import defaultdict, deque
import ipaddress
import json
from pathlib import Path
import re
import socket
import select
import struct
import subprocess
import sys

HOST = "127.0.0.1"
TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 16: "TXT", 28: "AAAA",
         41: "OPT", 46: "RRSIG", 255: "ANY"}
FLAG_BITS = {"qr": 0x8000, "aa": 0x0400, "tc": 0x0200, "rd": 0x0100,
             "ra": 0x0080, "ad": 0x0020, "cd": 0x0010}


def enrich_routes(output, *, static_ecs_enabled=None):
    messages = defaultdict(deque)
    pattern = re.compile(r'qtype=DNS chi=(\S+).* xn=(\d+).* rtype=(\S+) rloc="([^"]*)" rdtl=(\S+).* svc="([^"]*)"')
    for line in (output / "java.log").read_text(encoding="utf-8", errors="replace").splitlines():
        match = pattern.search(line)
        if match:
            client, identifier, reason, location, detail, service = (value if value != "-" else None for value in match.groups())
            messages[int(identifier)].append({"effective_client": client, "reason": reason,
                                              "location": location, "detail": detail, "service": service})
    transcript = output / "wire.jsonl"
    rows = [json.loads(line) for line in transcript.read_text(encoding="utf-8").splitlines()]
    for row in rows:
        if static_ecs_enabled is not None:
            row["ecs_enabled"] = static_ecs_enabled
        if row.get("response_hex") is None:
            continue
        identifier = row["decoded"]["id"]
        if not messages[identifier]:
            raise ValueError(f"missing Java wire access trace for {identifier}; see {output / 'java.log'}")
        trace = messages[identifier].popleft()
        if static_ecs_enabled is None:
            row["trace"] = trace
        else:
            row["effective_client"] = trace["effective_client"]
    transcript.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8")


def name_at(data, start):
    labels, seen = [], set()
    position, end = start, None
    while True:
        length = data[position]
        if length == 0:
            end = position + 1 if end is None else end
            return ".".join(labels) + ".", end
        if length & 0xC0 == 0xC0:
            if end is None:
                end = position + 2
            position = ((length & 0x3F) << 8) | data[position + 1]
            if position in seen:
                raise ValueError("cyclic name compression")
            seen.add(position)
            continue
        if length & 0xC0:
            raise ValueError("invalid label length")
        start = position + 1
        position = start + length
        labels.append(data[start:position].decode("ascii"))


def section_data(data, start, end, rr_type):
    raw = data[start:end]
    if rr_type in (1, 28):
        return str(ipaddress.ip_address(raw))
    if rr_type in (2, 5):
        return name_at(data, start)[0]
    if rr_type == 6:
        primary, next_field = name_at(data, start)
        mailbox, next_field = name_at(data, next_field)
        return {"primary": primary, "mailbox": mailbox,
                **dict(zip(("serial", "refresh", "retry", "expire", "minimum"),
                           struct.unpack_from("!5I", data, next_field)))}
    if rr_type == 16:
        values = []
        while raw:
            count = raw[0]
            if len(raw) < count + 1:
                raise ValueError("short TXT data")
            values.append(raw[1:count + 1].decode("ascii"))
            raw = raw[count + 1:]
        return values
    if rr_type == 41:
        options = []
        while raw:
            code, length = struct.unpack_from("!HH", raw)
            value = raw[4:4 + length]
            if len(value) != length:
                raise ValueError("short option")
            entry = {"code": code, "data_hex": value.hex()}
            if code == 8:
                family, prefix, scope = struct.unpack_from("!HBB", value)
                ip_length = {1: 4, 2: 16}[family]
                addr = ipaddress.ip_address(value[4:].ljust(ip_length, b"\x00"))
                entry.update(family=family, prefix=prefix, scope=scope, address=str(addr))
            options.append(entry)
            raw = raw[4 + length:]
        return options
    return raw.hex()


def decode(data):
    identifier, flags, questions, answers, authority, additional = struct.unpack_from("!6H", data)
    position = 12
    result = {"id": identifier, "flags": [name for name, mask in FLAG_BITS.items() if flags & mask],
              "header_rcode": flags & 15, "opcode": (flags >> 11) & 15, "questions": []}
    for _ in range(questions):
        owner, position = name_at(data, position)
        rr_type, rr_class = struct.unpack_from("!HH", data, position)
        position += 4
        result["questions"].append({"name": owner, "type": TYPES.get(rr_type, rr_type), "class": rr_class})
    for section, count in zip(("answer", "authority", "additional"), (answers, authority, additional)):
        records = []
        for _ in range(count):
            owner, size_start = name_at(data, position)
            rr_type, rr_class, ttl, size = struct.unpack_from("!HHIH", data, size_start)
            start = size_start + 10
            position = start + size
            if position > len(data):
                raise ValueError("short RDATA")
            values = section_data(data, start, position, rr_type)
            record = {"name": owner, "type": TYPES.get(rr_type, rr_type), "class": rr_class,
                      "ttl": ttl, "value": values}
            if rr_type == 41:
                record.update(payload=rr_class, extended_rcode=ttl >> 24, version=(ttl >> 16) & 255,
                              flags=ttl & 65535)
            records.append(record)
        result[section] = records
    if position != len(data):
        raise ValueError("unconsumed DNS bytes")
    return result


def encode_name(name):
    labels = name.rstrip(".").encode("ascii").split(b".")
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"


def ecs(address, prefix):
    ip = ipaddress.ip_address(address)
    body = struct.pack("!HBB", 1 if ip.version == 4 else 2, prefix, 0) + ip.packed[:(prefix + 7) // 8]
    return struct.pack("!HH", 8, len(body)) + body


def query(identifier, name, rr_type, rr_class=1, *, edns=None, do=False, version=0, options=b""):
    header = struct.pack("!6H", identifier, 0x0100, int(name is not None), 0, 0, int(edns is not None))
    question = b"" if name is None else encode_name(name) + struct.pack("!HH", rr_type, rr_class)
    if edns is None:
        return header + question
    ttl = version << 16 | (0x8000 if do else 0)
    return header + question + struct.pack("!BHHIH", 0, 41, edns, ttl, len(options)) + options


def exact(sock, length):
    chunks = bytearray()
    while len(chunks) < length:
        amount = sock.recv(length - len(chunks))
        if not amount:
            raise EOFError(f"short TCP response: got {len(chunks)} of {length}")
        chunks.extend(amount)
    return bytes(chunks)


def round_trip(transport, port, request, *, split=False):
    if transport == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(4)
            client.connect((HOST, port))
            client.sendall(request)
            return client.recv(65535), {}
    with socket.create_connection((HOST, port), timeout=4) as client:
        length = struct.pack("!H", len(request))
        if split:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            segments = (length[:1], length[1:], request[:5], request[5:])
            for segment in segments[:-1]:
                client.sendall(segment)
                if select.select([client], [], [], 0.025)[0]:
                    raise ValueError("Java closed or answered before receiving a complete TCP frame")
            client.sendall(segments[-1])
        else:
            client.sendall(length + request)
        frame = exact(client, 2)
        expected_length = struct.unpack("!H", frame)[0]
        reply = exact(client, expected_length)
        closed = client.recv(1)
        if closed:
            raise ValueError("bytes after one Java TCP frame")
        return reply, {"frame_hex": frame.hex(), "declared_length": expected_length, "closed_after_frame": True}


def closed_status(client):
    try:
        return "EOF" if not client.recv(1) else "unexpected extra byte"
    except ConnectionResetError:
        return "connection reset"


def note_envelope_exception(output, label, transport, request, outcome):
    print(json.dumps({"case": label, "transport": transport, "request_hex": request.hex(),
                      "response_hex": None, "result": outcome}, sort_keys=True), file=output, flush=True)


def capture_special(out, output, udp, tcp, edge):
    empty = query(61000, None, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(0.25)
        client.connect((HOST, udp))
        client.sendall(empty)
        try:
            response = client.recv(65535)
        except TimeoutError:
            note_envelope_exception(output, "empty-question", "udp", empty, "no reply before 250 ms deadline")
        else:
            write_case(out, output, "empty-question", empty, response, "udp", {})
    with socket.create_connection((HOST, tcp), timeout=3) as client:
        client.sendall(struct.pack("!H", len(empty)) + empty)
        outcome = closed_status(client)
        if outcome != "EOF":
            raise ValueError(f"expected EOF for empty TCP question, got {outcome}")
        note_envelope_exception(output, "empty-question", "tcp", empty, outcome)
    first, second = query(61001, edge, 1), query(61002, edge, 28)
    frames = struct.pack("!H", len(first)) + first + struct.pack("!H", len(second)) + second
    with socket.create_connection((HOST, tcp), timeout=3) as client:
        client.sendall(frames)
        prefix = exact(client, 2)
        advertised = struct.unpack("!H", prefix)[0]
        response = exact(client, advertised)
        status = closed_status(client)
        if status not in ("EOF", "connection reset"):
            raise ValueError(f"expected Java close after first pipelined frame, got {status}")
        write_case(out, output, "pipeline", first, response, "tcp", {
            "input_frames_hex": frames.hex(), "second_request_hex": second.hex(), "after_first_frame": "closed",
            "frame_hex": prefix.hex(), "declared_length": advertised,
        })
    with socket.create_connection((HOST, tcp), timeout=3) as client:
        client.sendall(struct.pack("!H", len(first)) + first[:5])
        client.shutdown(socket.SHUT_WR)
        outcome = closed_status(client)
        if outcome != "EOF":
            raise ValueError(f"expected EOF for incomplete frame, got {outcome}")
        note_envelope_exception(output, "incomplete-frame", "tcp", first[:5], outcome)


def write_case(out, handle, label, request, wire, transport, metadata):
    decoded = decode(wire)
    assert decoded["id"] == int.from_bytes(request[:2], "big"), decoded
    (out / f"{label}.{transport}.request.bin").write_bytes(request)
    (out / f"{label}.{transport}.response.bin").write_bytes(wire)
    row = {"case": label, "transport": transport, "request_hex": request.hex(),
           "response_hex": wire.hex(), "response_bytes": len(wire), "decoded": decoded, **metadata}
    print(json.dumps(row, sort_keys=True), file=handle, flush=True)
    return decoded


def capture(out, command):
    with (out / "java.log").open("w") as log:
        child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True)
        try:
            for line in child.stdout:
                log.write(line)
                if line.startswith("READY "):
                    _, udp, tcp = line.split()
                    udp, tcp = int(udp), int(tcp)
                    break
            else:
                raise RuntimeError(f"Java failed readiness with {child.wait()}")
            apex = "s9.example.test."
            edge = "edge." + apex
            rows = [
                ("a", edge, 1, 1, {}), ("aaaa", edge, 28, 1, {}),
                ("nodata", "text." + apex, 28, 1, {}), ("nxdomain", "missing." + apex, 1, 1, {}),
                ("refused", "outside.example.test.", 1, 1, {}),
                ("wildcard", "sample.wild." + apex, 1, 1, {}), ("cname", "alias." + apex, 1, 1, {}),
                ("any_class", edge, 1, 255, {}), ("ch", edge, 1, 3, {}),
                ("bulk", "bulk." + apex, 16, 1, {}), ("bulk-edns", "bulk." + apex, 16, 1, {"edns": 1232}),
                ("edns-version-and-ch", edge, 1, 3, {"edns": 1232, "version": 1}),
                ("do", edge, 1, 1, {"edns": 1232, "do": True}),
                ("ecs-zero", edge, 1, 1, {"edns": 1232, "options": ecs("0.0.0.0", 0)}),
                ("ecs-and-do", edge, 1, 1, {"edns": 1232, "do": True,
                                          "options": ecs("192.0.2.0", 24) + ecs("198.51.100.128", 25)}),
                ("refused-ecs-do", "outside.example.test.", 1, 1,
                 {"edns": 1232, "do": True, "options": ecs("192.0.2.0", 24)}),
                ("rrsig-do", edge, 46, 1, {"edns": 1232, "do": True}),
                ("apex-ns", apex, 2, 1, {}), ("apex-soa", apex, 6, 1, {}),
                ("apex-any", apex, 255, 1, {}),
                ("small-edns", edge, 1, 1, {"edns": 64}),
                ("ecs-reversed", edge, 1, 1, {"edns": 1232,
                 "options": ecs("198.51.100.128", 25) + ecs("192.0.2.0", 24)}),
                ("ecs-tie", edge, 1, 1, {"edns": 1232,
                 "options": ecs("192.0.2.0", 24) + ecs("198.51.100.0", 24)}),
                ("ecs-tie-reversed", edge, 1, 1, {"edns": 1232,
                 "options": ecs("198.51.100.0", 24) + ecs("192.0.2.0", 24)}),
            ]
            summaries = {}
            ecs_disabled = command[-1] == "ecs-disabled"
            if ecs_disabled:
                rows = [("ecs-disabled", edge, 1, 1, {"edns": 1232,
                         "options": ecs("192.0.2.0", 24)})]
            with (out / "wire.jsonl").open("w") as output:
                for identifier, (label, name, rr_type, rr_class, options) in enumerate(rows, 1):
                    request = query(identifier, name, rr_type, rr_class, **options)
                    for transport, port in (("udp", udp), ("tcp", tcp)):
                        reply, metadata = round_trip(transport, port, request, split=(label == "a"))
                        decoded = write_case(out, output, label, request, reply, transport, metadata)
                        summaries[label, transport] = decoded
                if not ecs_disabled:
                    capture_special(out, output, udp, tcp, edge)
            if ecs_disabled:
                for transport in ("udp", "tcp"):
                    assert not summaries["ecs-disabled", transport]["additional"]
            else:
                assert summaries["a", "udp"]["answer"][0]["value"] == "192.0.2.21"
                assert summaries["aaaa", "tcp"]["answer"][0]["value"] == "2001:db8::21"
                assert summaries["nodata", "udp"]["header_rcode"] == 0
                assert summaries["nxdomain", "tcp"]["header_rcode"] == 3
                assert "tc" in summaries["bulk", "udp"]["flags"]
                assert "tc" not in summaries["bulk", "tcp"]["flags"]
                for transport in ("udp", "tcp"):
                    expected = {"ecs-and-do": "198.51.100.128", "ecs-reversed": "198.51.100.128",
                                "ecs-tie": "192.0.2.0", "ecs-tie-reversed": "198.51.100.0"}
                    for case, address in expected.items():
                        opt, = summaries[case, transport]["additional"]
                        chosen, = opt["value"]
                        assert opt["flags"] == 0 and chosen["address"] == address
                        assert chosen["prefix"] == chosen["scope"]
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            log.write(child.stdout.read())
    if child.returncode:
        raise SystemExit(child.returncode)
    enrich_routes(out, static_ecs_enabled=not ecs_disabled)
    print(f"Captured {len(summaries)} regular wire responses into {out / 'wire.jsonl'}")


if __name__ == "__main__":
    capture(Path(sys.argv[1]), sys.argv[2:])
