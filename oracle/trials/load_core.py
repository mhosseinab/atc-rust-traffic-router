"""Fixed-rate trial scheduler and per-process resource sampler.

The caller supplies loopback request probes that validate full expected wire
behavior and return a small, sanitized observation. Expected refusal and
timeouts belong to the case predicate, separate from unintended failures.
"""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from fractions import Fraction
import math
import os
from pathlib import Path
from threading import BoundedSemaphore, Event, Thread
from time import monotonic_ns, sleep


@dataclass(frozen=True)
class Sample:
    order: int
    scheduled_ns: int
    started_ns: int
    ended_ns: int
    result: str
    observed: str | dict | None = None


def nearest_rank(values, percentile):
    values = sorted(values)
    rank = Fraction(str(percentile))
    if not 0 < rank <= 100:
        raise ValueError("percentile must be in (0, 100]")
    return values[math.ceil(rank * len(values) / 100) - 1] if values else None


def workload_config(rate, seconds, max_in_flight):
    if (any(type(value) is not int for value in (rate, seconds, max_in_flight))
            or rate < 1 or seconds < 1 or rate * seconds > 100_000 or not 1 <= max_in_flight <= 256):
        raise ValueError("fixed-rate workload exceeds the local lab bounds")
    return {"rate": rate, "seconds": seconds, "max_in_flight": max_in_flight}


def trial(probe, *, rate, seconds, max_in_flight):
    """Offer the same concrete indexes even when endpoint latency saturates."""
    config = workload_config(rate, seconds, max_in_flight)
    inbox = BoundedSemaphore(max_in_flight)
    rows = []
    futures = []

    def request(order, scheduled):
        started = monotonic_ns()
        try:
            observation = probe(order)
            return Sample(order, scheduled, started, monotonic_ns(), "validated", observation)
        except TimeoutError:
            return Sample(order, scheduled, started, monotonic_ns(), "timeout")
        except OSError:
            return Sample(order, scheduled, started, monotonic_ns(), "transport_error")
        except ValueError:
            return Sample(order, scheduled, started, monotonic_ns(), "wire_mismatch")
        finally:
            inbox.release()

    with ThreadPoolExecutor(max_workers=max_in_flight) as pool:
        origin = monotonic_ns()
        for order in range(rate * seconds):
            scheduled = origin + order * 1_000_000_000 // rate
            delay = scheduled - monotonic_ns()
            if delay > 0:
                sleep(delay / 1_000_000_000)
            if inbox.acquire(blocking=False):
                futures.append(pool.submit(request, order, scheduled))
            else:
                now = monotonic_ns()
                rows.append(Sample(order, scheduled, now, now, "client_capacity"))
        rows.extend(item.result() for item in futures)

    rows.sort(key=lambda row: row.order)
    return workload_statistics(rows, **config), rows


def workload_statistics(rows, *, rate, seconds, max_in_flight):
    config = workload_config(rate, seconds, max_in_flight)
    if len(rows) != rate * seconds:
        raise ValueError("offered indices do not reconcile")
    origin = rows[0].scheduled_ns
    results = {"validated", "timeout", "transport_error", "wire_mismatch", "client_capacity"}
    for index, row in enumerate(rows):
        timestamps = (row.order, row.scheduled_ns, row.started_ns, row.ended_ns)
        if any(type(value) is not int or value < 0 for value in timestamps) or row.order != index:
            raise ValueError("offered indices do not reconcile")
        if (row.scheduled_ns != origin + index * 1_000_000_000 // rate
                or not row.scheduled_ns <= row.started_ns <= row.ended_ns):
            raise ValueError("sample schedule or completion timing does not reconcile")
        if row.result not in results:
            raise ValueError("unrecognized sampled request outcome")
    total_window_ns = max(seconds * 1_000_000_000, max(row.ended_ns for row in rows) - origin)
    counts = Counter(row.result for row in rows)
    validated = [row for row in rows if row.result == "validated"]
    latency = [row.ended_ns - row.started_ns for row in validated]
    scheduling_delay = [row.started_ns - row.scheduled_ns for row in rows]
    return {
        "config": config,
        "duration_ns_including_drain": total_window_ns,
        "offered": len(rows),
        "validated": len(validated),
        "results": dict(counts),
        "validated_per_second_including_drain": len(validated) / (total_window_ns / 1e9),
        "unvalidated_fraction": 1 - len(validated) / len(rows),
        "latency_ns": {str(p): nearest_rank(latency, p) for p in (50, 95, 99, 99.9)},
        "schedule_delay_ns": {str(p): nearest_rank(scheduling_delay, p) for p in (50, 99, 99.9)},
    }


def proc_status(path):
    selected = {}
    for line in path.read_text().splitlines():
        field, value = line.split(":", 1)
        if field in {"VmRSS", "VmHWM"}:
            selected[field] = int(value.split()[0]) * 1024
        elif field == "Threads":
            selected[field] = int(value)
    return selected


def proc_snapshot(pid, socket_ports):
    """Sample app PID only. Queue values use Linux procfs socket-table units."""
    root = Path("/proc") / str(pid)
    # The comm field can contain whitespace and parentheses. The remaining
    # list starts at stat field 3, with CPU ticks at fields 14 and 15.
    stat = (root / "stat").read_text().rsplit(")", 1)[1].split()
    descriptors = list((root / "fd").iterdir())
    inodes = set()
    for fd in descriptors:
        try:
            destination = os.readlink(fd)
        except FileNotFoundError:
            continue
        if destination.startswith("socket:["):
            inodes.add(destination[8:-1])
    status = proc_status(root / "status")
    driver_threads = proc_status(Path("/proc/self/status")).get("Threads")
    queues = {}
    udp_rx_drops = {}
    for table in ("tcp", "tcp6", "udp", "udp6"):
        source = root / "net" / table
        if not source.exists():
            continue
        transport = table.rstrip("6")
        for line in source.read_text().splitlines()[1:]:
            tokens = line.split()
            port = int(tokens[1].rsplit(":", 1)[1], 16)
            if tokens[9] not in inodes or port not in socket_ports:
                continue
            if transport == "tcp" and tokens[3] != "0A":  # listen socket only
                continue
            send_queue, receive_queue = (int(value, 16) for value in tokens[4].split(":"))
            slot = f"{transport}:{port}"
            queue = queues.setdefault(slot, {"tx": 0, "rx": 0})
            queue["tx"] += send_queue
            queue["rx"] += receive_queue
            if transport == "udp":
                udp_rx_drops[str(port)] = udp_rx_drops.get(str(port), 0) + int(tokens[-1])
    return {
        "monotonic_ns": monotonic_ns(),
        "cpu_ns": (int(stat[11]) + int(stat[12])) * 1_000_000_000 // os.sysconf("SC_CLK_TCK"),
        "rss_bytes": status.get("VmRSS"),
        "peak_rss_bytes": status.get("VmHWM"),
        "descriptors": len(descriptors),
        "threads": status.get("Threads"),
        "driver_threads": driver_threads,
        "actor_allowed_cpus": sorted(os.sched_getaffinity(pid)),
        "driver_allowed_cpus": sorted(os.sched_getaffinity(0)),
        "listen_socket_queues": queues,
        "udp_rx_kernel_drops": udp_rx_drops,
    }


def with_proc_samples(pid, ports, workload, interval=0.1):
    before = proc_snapshot(pid, ports)
    ended = Event()
    snapshots = []
    failure = []

    def sample():
        while not ended.wait(interval):
            try:
                snapshots.append(proc_snapshot(pid, ports))
            except OSError as error:
                failure.append(error)
                return

    sampler = Thread(target=sample)
    sampler.start()
    try:
        workload_result = workload()
    finally:
        ended.set()
        sampler.join()
    if failure:
        raise failure[0]
    after = proc_snapshot(pid, ports)
    return workload_result, [before, *snapshots, after]
