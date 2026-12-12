"""Prove the Rust trial actor keeps a complete checkpoint through feed failure."""

import argparse
import json
from pathlib import Path

from java_server import shared_feeds
from lanes import FAILURE_CACHE, SINGLE_CACHE, SINGLE_HOST, http_request, http_route
from probes import request_http
from rust_server import rust_server


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def route(actor):
    return request_http(actor.ports["http"], http_request(SINGLE_HOST, "/stuff"))


def verify(repo, reference, binary, output):
    if any(output.is_relative_to(path) for path in (repo, reference)):
        raise ValueError("use a fresh private output directory outside the checkouts")
    output.mkdir(mode=0o700)
    checkpoint = output / "checkpoint"
    checkpoint.mkdir(mode=0o700)
    settings = {"checkpoint": str(checkpoint)}
    with shared_feeds(repo, reference, "http") as feeds:
        with rust_server(binary, output / "started", repo, feeds, extra=settings, boot=False) as actor:
            require(not actor.latest["ready"] and route(actor).status == 503, "cold route was ready")
            require(not actor.poll("config")["ready"], "config alone was ready")
            accepted = actor.poll("health")
            require(accepted["ready"], "complete accepted view stayed unavailable")
            before = http_route(route(actor), {SINGLE_CACHE})

            state = json.loads(feeds.payloads["health"])
            state["caches"]["edge-cache-001"]["isAvailable"] = False
            feeds.publish("health", json.dumps(state).encode())
            accepted = actor.poll("health")
            after = http_route(route(actor), {FAILURE_CACHE})

            feeds.publish("config", b"{")
            rejected = actor.poll("config", "rejected")
            require(rejected["generations"] == accepted["generations"], "invalid input changed accepted state")
            clock = actor.send(command="status", now_ms=0)
            require(clock["age_ms"] == {"config": None, "health": None}, "reversed clock produced a false age")

        for source in ("tm", "to"):
            feeds.set_online(source, False)
        with rust_server(binary, output / "restored", repo, feeds, extra=settings, boot=False) as actor:
            require(actor.latest["ready"], "offline restart did not restore readiness")
            for kind in ("config", "health"):
                failed = actor.poll(kind, "rejected")
                require(failed["result"].get("code") == 503, f"invalid outage response for {kind}")
                require(failed["generations"] == accepted["generations"], f"offline {kind} changed the restored view")
            for kind in ("steering", "federation"):
                attempts = feeds.attempts("login", method="POST", status=503)
                failed = actor.poll(kind, "rejected")
                require(failed["result"]["reason"] == "authentication", f"{kind} skipped failed TO login")
                require(feeds.attempts("login", method="POST", status=503) > attempts, "TO login outage not observed")
                require(failed["generations"] == accepted["generations"], f"offline {kind} changed the restored view")
            restarted = http_route(route(actor), {after})
    return {"before": before, "after": after, "after_offline_restart": restarted,
            "accepted": accepted["generations"], "reversed_clock_age": clock["age_ms"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    for name in ("reference", "rust-bin", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.repo.resolve(), args.reference.resolve(), args.rust_bin.resolve(), args.out.resolve())
    (args.out / "recovery.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print("Verified cold startup, accepted route change and offline checkpoint recovery.")


if __name__ == "__main__":
    main()
