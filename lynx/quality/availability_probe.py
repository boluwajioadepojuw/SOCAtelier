#!/usr/bin/env python3
"""availability_probe.py - the NOC half: real availability checks into Elasticsearch.

A NOC operator watches availability, not only attacks. This probe does the
cheapest honest checks on the lab hosts:
  * ICMP ping (is the host reachable?)
  * TCP connect on the configured ports (is the service listening?)

Results go to the lynx-noc index, and the console shows them in the Operations
tab. Pure helpers (specs_from_assets, summarise) are unit-tested without network.

Usage:
    python3 lynx/quality/availability_probe.py --es       # write to Elasticsearch
    python3 lynx/quality/availability_probe.py --json     # print JSON only
"""
import argparse
import json
import os
import platform
import socket
import subprocess
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
LYNX = os.path.dirname(HERE)

DEFAULT_PORTS = [22, 80, 443]


def specs_from_assets(assets):
    """Turn the asset inventory into check specs. Pure."""
    specs = []
    for asset in assets or []:
        host = (asset.get("host") or "").strip()
        if not host:
            continue
        checks = []
        if asset.get("ping", True):
            checks.append({"type": "icmp"})
        for port in asset.get("ports") or DEFAULT_PORTS:
            checks.append({"type": "tcp", "port": int(port)})
        specs.append({"host": host, "criticality": asset.get("criticality", "unknown"),
                      "checks": checks})
    return specs


def ping(host, timeout=2):
    """ICMP check. Returns (ok, latency_ms or None)."""
    flag = "-n" if platform.system().lower().startswith("win") else "-c"
    wait = "-w" if platform.system().lower().startswith("win") else "-W"
    cmd = ["ping", flag, "1", wait, str(timeout), host]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3)
    except (subprocess.SubprocessError, OSError):
        return False, None
    if out.returncode != 0:
        return False, None
    # latency is cosmetic for the lab; parse "time=X ms" if present
    latency = None
    for token in out.stdout.replace("=", " ").replace("<", " ").split():
        if token.replace(".", "").isdigit():
            try:
                latency = float(token)
            except ValueError:
                pass
    return True, latency


def tcp_check(host, port, timeout=2):
    """TCP connect check. Returns (ok, latency_ms or None)."""
    import time
    start = time.time()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True, round((time.time() - start) * 1000, 1)
    except OSError:
        return False, None


def run_probe(specs):
    """Execute the checks. Returns one result row per check."""
    rows = []
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    for spec in specs:
        for check in spec["checks"]:
            if check["type"] == "icmp":
                ok, latency = ping(spec["host"])
                label = "icmp"
            else:
                ok, latency = tcp_check(spec["host"], check["port"])
                label = f"tcp/{check['port']}"
            rows.append({
                "@timestamp": now,
                "host": spec["host"],
                "criticality": spec["criticality"],
                "check": label,
                "ok": bool(ok),
                "latency_ms": latency,
            })
    return rows


def summarise(rows):
    """Per-host status: UP if every check ok, DEGRADED if some, DOWN if none."""
    hosts = {}
    for row in rows or []:
        entry = hosts.setdefault(row["host"], {"host": row["host"],
                                                "criticality": row.get("criticality", "unknown"),
                                                "checks": [], "latency_ms": None})
        entry["checks"].append({"check": row["check"], "ok": row["ok"],
                                 "latency_ms": row.get("latency_ms")})
        if row.get("latency_ms") is not None:
            entry["latency_ms"] = row["latency_ms"]
    out = []
    for entry in hosts.values():
        passed = [c for c in entry["checks"] if c["ok"]]
        if len(passed) == len(entry["checks"]):
            entry["status"] = "UP"
        elif passed:
            entry["status"] = "DEGRADED"
        else:
            entry["status"] = "DOWN"
        entry["checks_passed"] = len(passed)
        entry["checks_total"] = len(entry["checks"])
        out.append(entry)
    out.sort(key=lambda h: ({"DOWN": 0, "DEGRADED": 1, "UP": 2}[h["status"]], h["host"]))
    return out


def write_to_es(rows, index="lynx-noc"):
    """Write one document per check into Elasticsearch. Returns docs written."""
    from elasticsearch import Elasticsearch
    es = Elasticsearch(
        os.environ.get("ES_URL", "http://localhost:9200"),
        basic_auth=(os.environ.get("ES_USER", "elastic"), os.environ.get("ES_PASS", "")),
        request_timeout=10,
    )
    for row in rows:
        es.index(index=index, document=row)
    return len(rows)


def load_assets():
    path = os.path.join(LYNX, "assets.json")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh).get("assets", [])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="print JSON instead of a table")
    ap.add_argument("--es", action="store_true", help="write results to lynx-noc")
    args = ap.parse_args()

    specs = specs_from_assets(load_assets())
    rows = run_probe(specs)
    summary = summarise(rows)

    if args.json:
        print(json.dumps({"checks": rows, "hosts": summary}, indent=2))
    else:
        print("host            status    checks  latency")
        for host in summary:
            print(f"{host['host']:<15} {host['status']:<9} "
                  f"{host['checks_passed']}/{host['checks_total']:<6} "
                  f"{host['latency_ms'] or '-'}")
    if args.es:
        try:
            written = write_to_es(rows)
            print(f"wrote {written} check(s) to lynx-noc")
        except Exception as exc:
            print(f"[WARN] could not write to Elasticsearch: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
