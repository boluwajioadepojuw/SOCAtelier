#!/usr/bin/env python3
"""benign_baseline.py - measure false positives on legitimate activity, offline.

Why this exists: a detection lab must answer "how noisy are my rules?". You do
not need a cluster to measure that. This harness feeds a fixed set of *benign*
activity through the real matcher the pipeline uses (signal_detector.match_profile
and linux_profiles' matcher), and reports which profiles fire on legitimate work.

Two classes of hit:
  * context signal  - a LOW/medium recon profile by design (whoami, ipconfig...).
                      Accepted; documented as context, not as a finding.
  * unwanted FP     - a rule whose intent was "attack" firing on normal admin work.

Run:  python3 lynx/quality/benign_baseline.py --out report.md --label before
"""
import argparse
import json
import os
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
LYNX = os.path.dirname(HERE)
DETECT = os.path.join(LYNX, "detect_signal_detector")
sys.path.insert(0, DETECT)

from signal_detector import (  # noqa: E402
    DETECTION_PROFILES, LINUX_PROFILES, match_profile, match_linux_profile,
)

# Profiles whose intent is context, not detection. They are expected to fire on
# benign reconnaissance-style admin work and must not be counted as defects.
CONTEXT_PROFILES = {
    "whoami_execution", "systeminfo_execution", "netstat_discovery",
    "ipconfig_discovery", "net_account_enum", "reg_query", "tasklist_discovery",
    "ping_sweep", "wmic_software_discovery", "rdp_initiated",
    "linux_whoami", "linux_system_info", "linux_network_config",
    "linux_network_connections", "linux_process_discovery",
    "linux_file_discovery", "linux_ping_sweep", "linux_bash_shell",
    "linux_account_enum", "linux_sudo_list",
}


def win_event(event_id, image, command_line="", target_object="", target_file=""):
    """Sysmon-shaped event, exactly the fields match_profile() reads."""
    return {
        "host": {"name": "win-soc-01"},
        "winlog": {"event_id": event_id, "event_data": {
            "Image": image,
            "CommandLine": command_line,
            "TargetObject": target_object,
            "TargetFilename": target_file,
        }},
    }


def linux_proc(name, args):
    """Elastic Defend-shaped process event."""
    return {
        "event": {"action": "exec"},
        "host": {"name": "web01"},
        "process": {"name": name, "args": args},
    }


def linux_file(path, ext, proc="bash", action="creation"):
    return {
        "event": {"action": action},
        "host": {"name": "web01"},
        "file": {"path": path, "extension": ext},
        "process": {"name": proc},
    }


# --- the benign window -------------------------------------------------------
# A normal day of a Windows helpdesk admin and a Linux server admin.
BENIGN_WINDOWS = [
    win_event(1, r"C:\Windows\System32\whoami.exe", "whoami /all"),
    win_event(1, r"C:\Windows\System32\ipconfig.exe", "ipconfig /all"),
    win_event(1, r"C:\Windows\System32\systeminfo.exe", "systeminfo"),
    win_event(1, r"C:\Windows\System32\tasklist.exe", "tasklist /v"),
    win_event(1, r"C:\Windows\System32\NETSTAT.EXE", "netstat -ano"),
    win_event(1, r"C:\Windows\System32\PING.EXE", "ping -n 4 8.8.8.8"),
    win_event(1, r"C:\Windows\System32\PING.EXE", "ping -n 2 127.0.0.1"),
    win_event(1, r"C:\Windows\System32\reg.exe", "reg query HKCU\\Software\\Microsoft"),
    win_event(1, r"C:\Windows\System32\schtasks.exe", "schtasks /query /fo LIST"),
    win_event(1, r"C:\Windows\System32\certutil.exe", "certutil -hashfile report.pdf SHA256"),
    win_event(1, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              "powershell -Command Get-ChildItem C:\\Users"),
    # an installer extracted to %TEMP% and launched from there: legitimate, common
    win_event(1, r"C:\Users\bob\AppData\Local\Temp\setup.exe", "setup.exe /S"),
    win_event(11, r"C:\Windows\System32\msiexec.exe", "",
              target_file=r"C:\Users\bob\AppData\Local\Temp\setup.exe"),
    win_event(13, r"C:\Windows\System32\msiexec.exe", "",
              target_object=r"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Vendor"),
]

BENIGN_LINUX = [
    linux_proc("whoami", []),
    linux_proc("id", []),
    linux_proc("hostname", []),
    linux_proc("uname", ["-a"]),
    linux_proc("ip", ["a"]),
    linux_proc("ip", ["route"]),
    linux_proc("ss", ["-tulpn"]),
    linux_proc("ps", ["aux"]),
    linux_proc("df", ["-h"]),
    linux_proc("systemctl", ["status", "ssh"]),
    linux_proc("ping", ["-c", "1", "8.8.8.8"]),
    linux_proc("ping", ["-c", "1", "127.0.0.1"]),
    linux_proc("grep", ["-r", "error", "/var/log/syslog"]),
    linux_proc("cat", ["/etc/hosts"]),
    linux_proc("ls", ["-la", "/home/admin"]),
    # package maintenance writes into /tmp: legitimate
    linux_file("/tmp/apt-extract/pkg.deb", ".deb", proc="apt"),
]


def analyze():
    """Return structured results: one row per profile that fired."""
    rows = []
    for ev in BENIGN_WINDOWS:
        eid = ev["winlog"]["event_id"]
        for name, profile in DETECTION_PROFILES.items():
            if eid not in profile.get("event_codes", []):
                continue
            matched, reasons = match_profile(profile, ev, eid)
            if matched:
                ed = ev["winlog"]["event_data"]
                rows.append({
                    "platform": "windows", "profile": name,
                    "severity": profile.get("severity", ""),
                    "confidence": profile.get("confidence", ""),
                    "event": (ed.get("CommandLine") or ed.get("TargetObject")
                              or ed.get("TargetFilename") or ed.get("Image")),
                    "reasons": reasons,
                })
    for ev in BENIGN_LINUX:
        for name, profile in LINUX_PROFILES.items():
            matched, reasons = match_linux_profile(profile, ev)
            if matched:
                detail = (ev.get("process") or {}).get("name") or (ev.get("file") or {}).get("path")
                args = (ev.get("process") or {}).get("args")
                rows.append({
                    "platform": "linux", "profile": name,
                    "severity": profile.get("severity", ""),
                    "confidence": profile.get("confidence", ""),
                    "event": (str(detail) + " " + " ".join(args)).strip() if args else str(detail),
                    "reasons": reasons,
                })
    for row in rows:
        row["class"] = "context signal" if row["profile"] in CONTEXT_PROFILES else "unwanted FP"
    return rows


def summarize(rows):
    counts = Counter(r["profile"] for r in rows)
    unwanted = [r for r in rows if r["class"] == "unwanted FP"]
    return {
        "events_tested": len(BENIGN_WINDOWS) + len(BENIGN_LINUX),
        "hits": len(rows),
        "profiles_fired": len(counts),
        "unwanted_fp": len(unwanted),
        "unwanted_profiles": sorted({r["profile"] for r in unwanted}),
        "per_profile": counts.most_common(),
    }


def render(rows, label="run"):
    s = summarize(rows)
    lines = [
        "# Benign baseline - measured false positives (" + label + ")",
        "",
        "- Benign events tested: **" + str(s["events_tested"]) + "** ("
        + str(len(BENIGN_WINDOWS)) + " Windows, " + str(len(BENIGN_LINUX)) + " Linux)",
        "- Profiles that fired: **" + str(s["profiles_fired"]) + "**",
        "- Total hits: **" + str(s["hits"]) + "**",
        "- Unwanted false positives: **" + str(s["unwanted_fp"]) + "**"
        + (" - " + ", ".join(s["unwanted_profiles"]) if s["unwanted_profiles"] else ""),
        "",
        "| Profile | Platform | Severity | Confidence | Class | Example legit event |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in sorted(rows, key=lambda x: (x["class"], x["profile"])):
        event = (r["event"] or "")[:70].replace("|", "/")
        lines.append("| " + r["profile"] + " | " + r["platform"] + " | " + r["severity"]
                     + " | " + r["confidence"] + " | " + r["class"] + " | " + event + " |")
    lines += [
        "",
        "## How to read this",
        "",
        "- **context signal** = a LOW-confidence recon profile firing on normal admin",
        "  work. Accepted by design: it is context, never a finding.",
        "- **unwanted FP** = a profile whose intent is attack firing on legitimate",
        "  activity. Those are the tuning targets.",
        "",
        "Generated by lynx/quality/benign_baseline.py (offline: no Elasticsearch needed).",
    ]
    return "\n".join(lines) + "\n", s


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=None)
    ap.add_argument("--label", default="run")
    args = ap.parse_args()
    rows = analyze()
    report, summary = render(rows, args.label)
    if args.out:
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(report)
        print("wrote " + args.out)
    else:
        print(report)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
