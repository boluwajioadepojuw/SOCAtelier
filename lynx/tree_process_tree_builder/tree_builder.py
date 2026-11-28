"""
tree_builder.py - Lynx Week 3

Four stages only:
  1. fetch_events()       - query EID 1, ±15min window, host filter
  2. build_pid_map()      - extract fields, normalize pid/ppid to str
  3. link_parent_child()  - build nodes[] and edges[]
  4. select_root()        - node whose ppid is not in pid map

Output contract (locked):
{
  "nodes": [{"id": str, "pid": str|int|null, "name": str, "full_path": str, "cmd": str, "ts": str, "ppid": str}],
  "edges": [{"source": str, "target": str}],
  "root": str | null,
  "node_count": int,
  "behavior_pid": str | null,
  "window": {"start": str, "end": str}
}

Empty tree is valid — returns same shape with empty arrays, no exception.
ES query failure raises — not masked as empty tree.
All timestamps treated as UTC. No local conversion.
Timestamp parse failure raises ValueError — no silent fallback.
"""

import os
from datetime import datetime, timezone, timedelta
from elasticsearch import Elasticsearch

ES_URL  = os.environ.get("ES_URL",  "http://localhost:9200")
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASS = os.environ.get("ES_PASS", "")

es = Elasticsearch(ES_URL, basic_auth=(ES_USER, ES_PASS), request_timeout=30)

EMPTY_TREE = {
    "nodes": [],
    "edges": [],
    "root": None,
    "node_count": 0,
    "behavior_pid": None,
    "window": {"start": None, "end": None}
}


def _parse_utc(ts_str: str) -> datetime:
    """Parse UTC ISO8601 string to aware datetime. Raises ValueError on failure."""
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except Exception as exc:
        raise ValueError(f"Invalid timestamp '{ts_str}': {exc}")


def _fmt_utc(dt: datetime) -> str:
    """Format aware datetime to UTC ISO8601 with milliseconds."""
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Stage 1 — fetch raw EID 1 events
# ---------------------------------------------------------------------------
def fetch_events(timestamp: str, host: str) -> tuple:
    """Process-creation events in ±15min window on the given host.

    Two sources exist in this lab:
      * Sysmon:              event.code == "1", winlog.event_data.*
      * Elastic Defend:      event.action contains start/creation, ECS process.*
    Live Windows cases (CASE-007..014) come from Elastic Defend, so filtering on
    event.code only made their trees show the monitoring agent's own process
    noise instead of the case evidence. Both sources are queried now, and the
    window is paginated: a 30 minute endpoint window easily holds >1000 events.
    """
    ts = _parse_utc(timestamp)  # raises ValueError on bad ts

    window_start = _fmt_utc(ts - timedelta(minutes=15))
    window_end   = _fmt_utc(ts + timedelta(minutes=15))

    index = ("logs-winlog.winlog-default,logs-windows.*,"
             "logs-endpoint.events.process-*,lynx-raw-evidence,"
             "logs-june10-sysmon-replay")
    query = {
        "bool": {
            "must": [{"term": {"host.name": host}}],
            "filter": [{"range": {"@timestamp": {"gte": window_start, "lte": window_end}}}],
            "should": [
                {"term": {"event.code": "1"}},
                {"terms": {"event.action": ["start", "creation", "exec"]}},
            ],
            "minimum_should_match": 1,
        }
    }
    source = [
        "winlog.event_data.Image",
        "winlog.event_data.CommandLine",
        "winlog.event_data.ProcessId",
        "winlog.event_data.ParentProcessId",
        "winlog.event_data.ParentImage",
        "process.name",
        "process.executable",
        "process.command_line",
        "process.pid",
        "process.parent.pid",
        "process.parent.executable",
        "process.parent.name",
        "event.code",
        "event.action",
        "@timestamp",
    ]

    PAGE = 1000
    MAX_HITS = 5000
    hits = []
    seen = set()
    offset = 0
    while offset < MAX_HITS:
        resp = es.search(index=index, ignore_unavailable=True, allow_no_indices=True,
                         body={"size": PAGE, "from": offset, "query": query,
                               "sort": [{"@timestamp": {"order": "asc"}}],
                               "_source": source})
        batch = resp["hits"]["hits"]
        for hit in batch:
            src = hit.get("_source", {})
            proc = src.get("process") or {}
            key = (proc.get("pid"), proc.get("parent", {}).get("pid") if isinstance(proc.get("parent"), dict) else None,
                   proc.get("name") or src.get("winlog", {}).get("event_data", {}).get("Image"),
                   src.get("@timestamp"))
            if key in seen:
                continue
            seen.add(key)
            hits.append(hit)
        if len(batch) < PAGE:
            break
        offset += PAGE

    return hits, window_start, window_end


# ---------------------------------------------------------------------------
# Stage 2 — build pid map from raw hits
# ---------------------------------------------------------------------------
NOISE_EXES = {
    "svchost.exe", "vboxservice.exe", "vboxtray.exe", "splunk-admon.exe",
    "splunk-netmon.exe", "splunk-monitornohandle.exe", "splunk-winevtlog.exe",
    "splunk-winprintmon.exe", "splunk-powershell.exe", "ngentask.exe",
    "dxgiadaptercache.exe", "taskhostw.exe", "upfc.exe", "trustedinstaller.exe",
    "conhost.exe", "dllhost.exe", "searchindexer.exe", "csrss.exe", "smss.exe",
    "wininit.exe", "winlogon.exe", "lsass.exe", "services.exe", "runtimebroker.exe",
    "sihost.exe", "taskhost.exe", "ctfmon.exe", "explorer.exe", "dwm.exe",
    "splunk-regmon.exe", "usoclient.exe", "mousocoreworker.exe",
    "microsoftedgeupdate.exe", "appidcertstorecheck.exe", "splunk-winevtlog.exe",
}
# Monitoring/agent processes spawn helper shells constantly (Splunk forwarder
# runs btool, powershell and monitoring helpers every few minutes). Those
# subtrees flood the tree and hide the attack lineage, so they are pruned the
# same way the Linux builder prunes the Elastic agent.
WINDOWS_AGENT_NOISE = {
    "splunkd.exe", "splunk.exe", "btool.exe", "splunk-powershell.exe",
    "splunk-netmon.exe", "splunk-admon.exe", "splunk-monitornohandle.exe",
    "splunk-regmon.exe", "splunk-winevtlog.exe", "splunk-winprintmon.exe",
    "elastic-agent.exe", "elastic-endpoint.exe", "winlogbeat.exe",
    "filebeat.exe", "metricbeat.exe", "packetbeat.exe",
}


def _under_agent_process(pid: str, pid_map: dict) -> bool:
    """True if this node's ancestry includes a monitoring/agent process."""
    seen = set()
    cur = pid
    while cur in pid_map and cur not in seen and len(seen) < 64:
        seen.add(cur)
        if (pid_map[cur].get("name") or "").lower() in WINDOWS_AGENT_NOISE:
            return True
        cur = pid_map[cur].get("ppid")
    return False


def build_pid_map(hits: list) -> dict:
    """
    Extract fields from each hit. Normalize pid/ppid to str.
    Field path: hit["_source"]["winlog"]["event_data"]["ProcessId"]
    Returns {pid_str: {id, name, full_path, cmd, ts, ppid, ts_dt}} dict.
    Deduplicates by pid — first occurrence wins (hits sorted asc by timestamp).
    cmd stored full — truncate in frontend, not here.
    ts_dt stored as parsed datetime for timestamp comparisons (not exposed in output).
    """
    pid_map = {}

    for hit in hits:
        src = hit.get("_source", {})
        ed  = src.get("winlog", {}).get("event_data", {}) or {}
        ecs = src.get("process", {}) or {}
        ed  = {
            "Image":            ed.get("Image")            or ecs.get("executable", "") or ecs.get("name", ""),
            "CommandLine":      ed.get("CommandLine")      or ecs.get("command_line", ""),
            "ProcessId":        ed.get("ProcessId")        or ecs.get("pid", 0),
            "ParentProcessId":  ed.get("ParentProcessId")  or (ecs.get("parent") or {}).get("pid", 0),
            "ParentImage":      ed.get("ParentImage")      or (ecs.get("parent") or {}).get("executable", "")
                                or (ecs.get("parent") or {}).get("name", ""),
        }

        raw_image = ed.get("Image") or "unknown"
        name      = raw_image.split("\\")[-1] if "\\" in raw_image else raw_image
        pid       = str(ed.get("ProcessId") or "0")
        ppid      = str(ed.get("ParentProcessId") or "0")
        cmd       = ed.get("CommandLine") or ""
        ts_str    = src.get("@timestamp", "")

        if not pid or pid == "0":
            continue

        if pid in pid_map:
            continue  # dedup — first occurrence = earliest by asc sort

        # Parse ts_dt for comparisons — fall back to epoch if unparseable
        try:
            ts_dt = _parse_utc(ts_str)
        except ValueError:
            ts_dt = datetime.min.replace(tzinfo=timezone.utc)

        pid_map[pid] = {
            "id":        pid,
            "pid":       pid,
            "name":      name,
            "full_path": raw_image,
            "cmd":       cmd,
            "ts":        ts_str,
            "ts_dt":     ts_dt,   # internal — stripped before API response
            "ppid":      ppid
        }

    return pid_map


# ---------------------------------------------------------------------------
# Stage 3 — build nodes and edges
# ---------------------------------------------------------------------------
def link_parent_child(pid_map: dict) -> tuple:
    """
    Build nodes list and edges list from pid_map.
    Edge exists only if ppid is in pid_map (parent visible in window).
    Returns (nodes, edges).
    """
    nodes = list(pid_map.values())
    edges = []

    for node in nodes:
        ppid = node["ppid"]
        pid  = node["id"]
        if ppid and ppid in pid_map and ppid != pid:
            edges.append({"source": ppid, "target": pid})

    return nodes, edges


# ---------------------------------------------------------------------------
# Stage 4 — select root
# ---------------------------------------------------------------------------
def select_root(nodes: list, pid_map: dict) -> str | None:
    """
    Root is the node whose ppid is NOT in pid_map.
    If multiple qualify, pick earliest by parsed datetime (not string sort).
    If all nodes have visible parents, pick earliest as fallback.
    """
    if not nodes:
        return None

    candidates = [n for n in nodes if n["ppid"] not in pid_map]
    if not candidates:
        candidates = list(nodes)

    candidates.sort(key=lambda n: n["ts_dt"])
    return candidates[0]["id"]


# ---------------------------------------------------------------------------
# Internal helper — strip ts_dt before returning to API
# ---------------------------------------------------------------------------
def _strip_internal_fields(nodes: list) -> list:
    """Remove ts_dt / pp_name (internal fields) from node dicts before API response."""
    return [{k: v for k, v in n.items() if k not in ("ts_dt", "pp_name")} for n in nodes]


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------
def build_process_tree(behavior_id: str, timestamp: str, host: str,
                       behavior_image: str = None) -> dict:
    """
    Build process tree for a behavior. Returns locked output contract.
    Empty tree (no events in window) is valid — returns EMPTY_TREE shape.
    ES failure raises — not swallowed.

    behavior_image: pass src.get("image") from behavior doc.
                    Used to identify behavior_pid by name + closest timestamp.
                    Falls back to root if not matched.
    """
    # Stage 1 — may raise ValueError (bad ts) or ES exception
    hits, window_start, window_end = fetch_events(timestamp, host)

    if not hits:
        result = dict(EMPTY_TREE)
        result["window"] = {"start": window_start, "end": window_end}
        return result

    # Stage 2
    pid_map = build_pid_map(hits)

    if not pid_map:
        result = dict(EMPTY_TREE)
        result["window"] = {"start": window_start, "end": window_end}
        return result

    # Stage 3
    nodes, edges = link_parent_child(pid_map)

    # Drop monitoring-agent subtrees first: splunkd -> cmd -> btool chains run
    # every minute and would otherwise dominate the tree.
    pid_map = {pid: n for pid, n in pid_map.items() if not _under_agent_process(pid, pid_map)}

    # keep the interesting processes and their parents/children, drop the rest
    # otherwise the tree is all svchost and app store noise
    INTERESTING = {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "regsvr32.exe", "rundll32.exe", "schtasks.exe", "reg.exe",
        "whoami.exe", "ipconfig.exe", "netstat.exe", "netsh.exe", "wmic.exe",
        "systeminfo.exe", "hostname.exe", "net.exe", "nbtstat.exe", "arp.exe",
        "tasklist.exe", "curl.exe", "bitsadmin.exe", "certutil.exe", "sc.exe",
        "at.exe", "msbuild.exe", "installutil.exe", "bash", "sh", "curl", "wget",
        "nmap", "python", "python3", "ncat", "nc.exe",
    }
    keep = set()
    children = {}
    for pid, n in pid_map.items():
        children.setdefault(n["ppid"], []).append(pid)
    for pid, n in pid_map.items():
        if n["name"].lower() not in INTERESTING:
            continue
        keep.add(pid)
        cur = n["ppid"]
        while cur in pid_map and cur not in keep:
            keep.add(cur)
            cur = pid_map[cur]["ppid"]
        stack = list(children.get(pid, []))
        while stack:
            c = stack.pop()
            if c in keep:
                continue
            keep.add(c)
            stack.extend(children.get(c, []))
    if keep:
        nodes = [n for n in nodes if n["id"] in keep]
        kept_ids = {n["id"] for n in nodes}
        edges = [e for e in edges if e["source"] in kept_ids and e["target"] in kept_ids]
        pid_map = {pid: n for pid, n in pid_map.items() if pid in keep}
    if not nodes:
        result = dict(EMPTY_TREE)
        result["window"] = {"start": window_start, "end": window_end}
        return result

    # Stage 4
    root = select_root(nodes, pid_map)

    # behavior_pid: match by name AND closest timestamp to behavior timestamp
    # Multiple cmd.exe/powershell.exe can exist — timestamp proximity breaks tie
    behavior_pid = root  # default fallback
    if behavior_image:
        bname = behavior_image.split("\\")[-1].lower()
        try:
            behavior_ts = _parse_utc(timestamp)
        except ValueError:
            behavior_ts = None

        candidates = [n for n in nodes if n["name"].lower() == bname]
        if candidates and behavior_ts:
            # Pick candidate with timestamp closest to behavior timestamp
            candidates.sort(key=lambda n: abs((n["ts_dt"] - behavior_ts).total_seconds()))
            behavior_pid = candidates[0]["id"]
        elif candidates:
            behavior_pid = candidates[0]["id"]

    # Strip internal ts_dt before returning
    clean_nodes = _strip_internal_fields(nodes)

    return {
        "nodes":        clean_nodes,
        "edges":        edges,
        "root":         root,
        "node_count":   len(clean_nodes),
        "behavior_pid": behavior_pid,
        "window":       {"start": window_start, "end": window_end}
    }


# ---------------------------------------------------------------------------
# LINUX PROCESS TREE
#
# Same output contract as build_process_tree, but sourced from Elastic
# Defend process events (logs-endpoint.events.process-*). Trees are built
# from process.entity_id / process.parent.entity_id, which is immune to
# PID reuse. Field facts:
#   process.name, process.executable, process.args (list),
#   process.entity_id, process.parent.entity_id, event.action
# ---------------------------------------------------------------------------

# lynx-raw-evidence holds the archived bundle, which also carries the Linux
# endpoint process documents (same schema: process.entity_id / event.action).
LINUX_TREE_INDEX = "logs-endpoint.events.process-*,lynx-raw-evidence"

# Linux trees were flooded with kernel/system noise (kthreadd, kworker,
# systemd units, snapd, the Elastic agent itself). None of these are ever
# flagged by the detector, so clicking them shows "No behavior record
# matched". Mirror the Windows builder: keep attack-relevant processes and
# their parent/child lineage, drop everything else.
LINUX_INTERESTING = {
    "bash", "sh", "zsh", "curl", "wget", "python", "python3", "python2",
    "nc", "netcat", "ncat", "socat", "nmap", "base64", "openssl", "ssh", "scp",
    "sftp", "crontab", "cron", "systemctl", "service", "useradd", "usermod",
    "passwd", "chmod", "chown", "chattr", "dd", "tar", "gzip", "git", "find",
    "grep", "egrep", "zgrep", "sed", "awk", "cat", "head", "tail", "journalctl",
    "dmesg", "lscpu", "ip", "ss", "netstat", "iptables", "ufw", "whoami", "id",
    "uname", "env", "strings", "tcpdump", "masscan", "chisel", "perl", "ruby",
    "php", "node", "timeout", "at", "hostname", "ps", "kill", "pkill", "insmod",
    "modprobe", "mount", "umount", "sysctl", "w", "last", "lastlog", "faillog",
    "getent", "sudo", "su", "ping", "traceroute", "ftp", "telnet", "rsync",
    "busybox", "mkfifo", "nohup", "setsid", "screen", "tmux", "touch", "truncate",
    "rm", "mv", "cp", "mkdir", "echo", "printf", "xxd", "od", "hexdump", "shred",
}

LINUX_KERNEL_NOISE_PREFIXES = (
    "kworker", "ksoftirqd", "rcu_", "migration/", "watchdog/", "idle_inject/",
    "cpuhp/", "kblockd", "kdevtmpfs", "kcompactd", "khugepaged", "ksmd",
    "kauditd", "kintegrityd", "kstrp", "kthrotld", "kthreadd", "scsi_", "dm_",
    "jbd2/", "crypto", "bioset", "writeback", "oom_reaper", "mm_percpu_wq",
    "kaluad", "krfcommd", "kvm-", "kmpathd", "krpcd", "kpsmoused", "kacpi",
    "edac-", "ipv6_addrconf", "charger_manager", "deferred_probe", "devfreq_",
    "genpd_", "irq/", "kjournald", "md", "memcg_", "netns", "nfsiod", "nft",
    "scsi_eh", "scsi_tmf", "tpm", "uas", "usb-storage", "vhost", "virtio",
    "zswap", "md_misc",
)

LINUX_NOISE_NAMES = {
    "systemd", "systemd-journald", "systemd-logind", "systemd-resolved",
    "systemd-networkd", "systemd-timesyncd", "systemd-udevd", "systemd-userdbd",
    "systemd-oomd", "systemd-hostnamed", "systemd-localed", "systemd-timedated",
    "systemd-user-sessions", "systemd-sleep", "systemd-tmpfiles",
    "systemd-xdg-autostart-generator", "dbus-daemon", "dbus-broker",
    "snapd", "unattended-upgr", "packagekitd", "polkitd", "udisksd", "upowerd",
    "locale-check", "locale",
    "fwupd", "colord", "geoclue", "bluetoothd", "wpa_supplicant", "NetworkManager",
    "ModemManager", "avahi-daemon", "cupsd", "cups-browsed", "boltd",
    "switcheroo-control", "rtkit-daemon", "pipewire", "pipewire-pulse",
    "wireplumber", "pulseaudio", "gdm3", "gdm-wayland-ses", "gnome-shell",
    "gnome-session-b", "gsd-print", "gsd-color", "gsd-power", "evolution-alarm",
    "tracker-miner", "nautilus", "xdg-desktop-por", "xdg-document-por",
    "xdg-permission-", "at-spi-bus-laun", "at-spi2-registr", "ibus-daemon",
    "ibus-engine", "gvfsd", "goa-daemon", "goa-identity-se", "zeitgeist-datah",
    "elastic-agent", "elastic-endpoint", "filebeat", "metricbeat", "auditbeat",
    "packetbeat", "sshd", "dnsmasq", "snapfuse", "update-notifier", "whoopsie",
    "kerneloops", "apt-check", "dpkg", "apt", "apt-get", "apt-helper",
    "apt.systemd.daily", "apport", "gpgv", "udevadm", "vboxservice",
    "VBoxClient", "vboxclient", "VBoxService", "systemd-sysctl",
}

# The Elastic agent runs its own user/group enumeration (getent | cut,
# grep/sed over /etc) constantly. Those commands are also used by the attack
# scenarios, so we can't blocklist the names — instead we prune any subtree
# whose ancestry passes through an agent process.
AGENT_SELF_NAMES = {
    "elastic-agent", "elastic-endpoint", "filebeat", "metricbeat",
    "auditbeat", "packetbeat", "endpoint-security",
}

def _is_linux_noise(name: str) -> bool:
    """True for kernel threads and system housekeeping that never matter."""
    n = (name or "").lower()
    if n in LINUX_NOISE_NAMES:
        return True
    return n.startswith(LINUX_KERNEL_NOISE_PREFIXES)

def _is_linux_interesting(name: str) -> bool:
    """True for attack-relevant binaries (or script names)."""
    n = (name or "").lower()
    if n in LINUX_INTERESTING:
        return True
    # Scenario scripts run via interpreter shebangs; keep *.sh / *.py names
    return n.endswith((".sh", ".py", ".pl", ".rb"))


def build_linux_process_tree(behavior_id: str, timestamp: str, host: str,
                             behavior_image: str = None) -> dict:
    """Build a process tree from Linux process events. Same output contract."""
    ts = _parse_utc(timestamp)  # raises ValueError on bad ts

    window_start = _fmt_utc(ts - timedelta(minutes=15))
    window_end   = _fmt_utc(ts + timedelta(minutes=15))

    # Paginate through ALL exec events in the window. A busy 30-min window
    # holds thousands of execs (VBox build bursts, getent floods) and the
    # old single 1000-doc query only ever saw the first noise burst — the
    # real attack processes beyond the cap never made it into the tree.
    hits: list = []
    search_after = None
    while len(hits) < 20000:
        body = {
            "size": 2000,
            "query": {
                "bool": {
                    "must": [
                        {"term":  {"host.name": host}},
                        # Build the tree from process EXEC events only. The
                        # index also logs fork/end/uid_change churn (cron forks
                        # thousands of times) which floods the size cap and
                        # pushed real attack processes out of the window.
                        {"term":  {"event.action": "exec"}},
                        {"range": {"@timestamp": {
                            "gte": window_start,
                            "lte": window_end
                        }}}
                    ],
                    "must_not": [
                        # Kernel churn fills the window; exclude it up front so
                        # real userland processes survive the size cap.
                        # process.name is a keyword field (no .keyword subfield).
                        {"wildcard": {"process.name": w}}
                        for w in (
                            "kworker*", "ksoftirqd*", "rcu_*", "migration/*",
                            "watchdog/*", "idle_inject/*", "cpuhp/*", "kblockd*",
                            "kthreadd*", "irq/*", "edac-*", "kvm-*", "crypto*",
                            "bioset*", "writeback*", "oom_reaper*", "jbd2/*",
                            "scsi_*", "dm_*", "md*", "kdevtmpfs*", "kcompactd*",
                            "khugepaged*", "ksmd*", "kauditd*", "kintegrityd*",
                            "kstrp*", "kthrotld*", "mm_percpu_wq*", "kaluad*",
                            "krfcommd*", "kmpathd*", "krpcd*", "kpsmoused*",
                            "kacpi*", "ipv6_addrconf*", "charger_manager*",
                            "deferred_probe*", "devfreq_*", "genpd_*",
                            "kjournald*", "memcg_*", "netns*", "nfsiod*",
                            "nft*", "scsi_eh*", "scsi_tmf*", "tpm*", "uas*",
                            "usb-storage*", "vhost*", "virtio*", "zswap*",
                        )
                    ]
                }
            },
            "sort": [{"@timestamp": {"order": "asc"}}, {"_doc": {"order": "asc"}}],
            "_source": [
                "process.name",
                "process.executable",
                "process.args",
                "process.pid",
                "process.entity_id",
                "process.parent.pid",
                "process.parent.entity_id",
                "process.parent.name",
                "@timestamp"
            ]
        }
        if search_after:
            body["search_after"] = search_after
        resp = es.search(index=LINUX_TREE_INDEX, body=body,
                         ignore_unavailable=True, allow_no_indices=True)
        batch = resp["hits"]["hits"]
        if not batch:
            break
        hits.extend(batch)
        if len(batch) < 2000:
            break
        search_after = batch[-1]["sort"]

    if not hits:
        result = dict(EMPTY_TREE)
        result["window"] = {"start": window_start, "end": window_end}
        return result

    # entity_id map, first occurrence wins (asc sort)
    pid_map = {}
    for hit in hits:
        src = hit.get("_source", {})
        proc = src.get("process") or {}
        eid = proc.get("entity_id")
        if not eid:
            continue
        if eid in pid_map:
            continue

        name = proc.get("name") or "unknown"
        full_path = proc.get("executable") or name
        args = proc.get("args") or []
        cmd = " ".join(str(a) for a in args) if isinstance(args, list) else str(args)

        ts_str = src.get("@timestamp", "")
        try:
            ts_dt = _parse_utc(ts_str)
        except ValueError:
            ts_dt = datetime.min.replace(tzinfo=timezone.utc)

        pid_map[eid] = {
            "id":        eid,                     # linking key (entity_id)
            "pid":       proc.get("pid"),         # real OS pid for display
            "name":      name,
            "full_path": full_path,
            "cmd":       cmd,
            "ts":        ts_str,
            "ts_dt":     ts_dt,   # internal, stripped before response
            "ppid":      (proc.get("parent") or {}).get("entity_id") or "",
            "pp_name":   (proc.get("parent") or {}).get("name") or "",
        }

    if not pid_map:
        result = dict(EMPTY_TREE)
        result["window"] = {"start": window_start, "end": window_end}
        return result

    # The recorder captures each executed command but not the scenario shell
    # that spawned them. Synthesize a stub for any missing parent so the
    # father-son chain stays connected instead of showing lone root nodes.
    # The stub keeps the REAL parent's name (from process.parent.name) — the
    # name later decides whether the chain is attack lineage or service noise.
    stub_ids = set()
    for node in list(pid_map.values()):
        pp = node.get("ppid")
        if pp and pp not in pid_map:
            stub_ids.add(pp)
            pid_map[pp] = {
                "id":        pp,
                "pid":       None,
                "name":      node.get("pp_name") or "unknown",
                "full_path": "scenario-shell (parent not captured)",
                "cmd":       "",
                "ts":        "",
                "ts_dt":     datetime.min.replace(tzinfo=timezone.utc),
                "ppid":      "",
            }

    # Prune agent self-telemetry: the Elastic agent enumerates users/groups
    # constantly (getent | cut | grep /etc). Those commands overlap with the
    # attack names, so drop any subtree whose parent chain passes through an
    # agent process instead of blocklisting the command names.
    agent_pids = {
        pid for pid, n in pid_map.items()
        if (n.get("name") or "").lower() in AGENT_SELF_NAMES
    }

    def under_agent(pid: str) -> bool:
        seen = set()
        cur = pid
        while cur in pid_map and cur not in seen and len(seen) < 64:
            seen.add(cur)
            if cur in agent_pids:
                return True
            cur = pid_map[cur]["ppid"]
        return False

    pid_map = {pid: n for pid, n in pid_map.items() if not under_agent(pid)}

    # sysstat/logrotate housekeeping (debian-sa1 etc.) runs sed/cat/sh on a
    # timer and looks like attack activity. Drop the whole subtree.
    CRON_NOISE_NAMES = {"debian-sa1", "debian-sa", "sa1", "sa2", "sysstat"}

    def under_cron_noise(pid: str) -> bool:
        seen = set()
        cur = pid
        while cur in pid_map and cur not in seen and len(seen) < 64:
            seen.add(cur)
            if (pid_map[cur].get("name") or "").lower() in CRON_NOISE_NAMES:
                return True
            cur = pid_map[cur].get("ppid")
        return False

    pid_map = {pid: n for pid, n in pid_map.items() if not under_cron_noise(pid)}

    # Prune systemd service noise: services (logrotate, VBox setup shells,
    # systemd-executor jobs) run as direct children of systemd. They execute
    # the same binaries as attacks (getent, cut, chmod, journalctl...) but
    # their chains never pass through an attack shell. Only shells, login
    # paths and cron/sshd may legitimately anchor an attack chain under
    # systemd.
    SYSTEMD_CHILD_KEEP = {
        "cron", "sshd", "ssh", "su", "sudo", "bash", "sh", "zsh",
        "login", "getty", "agetty", "systemd",
    }

    # sysstat/logrotate run the same sed/cat/sh helpers as attacks on a timer;
    # their whole subtree is housekeeping noise and is dropped.
    CRON_NOISE_ANCESTORS = {"debian-sa1", "debian-sa", "sa1", "sa2", "sysstat"}

    def under_service_noise(pid: str) -> bool:
        seen = set()
        cur = pid
        while cur in pid_map and cur not in seen and len(seen) < 64:
            seen.add(cur)
            n = pid_map[cur]
            pp = n.get("ppid")
            if pp and pp in pid_map:
                pname = (pid_map[pp].get("name") or "").lower()
                if pname in CRON_NOISE_ANCESTORS:
                    return True
                if pname.startswith("systemd"):
                    name = (n.get("name") or "").lower()
                    if name not in SYSTEMD_CHILD_KEEP:
                        return True
            cur = pp
        return False

    pid_map = {pid: n for pid, n in pid_map.items() if not under_service_noise(pid)}

    # Same noise filtering as the Windows builder: keep attack-relevant
    # processes + their parent/child lineage, drop the rest (kernel threads,
    # systemd/snapd/agent housekeeping). Without this every ubuntu-desktop
    # case shows kthreadd/kworker churn with no behavior match.
    keep = set()
    children: dict = {}
    for pid, n in pid_map.items():
        children.setdefault(n["ppid"], []).append(pid)

    # Stub anchors: if a chain dies into a synthesized stub, the stub's name
    # (real process.parent.name from the event) decides whether this is
    # attack lineage. Service shells (dash under systemd, apt, VBox build
    # shells under make) run the same binaries as attacks but their chains
    # die into non-anchor stubs, so their subtrees are dropped as noise.
    # VBoxService is a safe anchor: the lab pushes scenario commands into
    # the VM via VirtualBox guest execution, so attack shells are ITS
    # children — but so are guest-property scripts, hence the rest of the
    # noise rules below.
    SAFE_ANCHORS = {"bash", "sh", "zsh", "cron", "sshd", "ssh", "su", "sudo",
                    "login", "getty", "agetty", "vboxservice"}

    def chain_ok(pid: str) -> bool:
        seen = set()
        cur = pid_map[pid].get("ppid")
        if not cur:
            # No parent recorded at all (build/desktop shells spawned without
            # lineage) — not attack lineage.
            return False
        while cur in pid_map and cur not in seen and len(seen) < 64:
            seen.add(cur)
            if cur in stub_ids:
                return (pid_map[cur].get("name") or "").lower() in SAFE_ANCHORS
            cur = pid_map[cur].get("ppid")
        # Chain ended without ever reaching an anchor stub (or a real anchor
        # process) — unresolved lineage, treat as noise.
        return False

    for pid, n in pid_map.items():
        if not _is_linux_interesting(n["name"]):
            continue
        if not chain_ok(pid):
            continue
        keep.add(pid)
        cur = n["ppid"]
        while cur in pid_map and cur not in keep:
            keep.add(cur)
            cur = pid_map[cur]["ppid"]
        stack = list(children.get(pid, []))
        while stack:
            c = stack.pop()
            if c in keep:
                continue
            keep.add(c)
            stack.extend(children.get(c, []))
    if keep:
        # Belt and braces: kernel threads can never be part of an attack chain.
        keep = {pid for pid in keep if not _is_linux_noise(pid_map[pid]["name"])}
        pid_map = {pid: n for pid, n in pid_map.items() if pid in keep}

    nodes, edges = link_parent_child(pid_map)
    root = select_root(nodes, pid_map)

    behavior_pid = root
    if behavior_image:
        bname = (behavior_image or "").split("/")[-1].lower()
        try:
            behavior_ts = _parse_utc(timestamp)
        except ValueError:
            behavior_ts = None

        candidates = [n for n in nodes if n["name"].lower() == bname]
        if candidates and behavior_ts:
            candidates.sort(key=lambda n: abs((n["ts_dt"] - behavior_ts).total_seconds()))
            behavior_pid = candidates[0]["id"]
        elif candidates:
            behavior_pid = candidates[0]["id"]

    clean_nodes = _strip_internal_fields(nodes)

    return {
        "nodes":        clean_nodes,
        "edges":        edges,
        "root":         root,
        "node_count":   len(clean_nodes),
        "behavior_pid": behavior_pid,
        "window":       {"start": window_start, "end": window_end}
    }
