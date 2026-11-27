"""Regression guards for the measured tuning and the human-only ticketing rules."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lynx" / "quality"))
sys.path.insert(0, str(ROOT / "lynx" / "detect_signal_detector"))
sys.path.insert(0, str(ROOT / "lynx" / "bridge_osticket_ticket_automation"))

import benign_baseline as bb  # noqa: E402
import signal_detector as sd  # noqa: E402
import linux_profiles as lp  # noqa: E402


def test_benign_baseline_has_no_unwanted_false_positives():
    """The tuning must not regress: this is the measured promise."""
    summary = bb.summarize(bb.analyze())
    assert summary["unwanted_fp"] == 0, summary["unwanted_profiles"]


def test_at_job_profile_no_longer_matches_netstat():
    ev = bb.win_event(1, r"C:\Windows\System32\NETSTAT.EXE", "netstat -ano")
    matched, _ = sd.match_profile(sd.DETECTION_PROFILES["at_job_creation"], ev, 1)
    assert not matched


def test_at_job_profile_still_matches_real_at():
    ev = bb.win_event(1, r"C:\Windows\System32\at.exe", "at 12:00 cmd")
    matched, _ = sd.match_profile(sd.DETECTION_PROFILES["at_job_creation"], ev, 1)
    assert matched


def test_loopback_ping_is_not_a_sweep():
    ev = bb.win_event(1, r"C:\Windows\System32\PING.EXE", "ping -n 2 127.0.0.1")
    matched, _ = sd.match_profile(sd.DETECTION_PROFILES["ping_sweep"], ev, 1)
    assert not matched


def test_external_ping_still_counts_as_sweep_context():
    ev = bb.win_event(1, r"C:\Windows\System32\PING.EXE", "ping -n 4 8.8.8.8")
    matched, _ = sd.match_profile(sd.DETECTION_PROFILES["ping_sweep"], ev, 1)
    assert matched


def test_installer_temp_drop_is_not_flagged():
    ev = bb.win_event(11, r"C:\Windows\System32\msiexec.exe", "",
                      target_file=r"C:\Users\bob\AppData\Local\Temp\setup.exe")
    matched, _ = sd.match_profile(sd.DETECTION_PROFILES["exe_dropped_temp"], ev, 11)
    assert not matched


def test_unknown_process_temp_drop_is_still_flagged():
    ev = bb.win_event(11, r"C:\Users\bob\Downloads\evil.exe", "",
                      target_file=r"C:\Users\bob\AppData\Local\Temp\payload.exe")
    matched, _ = sd.match_profile(sd.DETECTION_PROFILES["exe_dropped_temp"], ev, 11)
    assert matched


def test_apt_tmp_write_is_not_a_tmp_binary_drop():
    ev = bb.linux_file("/tmp/apt-extract/pkg.deb", ".deb", proc="apt")
    matched, _ = lp_match("linux_binary_dropped_tmp", ev)
    assert not matched


def test_bash_tmp_binary_drop_is_still_flagged():
    ev = bb.linux_file("/tmp/.cache/payload", "", proc="bash")
    matched, _ = lp_match("linux_binary_dropped_tmp", ev)
    assert matched


def lp_match(profile_name, ev):
    return sd.match_linux_profile(lp.LINUX_PROFILES[profile_name], ev)


def test_bridge_has_no_automatic_export_or_closure():
    import osticket_bridge
    assert not hasattr(osticket_bridge, "sync_closed"), "automatic closure must not exist"
    assert not hasattr(osticket_bridge, "run_once"), "bulk export must not exist"
    assert hasattr(osticket_bridge, "export_single")
    assert hasattr(osticket_bridge, "closed_ticket_numbers")


def test_manual_ticket_requires_configuration():
    import osticket_bridge
    if osticket_bridge._configured():
        return  # a real lab env is configured; the human path is exercised live
    ticket_id, error = osticket_bridge.export_single("CASE-001")
    assert ticket_id is None
    assert "not configured" in error
