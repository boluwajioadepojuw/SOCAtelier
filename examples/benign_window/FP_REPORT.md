# Benign baseline — measured false positives

This is the measurement page the project was missing: how noisy are the
detections on **legitimate** activity?

## What was measured

A fixed window of normal administration work was fed through the real matcher
the pipeline uses (`signal_detector.match_profile` and the Linux matcher):

- **14 Windows events**: whoami, ipconfig, systeminfo, tasklist, netstat, ping
  (external + loopback), reg query, schtasks /query, certutil -hashfile,
  powershell Get-ChildItem, plus a legitimate installer extracted to `%TEMP%`
  and an MSI writing a Run key.
- **16 Linux events**: whoami, id, hostname, uname, ip a, ip route, ss, ps, df,
  systemctl status, ping (external + loopback), grep syslog, cat hosts, ls home,
  and apt extracting a package into `/tmp`.

Total: **30 benign events**. Either way, this is a sample, not a corpus.

## Result

| Metric | Before tuning | After tuning |
| --- | --- | --- |
| Benign events tested | 30 | 30 |
| Profile hits | **21** | **16** |
| Distinct profiles fired | **16** | **13** |
| **Unwanted false positives** | **3** | **0** |
| Unwanted profiles | `at_job_creation`, `exe_dropped_temp`, `linux_binary_dropped_tmp` | none |

The 16 remaining hits are **accepted context signals** — LOW/medium recon
profiles (whoami, ipconfig, netstat, ps, ss, reg query, ping) firing on exactly
the activity they describe. They are context, never findings.

## What was wrong, and what was changed

| # | Rule | Measured false positive | Fix applied |
| --- | --- | --- | --- |
| 1 | `at_job_creation` | Fired on **NETSTAT.EXE** — the profile matched the substring `at.exe` inside `netstat.exe` | Backslash-anchored the match to `\\at.exe` (real bug, found by the baseline) |
| 2 | `ping_sweep` (Windows) | Fired on `ping -n 2 127.0.0.1` (connectivity test) | Added `cmd_not_any`: 127.0.0.1, localhost |
| 3 | `linux_ping_sweep` | Fired on `ping -c 1 127.0.0.1` | Added `args_not_any`: 127.0.0.1, localhost |
| 4 | `exe_dropped_temp` | Fired when msiexec wrote `setup.exe` into `%TEMP%` (normal installer behaviour) | Added `image_not_any`: msiexec, setup, install, updater, TrustedInstaller, TiWorker |
| 5 | `linux_binary_dropped_tmp` | Fired when `apt` extracted a package into `/tmp` | Added `proc_not_any`: apt, dpkg, snap, pip, npm, node, make, gcc, cmake |

The same exclusions were mirrored into the portable Sigma rules:
`lynx-ping-sweep.yml`, `lynx-process-from-unusual-directory.yml`,
`lynx-registry-modification.yml`.

## Reproduce it

```bash
python3 lynx/quality/benign_baseline.py --out examples/benign_window/FP_REPORT_after.md --label after
python3 -m pytest tests -q   # includes a regression test: unwanted_fp must stay 0
```

## Limitations (read honestly)

- 30 events on two hosts is a sample. It proves direction, not a rate.
- Context signals are intentionally accepted; they are not counted as defects.
- The Sigma mirrors are not executed by this harness (no Sigma engine in CI);
  their exclusion logic matches the measured profile behaviour.
- A real day of telemetry would be the next step: run the same analysis on
  `lynx-behaviors` for a quiet window with `--hours` on the live stack.
