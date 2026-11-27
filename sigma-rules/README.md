# Sigma Rules

29 portable Sigma detection rules. Twelve were written from real attack
telemetry captured during a lab stress test on 10/06/2026; the remaining
seventeen are portable conversions of the matching Elastic rules shipped in
this repo (`detection-rules/lynx-detection-rules.ndjson`). Every rule is
mapped to MITRE ATT&CK.

## Source telemetry

- Host: WIN-SOC-01 (Windows 10, 10.77.20.10)
- Attack framework: Atomic Red Team (330 atomics installed)
- Detection pipeline: Sysmon via Elastic Agent into Elasticsearch
  (logs-winlog.winlog-default)
- Cases formed: 6 cases, 708 total behaviors, 16:45-17:16 UTC window
- Tactics seen: EXECUTION, PERSISTENCE, DISCOVERY, DEFENSE_EVASION,
  CREDENTIAL_ACCESS

## Rules

| File | Technique | Level | Source |
|---|---|---|---|
| lynx-account-created.yml | T1136.001 | Medium | Elastic conversion |
| lynx-archive-sensitive-files.yml | T1560.001 | Medium | Elastic conversion |
| lynx-art-execution.yml | T1059.001 | High | lab telemetry |
| lynx-defender-exclusion.yml | T1562.001 | High | Elastic conversion |
| lynx-discovery-scripted-parent.yml | T1033, T1082, T1016, T1049 | Medium | lab telemetry |
| lynx-exe-dropped-temp.yml | T1105 | Medium | lab telemetry |
| lynx-hidden-file-attribute.yml | T1564.001 | Low | Elastic conversion |
| lynx-lsass-credential-dump.yml | T1003.001 | Critical | lab telemetry |
| lynx-mshta-child-process.yml | T1218.005 | High | Elastic conversion |
| lynx-net-powershell-connection.yml | T1071.001, T1105 | Medium | Elastic conversion |
| lynx-office-spawning-script-host.yml | T1566.001 | High | Elastic conversion |
| lynx-ping-sweep.yml | T1018 | Low | Elastic conversion |
| lynx-procdump-lsass.yml | T1003.001 | High | Elastic conversion |
| lynx-process-from-unusual-directory.yml | T1036 | Low | Elastic conversion |
| lynx-ps1-discovery-persistence-chain.yml | T1059.001, T1033, T1082, T1053.005, T1547.001 | High | lab telemetry |
| lynx-ps1-download-cradle.yml | T1059.001, T1105 | High | lab telemetry |
| lynx-ps1-execution-policy-bypass.yml | T1059.001 | Medium | lab telemetry |
| lynx-rdp-file-created.yml | T1021.001 | Medium | Elastic conversion |
| lynx-registry-modification.yml | T1112 | Low | Elastic conversion |
| lynx-regquery-disk-enum.yml | T1012, T1082 | Low | lab telemetry |
| lynx-runkey-persistence.yml | T1547.001 | High | lab telemetry |
| lynx-schtasks-persistence.yml | T1053.005 | High | lab telemetry |
| lynx-suricata-exploit-alert.yml | T1190 | High | Elastic conversion |
| lynx-suricata-scan-alert.yml | T1046 | Low | Elastic conversion |
| lynx-suspicious-named-pipe.yml | T1055 | High | Elastic conversion |
| lynx-tasklist-lsass-discovery.yml | T1057, T1003.001 | High | lab telemetry |
| lynx-timestamp-change.yml | T1070.006 | Low | Elastic conversion |
| lynx-uac-bypass-registry.yml | T1548.002 | High | Elastic conversion |
| lynx-wmic-process-enum.yml | T1057, T1047 | Medium | lab telemetry |

## Log source mapping

These rules use standard Sigma log source categories. For this lab the
mapping is:

| Sigma category | Sysmon EID | Elasticsearch index |
|---|---|---|
| process_creation | EID 1 | logs-winlog.winlog-default |
| process_access | EID 10 | logs-winlog.winlog-default |
| file_event | EID 11 | logs-winlog.winlog-default |
| registry_set | EID 13 | logs-winlog.winlog-default |
| network_connection | EID 3 | logs-winlog.winlog-default |
| registry_event | EID 12/13/14 | logs-winlog.winlog-default |

## Notes

- Rules marked `status: test` were validated against lab telemetry but not
  hardened for production; `status: experimental` rules are portable
  conversions awaiting field-mapping validation in another SIEM.
- The false positive sections describe what was observed in this lab. Tune
  the filters for any other environment before use.
- Rule `lynx-ps1-discovery-persistence-chain.yml` (chain correlation) needs
  timeframe correlation in the SIEM to be fully effective. Standalone, it
  detects the individual child process patterns.

## Related

- IR-006 report: `investigation-reports/IR-006/`
- Lynx behavior profiles: `lynx/detect_signal_detector/signal_detector.py`
- Kibana detection rules: `detection-rules/lynx-detection-rules.ndjson`
- MITRE ATT&CK coverage map: the Coverage Map screen in Lynx
