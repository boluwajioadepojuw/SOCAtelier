# Elastic Stack for SOCAtelier

Elasticsearch 8.17 and Kibana 8.17 are the SIEM core of this lab. This folder
contains the compose stack, the Kibana startup script and the environment file.
The dashboards and saved searches live in the repository root under dashboards/.

## Services

| Service | Image | Port | Purpose |
|---|---|---|---|
| elasticsearch | docker.elastic.co/elasticsearch/elasticsearch:8.17.0 | 9200 | store and query telemetry |
| kibana | docker.elastic.co/kibana/kibana:8.17.0 | 5601 | Discover, KQL, dashboards and Security alerts |

Security is enabled (xpack.security). The stack is single-node, so cluster
health is yellow: all primary shards are assigned, replicas cannot be assigned.
That is expected for a one-node lab.

Data is stored in the Docker volume elastic_es-data. The compose file also maps
./snapshots to /snapshots for snapshot repositories.

## What is in the cluster (measured 28/11/2026)

| Index or data stream family | Documents | Source |
|---|---|---|
| logs-* (Elastic Defend endpoint + Windows + system logs) | 732,098 | endpoint, Sysmon, Winlog, PowerShell, syslog, auth |
| filebeat-* (Suricata NDR) | 29,800 | network detection events |
| lynx-* (cases, behaviours, actions, NOC, shifts) | 10,487 | Lynx application records |
| .internal.alerts-security.alerts-default-* | 2,847 | Elastic detection alerts |

Key data streams: logs-endpoint.events.process, .file, .library, .registry,
.network, .security; logs-windows.sysmon_operational (253k events);
logs-windows.powershell_operational; logs-winlog.winlog; logs-system.auth;
logs-system.syslog; logs-june10-sysmon-replay; filebeat-suricata.

## Kibana

Start it:

~~~bash
bash docker/elastic/start_kibana.sh
~~~

The script waits for Elasticsearch, starts Kibana with the repository compose
file, imports the dashboards and saved searches, and ensures the snapshot,
retention and SLM policies exist.

Open http://localhost:5601 and log in as **elastic**. The password is
ES_PASS in lynx/.env.

### Data views

- logs-* - all ECS log sources (endpoint, Windows, syslog)
- filebeat-* - Suricata NDR events
- lynx-* - Lynx cases, behaviours and actions

### Dashboards

- SOC Overview
- Threat Activity (Triage)
- Cross-Layer Correlation
- Persistence and Evasion
- Kill Chain Timeline

### Saved searches (Discover)

- SOC L1 - Windows logon triage (winlog Security: 4624/4625/4720/4732...)
- SOC L1 - Process creation and parent chain
- SOC L1 - PowerShell and script execution
- SOC L1 - NDR / Suricata events
- Lynx - case detections

Measured hit counts on 28/11/2026: logon triage 4,069; process creation
92,633; PowerShell 10,656; NDR 29,800; Lynx detections 10,487.

### Detection alerts

1,442 prebuilt Elastic detection rules are installed (98 enabled), mostly the
Sysmon and Windows rule set. There are 2,847 alerts: 410 critical, 598 high,
1,263 medium, 576 low. Top firing rules include PowerShell Script Dropped to
Disk, Executable Dropped in Temp Directory, Whoami Execution and Remote Thread
Injection. Open Security -> Alerts in Kibana to triage them.

## Which parts of the SOC/L1 Elastic module this covers

The SOC/L1 3.4 module ("Elastic Stack and Alert Triage With Elastic") is about
using Elastic as an analyst, not about installation:

| Module section | Where it is in this lab |
|---|---|
| Elastic Stack overview (Elasticsearch, Logstash, Beats, Kibana) | endpoint data streams, Filebeat NDR index, Kibana UI. Logstash is not used; data is imported into Elasticsearch directly |
| Discover tab, fields pane, index pattern, time filter, timeline | Kibana Discover with the logs-*, filebeat-* and lynx-* data views |
| KQL free text, AND/OR/NOT, field searches | verified with queries such as winlog.channel:Security and winlog.event_id:4624, process.name:powershell.exe, event.category:process and event.type:start |
| Visualizations and saved searches | Lens panels in the dashboards and the five saved searches above |
| Dashboards | five dashboards imported from dashboards/lynx-kibana-dashboards.ndjson |
| Alert triage across web, Sysmon and Windows Security logs | Security alerts plus the logon, process creation and PowerShell saved searches. Fields match the module: winlog.event_id, winlog.channel, winlog.task, winlog.event_data.TargetUserName, winlog.event_data.IpAddress, winlog.logon.type, process.name, process.parent.name, process.command_line, user.name, @timestamp |

Difference from the module: its VPN index (vpn_connections) is replaced by the
lab's real ECS data. The same Discover/KQL/dashboard workflow applies.

## Snapshots, retention and recovery

- Snapshot repository: lynx_backup (filesystem, /snapshots)
- Baseline snapshot: socatelier-baseline (status SUCCESS, 28/11/2026)
- SLM policy: lynx-daily-snapshot, daily at 02:30, keeps 14 days / 3-20 snapshots
- ILM policy: lynx-retention, deletes lynx-* indices after 365 days

Restore the baseline:

~~~bash
curl -u elastic:$ES_PASS -X POST "http://127.0.0.1:9200/_snapshot/lynx_backup/socatelier-baseline/_restore" \
  -H "Content-Type: application/json" \
  -d '{"indices":"logs-*,filebeat-*,lynx-*,*alerts-security*","ignore_unavailable":true,"include_global_state":false}'
~~~

This is a restore into the same cluster; stop Kibana first or use a separate
cluster when you do not want to overwrite live indices.

## Operational notes and limits

- Single node: no replicas, health is always yellow. Do not "fix" this by
  adding replicas.
- HTTP TLS is disabled for the lab (xpack.security.http.ssl.enabled=false).
  A production deployment needs TLS on 9200 and 5601.
- Kibana is memory limited to 2.3 GB and a 1 GB Node heap so it fits beside
  Elasticsearch on this machine.
- The Fleet server container is not running. Data is restored or replayed into
  Elasticsearch, not shipped live by agents. Endpoint data streams carry the
  original Elastic Defend documents.
- Kibana is a separate UI from the Lynx console. Lynx has its own investigation
  views and links to Kibana raw events where relevant.
