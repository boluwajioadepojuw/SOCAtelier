# osTicket service desk setup

The Lynx console creates tickets through the osTicket bridge. This folder makes
the osTicket instance look and behave like a small SOC service desk instead of
a default installation.

## What gets configured

The script follows the normal osTicket post-install order:

| Area | Configuration |
|---|---|
| Roles | SOC Tier 1 Analyst, SOC Tier 2 Analyst, NOC Analyst |
| Departments | SOC - Tier 1, SOC - Tier 2, NOC - Network Operations (Maintenance kept) |
| Teams | SOC Tier 1, SOC Tier 2, NOC Shift |
| Agents | Boluwaji Adepoju (Tier 1), Giulia Fontana (Tier 2), Marco Rinaldi (NOC) + administrator |
| SLA plans | P1 Critical 1h, P2 High 4h, P3 Medium 8h, P4 Standard 24h |
| Help topics | Phishing report, Account access / MFA issue, Malware / EDR alert, Suspicious login / MFA, Network availability, Escalated investigation, Change request, Security alert triage |
| Canned responses | Acknowledgement, escalation, request more information, false-positive closure, confirmed-and-contained closure, Tier 2 update, NOC acknowledgement |
| Branding | Lynx logo on the client portal and agent login, dark login backdrop, company name Lynx Security Operations |
| Tickets | Demo tickets cleaned up; Lynx case tickets rewritten with real case data; three human-style tickets added (phishing report, MFA push bombing, shared drive outage) |

Doing this in osTicket directly is the same configuration an administrator would
enter under Admin Panel -> Manage (roles, departments, teams, SLA, help topics)
and Admin Panel -> Agents (agents), only scripted so it can be re-applied.

## Agent logins

| Username | Name | Department | Role | Password |
|---|---|---|---|---|
| ostadmin | Lynx Administrator | SOC - Tier 1 | All Access | Osticket1! |
| badepoju | Boluwaji Adepoju | SOC - Tier 1 | SOC Tier 1 Analyst | LynxLab1! |
| gfontana | Giulia Fontana | SOC - Tier 2 | SOC Tier 2 Analyst | LynxLab1! |
| mrinaldi | Marco Rinaldi | NOC - Network Operations | NOC Analyst | LynxLab1! |

The client portal is at http://localhost:8080/open.php and the agent panel at
http://localhost:8080/scp/.

## Ticket behaviour

- Lynx case tickets map to the matching case: subject like
  "Persistence activity detected on win-soc-01 (CASE-011)", body with case
  number, severity, host, detections, tactics and triage steps.
- Escalated cases go to SOC - Tier 2 with the Tier 2 topic and SLA.
- Closed cases are closed in osTicket too.
- Each case ticket has one analyst entry (acknowledgement, escalation note or
  closure note) so the thread looks like a real investigation.
- Three tickets come from users instead of the pipeline (phishing report, MFA
  push bombing, shared drive outage) and are handled by Tier 1 and NOC.

## Running it

~~~
python3 lynx/osticket_setup/apply_professional_setup.py
~~~

The script is idempotent. It talks to the osTicket MariaDB container through
docker exec and copies the branding files into the osTicket container. It does
not modify osTicket PHP files.

## Branding assets

- branding/client-logo.png: portal header logo
- branding/staff-logo.png: agent login logo
- branding/login-backdrop.png: replaces the default stock-photo login backdrop

The company name is stored in the osTicket company form and updates the footer
copyright.

## Note

This is a lab instance. Passwords, hostnames and ticket text are demo data for
the portfolio, not a production configuration.
