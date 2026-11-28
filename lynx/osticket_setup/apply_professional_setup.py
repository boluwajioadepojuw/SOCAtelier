#!/usr/bin/env python3
"""Apply a realistic service-desk configuration to the local osTicket instance.

Order follows a normal osTicket post-install: roles -> departments -> teams ->
agents -> users -> SLA plans -> help topics -> canned responses, then the demo
tickets are cleaned up and the Lynx tickets rewritten as analyst tickets.

Run from the repository root with the osTicket containers running:

    python3 lynx/osticket_setup/apply_professional_setup.py

Idempotent: re-running refreshes the configuration instead of duplicating it.
"""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

DB = [
    "docker", "exec", "-i", "osticket-db-1",
    "mariadb", "-uroot", "-posticket_root", "osticket",
    "--batch", "--raw", "--skip-column-names",
]
APP = "http://127.0.0.1:8000/api"
BRANDING = Path(__file__).parent / "branding"
PASSWORD = "LynxLab1!"
REQUESTER_PASSWORD = "LynxUser1!"
BT = chr(96)
NOW = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def sql(statement: str) -> str:
    proc = subprocess.run(DB, input=statement, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError("SQL failed: " + statement[:160] + "\n--- stderr tail ---\n" + proc.stderr[-900:])
    return proc.stdout


def query(statement: str) -> list[list[str]]:
    out = sql(statement)
    return [line.split("\t") for line in out.splitlines() if line]


def scalar(statement: str, default: str = "0") -> str:
    rows = query(statement)
    return rows[0][0] if rows and rows[0] else default


def q(value) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


def php_hash(password: str) -> str:
    proc = subprocess.run(
        ["docker", "exec", "osticket-osticket-1", "php", "-r",
         "echo password_hash($argv[1], PASSWORD_BCRYPT);", "--", password],
        capture_output=True, text=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError("could not hash password: " + proc.stderr[:400])
    return proc.stdout.strip()


def fetch_cases() -> list[dict]:
    with urllib.request.urlopen(APP + "/cases", timeout=60) as response:
        return json.loads(response.read().decode())["cases"]


def ticket_subject(case: dict) -> str:
    tactics = [str(t).upper() for t in (case.get("tactics_seen") or [])]
    if "PERSISTENCE" in tactics:
        what = "Persistence activity detected"
    elif "CREDENTIAL_ACCESS" in tactics:
        what = "Possible credential access"
    elif "DEFENSE_EVASION" in tactics and "EXECUTION" in tactics:
        what = "Suspicious script execution"
    elif "DISCOVERY" in tactics and "EXECUTION" in tactics:
        what = "Reconnaissance and command activity"
    elif "COLLECTION" in tactics:
        what = "Suspicious collection activity"
    else:
        what = "Suspicious endpoint activity"
    host = (case.get("asset") or {}).get("host") or case.get("grouped_by", {}).get("shared_host", "unknown host")
    return f"{what} on {host} ({case['case_id']})"


def ticket_body(case: dict) -> str:
    asset = case.get("asset") or {}
    grouped = case.get("grouped_by") or {}
    host = asset.get("host") or grouped.get("shared_host", "unknown")
    tactics = ", ".join(case.get("tactics_seen") or []) or "n/a"
    lines = [
        "Security alert from the Lynx detection pipeline",
        "",
        "Case: " + case["case_id"],
        "Severity: " + str(case.get("highest_severity") or "n/a"),
        "Risk score: " + str(case.get("risk_score")),
        "Host: " + host + " (criticality " + str(asset.get("criticality") or "n/a") + ")",
        "Detections: " + str(case.get("behavior_count")) + " behaviours",
        "Tactics: " + tactics,
        "Time window: " + str(grouped.get("time_window") or "n/a"),
        "Current status: " + str(case.get("status") or "OPEN"),
        "",
        "Summary",
        case.get("case_summary") or "Lynx grouped these detections into one investigation.",
        "",
        "Triage steps",
        "1. Confirm the process tree and parent chain of the flagged process.",
        "2. Check the host for persistence artefacts and new services or scheduled tasks.",
        "3. Correlate the same window with network and authentication telemetry.",
        "4. Decide: confirm, contain, or document as a false positive.",
        "",
        "Handling",
        "Tier 1: triage and evidence capture. Escalate to Tier 2 when confirmed.",
        "Tier 2: scope, containment, eradication and recovery.",
        "",
        "Created automatically from Lynx; analyst notes are added as the investigation progresses.",
    ]
    if case.get("triage_notes"):
        lines += ["", "Existing analyst notes"]
        for note in case["triage_notes"]:
            lines.append("- " + str(note.get("actor") or "analyst") + ": " + str(note.get("note") or ""))
    if case.get("closure_note"):
        lines += ["", "Closure note", str(case["closure_note"])]
    return "\n".join(lines)


def grace_hours_for(severity: str) -> int:
    return {"CRITICAL": 1, "HIGH": 4, "MEDIUM": 8}.get((severity or "").upper(), 24)


def priority_for(severity: str) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2}.get((severity or "").upper(), 1)


def run() -> None:
    print("osTicket professional setup")
    cases = fetch_cases()
    by_ticket = {str(c["osticket_ticket_id"]): c for c in cases if c.get("osticket_ticket_id")}
    if not by_ticket:
        raise RuntimeError("no Lynx cases with ticket numbers")

    role_l1 = json.dumps({
        "ticket.assign": 1, "ticket.close": 1, "ticket.create": 1, "ticket.edit": 1,
        "ticket.link": 1, "ticket.merge": 1, "ticket.reply": 1, "ticket.refer": 1,
        "ticket.release": 1, "ticket.transfer": 1, "task.assign": 1, "task.close": 1,
        "task.create": 1, "task.edit": 1, "task.reply": 1, "task.transfer": 1,
        "canned.manage": 1,
    })
    role_l2 = json.dumps({
        "ticket.assign": 1, "ticket.close": 1, "ticket.create": 1, "ticket.delete": 1,
        "ticket.edit": 1, "thread.edit": 1, "ticket.link": 1, "ticket.markanswered": 1,
        "ticket.merge": 1, "ticket.reply": 1, "ticket.refer": 1, "ticket.release": 1,
        "ticket.transfer": 1, "task.assign": 1, "task.close": 1, "task.create": 1,
        "task.delete": 1, "task.edit": 1, "task.reply": 1, "task.transfer": 1,
        "canned.manage": 1,
    })
    stmts = [
        "DELETE FROM ost_role WHERE id IN (5,6,7);",
        "INSERT INTO ost_role (id,flags,name,permissions,notes,created,updated) VALUES"
        f" (5,1,'SOC Tier 1 Analyst',{q(role_l1)},'Triage, respond and assign. No deletion or thread editing.',{q(NOW)},{q(NOW)}),"
        f" (6,1,'SOC Tier 2 Analyst',{q(role_l2)},'Full investigation role for escalated cases.',{q(NOW)},{q(NOW)}),"
        f" (7,1,'NOC Analyst',{q(role_l1)},'Network operations triage and incident handling.',{q(NOW)},{q(NOW)});",
        "UPDATE ost_department SET name='SOC - Tier 1', signature='Lynx SOC | Tier 1 triage | 07:00-19:00', path='/1/' WHERE id=1;",
        "DELETE FROM ost_department WHERE id=4;",
        f"INSERT INTO ost_department (id,pid,tpl_id,sla_id,schedule_id,email_id,autoresp_email_id,manager_id,flags,name,signature,ispublic,group_membership,ticket_auto_response,message_auto_response,path,updated,created)"
        f" VALUES (4,0,0,0,0,0,0,0,4,'SOC - Tier 2','Lynx SOC | Tier 2 investigation and containment | 07:00-19:00',1,1,1,1,'/4/',{q(NOW)},{q(NOW)});",
        "UPDATE ost_department SET name='NOC - Network Operations', signature='NOC | availability and network incidents | 24/7', ispublic=1, path='/3/' WHERE id=3;",
        "UPDATE ost_team SET name='SOC Tier 1', notes='Tier 1 analysts: triage, acknowledgement, escalation.' WHERE team_id=1;",
        "DELETE FROM ost_team WHERE team_id IN (2,3);",
        f"INSERT INTO ost_team (team_id,lead_id,flags,name,notes,created,updated) VALUES"
        f" (2,0,1,'SOC Tier 2','Tier 2 analysts: scoping, containment, eradication.',{q(NOW)},{q(NOW)}),"
        f" (3,0,1,'NOC Shift','Network operations shift team.',{q(NOW)},{q(NOW)});",
        "UPDATE ost_sla SET name='P4 - Standard (24 hours)', grace_period=24, flags=3 WHERE id=1;",
        "DELETE FROM ost_sla WHERE id IN (2,3,4);",
        f"INSERT INTO ost_sla (id,flags,grace_period,name,notes,created,updated) VALUES"
        f" (2,3,1,'P1 - Critical (1 hour)','Security incidents with confirmed or likely compromise.',{q(NOW)},{q(NOW)}),"
        f" (3,3,4,'P2 - High (4 hours)','High severity detections requiring investigation.',{q(NOW)},{q(NOW)}),"
        f" (4,3,8,'P3 - Medium (8 hours)','Medium severity or single-host findings.',{q(NOW)},{q(NOW)});",
        "DELETE FROM ost_help_topic WHERE topic_id BETWEEN 12 AND 21;",
        "UPDATE ost_help_topic SET topic='General question', dept_id=1, priority_id=2, sla_id=1, team_id=1, ispublic=1, flags=2 WHERE topic_id=1;",
        "UPDATE ost_help_topic SET topic='Feedback', dept_id=1, priority_id=2, sla_id=1, team_id=0, ispublic=1, flags=2 WHERE topic_id=2;",
        "UPDATE ost_help_topic SET topic='Phishing report', dept_id=1, priority_id=3, sla_id=3, team_id=1, ispublic=1, flags=2 WHERE topic_id=10;",
        "UPDATE ost_help_topic SET topic='Account access / MFA issue', dept_id=1, priority_id=3, sla_id=3, team_id=1, ispublic=1, flags=2 WHERE topic_id=11;",
        f"INSERT INTO ost_help_topic (topic_id,topic_pid,ispublic,noautoresp,flags,status_id,priority_id,dept_id,staff_id,team_id,sla_id,page_id,sequence_id,sort,topic,number_format,notes,created,updated) VALUES"
        f" (12,0,0,0,2,0,3,1,0,1,2,0,0,0,'Malware / EDR alert',NULL,'EDR or antivirus detection that needs investigation.',{q(NOW)},{q(NOW)}),"
        f" (13,0,0,0,2,0,3,1,0,1,3,0,0,0,'Suspicious login / MFA',NULL,'Failed logins, MFA abuse or credential access alerts.',{q(NOW)},{q(NOW)}),"
        f" (14,0,1,0,2,0,3,3,0,3,2,0,0,0,'Network availability',NULL,'Outage, latency or connectivity incident handled by NOC.',{q(NOW)},{q(NOW)}),"
        f" (15,0,0,0,2,0,2,4,0,2,3,0,0,0,'Escalated investigation',NULL,'Tier 1 confirmed the alert and escalated it.',{q(NOW)},{q(NOW)}),"
        f" (16,0,1,0,2,0,2,4,0,2,1,0,0,0,'Change request',NULL,'Planned change or maintenance window request.',{q(NOW)},{q(NOW)}),"
        f" (17,0,0,0,2,0,3,1,0,1,3,0,0,0,'Security alert triage',NULL,'Lynx detection ticket for Tier 1 triage.',{q(NOW)},{q(NOW)}),"
        f" (18,0,0,0,2,0,3,1,0,1,2,0,0,0,'Security alert triage P1',NULL,'Tier 1 ticket with P1 SLA (1 hour).',{q(NOW)},{q(NOW)}),"
        f" (19,0,0,0,2,0,3,1,0,1,3,0,0,0,'Security alert triage P2',NULL,'Tier 1 ticket with P2 SLA (4 hours).',{q(NOW)},{q(NOW)}),"
        f" (20,0,0,0,2,0,3,1,0,1,4,0,0,0,'Security alert triage P3',NULL,'Tier 1 ticket with P3 SLA (8 hours).',{q(NOW)},{q(NOW)}),"
        f" (21,0,0,0,2,0,3,1,0,1,1,0,0,0,'Security alert triage P4',NULL,'Tier 1 ticket with P4 SLA (24 hours).',{q(NOW)},{q(NOW)});",
    ]
    pw = php_hash(PASSWORD)
    stmts += [
        "DELETE FROM ost_team_member WHERE staff_id IN (SELECT staff_id FROM ost_staff WHERE username IN ('badepoju','gfontana','mrinaldi'));",
        "DELETE FROM ost_staff WHERE username IN ('badepoju','gfontana','mrinaldi');",
        f"INSERT INTO ost_staff (dept_id,role_id,username,firstname,lastname,passwd,backend,email,phone,phone_ext,mobile,signature,lang,timezone,locale,notes,isactive,isadmin,isvisible,assigned_only,show_assigned_tickets,change_passwd,max_page_size,default_signature_type,default_paper_size,created,updated) VALUES"
        f" (1,5,'badepoju','Boluwaji','Adepoju',{q(pw)},NULL,'b.adepoju@lynxsoc.local','','','','SOC Tier 1 Analyst','en_US','Europe/Rome','en_US','Tier 1 triage and escalation.',1,0,1,0,0,0,25,'none','A4',{q(NOW)},{q(NOW)}),"
        f" (4,6,'gfontana','Giulia','Fontana',{q(pw)},NULL,'g.fontana@lynxsoc.local','','','','SOC Tier 2 Analyst','en_US','Europe/Rome','en_US','Tier 2 investigation and containment.',1,0,1,0,0,0,25,'none','A4',{q(NOW)},{q(NOW)}),"
        f" (3,7,'mrinaldi','Marco','Rinaldi',{q(pw)},NULL,'m.rinaldi@lynxsoc.local','','','','NOC Analyst','en_US','Europe/Rome','en_US','NOC shift: availability and network incidents.',1,0,1,0,0,0,25,'none','A4',{q(NOW)},{q(NOW)});",
        "UPDATE ost_staff SET firstname='Lynx', lastname='Administrator', email='admin@lynxsoc.local', signature='osTicket administrator' WHERE staff_id=1;",
    ]
    sql("\n".join(stmts))

    l1 = scalar("SELECT staff_id FROM ost_staff WHERE username='badepoju';")
    l2 = scalar("SELECT staff_id FROM ost_staff WHERE username='gfontana';")
    noc = scalar("SELECT staff_id FROM ost_staff WHERE username='mrinaldi';")
    sql(f"INSERT INTO ost_team_member (team_id,staff_id,flags) VALUES ({l1},1,0),({l2},2,0),({noc},3,0);")

    canned = {
        1: ("L1 - Security alert acknowledged",
            "Hi,\n\nWe have received the security alert and opened an investigation. "
            "We are reviewing the endpoint telemetry and the affected process chain now. "
            "We will update you once triage is complete or if we need more information.\n\n"
            "Lynx SOC - Tier 1"),
        2: ("L1 - Escalated to Tier 2",
            "Hi,\n\nTier 1 triage confirmed the activity is not expected on this host. "
            "The case has been escalated to the Tier 2 investigation team for scoping and containment. "
            "The original ticket stays open and the analyst team is tracking it.\n\n"
            "Lynx SOC - Tier 1"),
        3: ("L1 - Request more information",
            "Hi,\n\nTo finish triage we need a bit more detail:\n"
            "- what the user was doing when the alert fired\n"
            "- whether the file or link involved was opened\n"
            "- any recent software installation or login from a new location\n\n"
            "Reply on this ticket and we will continue.\n\nLynx SOC - Tier 1"),
        4: ("Closure - false positive",
            "Hi,\n\nThe activity was reviewed against the host baseline and the software inventory. "
            "It matches a known administrative or business process, so we are closing this as a false positive. "
            "No action is required from the user. If similar alerts reappear, reply on this ticket.\n\n"
            "Lynx SOC - Tier 1"),
        5: ("Closure - confirmed and contained",
            "Hi,\n\nThe alert was confirmed and handled. The affected process was stopped, "
            "the persistence artefact was removed and the host was checked for additional indicators. "
            "No further action is required at this time; monitoring remains in place.\n\n"
            "Lynx SOC - Tier 1"),
        6: ("L2 - Investigation update",
            "Investigation update:\n"
            "- scope confirmed on the affected host\n"
            "- indicators matched against the case evidence\n"
            "- containment steps applied and verified\n"
            "Next: recovery checks and a short after-action note on this ticket.\n\n"
            "Lynx SOC - Tier 2"),
        7: ("NOC - Availability incident acknowledged",
            "Hi,\n\nThe NOC is aware of the availability report and has started checking the affected service. "
            "We will post an update as soon as monitoring confirms the impact and the scope.\n\n"
            "Lynx NOC"),
    }
    sql("DELETE FROM ost_canned_response WHERE canned_id BETWEEN 3 AND 9;")
    for cid, (title, response) in canned.items():
        if cid <= 2:
            sql(f"UPDATE ost_canned_response SET dept_id=1, title={q(title)}, response={q(response)} WHERE canned_id={cid};")
        else:
            dept = 4 if title.startswith("L2") else (3 if title.startswith("NOC") else 1)
            sql(f"INSERT INTO ost_canned_response (canned_id,dept_id,isenabled,title,response,lang,notes,created,updated)"
                f" VALUES ({cid},{dept},1,{q(title)},{q(response)},'en_US',NULL,{q(NOW)},{q(NOW)});")

    users = {
        4: ("Lynx Detection", "detections@lynxsoc.local"),
        5: ("Elena Ricci", "elena.ricci@lynxsoc.local"),
        6: ("Luca Bianchi", "luca.bianchi@lynxsoc.local"),
        7: ("Sara Conti", "sara.conti@lynxsoc.local"),
    }
    sql("DELETE FROM ost_user_email WHERE user_id IN (4,5,6,7);")
    sql("DELETE FROM ost_user WHERE id IN (4,5,6,7);")
    for uid, (name, address) in users.items():
        sql(f"INSERT INTO ost_user (id,org_id,default_email_id,status,name,created,updated)"
            f" VALUES ({uid},0,{uid},0,{q(name)},{q(NOW)},{q(NOW)});")
        sql(f"INSERT INTO ost_user_email (id,user_id,flags,address) VALUES ({uid},{uid},0,{q(address)});")

    # ------------------------------------- organisations + registered requesters
    # osTicket shows a ticket requester as "Guest" until it has a portal account.
    # We make the requesters registered and give them organisations so the User
    # Directory reads like a company directory, not an auto-created guest list.
    requester_hash = php_hash(REQUESTER_PASSWORD)
    for oid, name, domain in [
        (2, "Lynx SOC", "lynxsoc.local"),
        (3, "Finance", "finance.lynxsoc.local"),
        (4, "Engineering", "engineering.lynxsoc.local"),
        (5, "Operations", "operations.lynxsoc.local"),
    ]:
        sql(f"INSERT INTO ost_organization (id,name,manager,status,domain,extra,created,updated)"
            f" VALUES ({oid},{q(name)},'',0,{q(domain)},NULL,{q(NOW)},{q(NOW)})"
            f" ON DUPLICATE KEY UPDATE name=VALUES(name), domain=VALUES(domain);")
    for uid, org_id in [(4, 2), (5, 3), (6, 4), (7, 5)]:
        sql(f"UPDATE ost_user SET org_id={org_id} WHERE id={uid};")
    sql("DELETE FROM ost_user_account WHERE user_id IN (4,5,6,7);")
    for uid, username in [
        (4, "detections@lynxsoc.local"),
        (5, "elena.ricci@lynxsoc.local"),
        (6, "luca.bianchi@lynxsoc.local"),
        (7, "sara.conti@lynxsoc.local"),
    ]:
        sql(f"INSERT INTO ost_user_account (user_id,status,timezone,lang,username,passwd,backend,extra,registered)"
            f" VALUES ({uid},1,'Europe/Rome','en_US',{q(username)},{q(requester_hash)},'local',NULL,{q(NOW)});")

    numbers_sql = ",".join(q(n) for n in sorted(by_ticket.keys()))
    kept_ids = [r[0] for r in query(f"SELECT ticket_id FROM ost_ticket WHERE number IN ({numbers_sql});")]
    ids_sql = ",".join(kept_ids)
    sql(f"DELETE FROM ost_thread_entry WHERE thread_id IN (SELECT ticket_id FROM ost_ticket WHERE ticket_id NOT IN ({ids_sql}));")
    sql(f"DELETE FROM ost_thread_collaborator WHERE thread_id IN (SELECT ticket_id FROM ost_ticket WHERE ticket_id NOT IN ({ids_sql}));")
    sql(f"DELETE FROM ost_thread_event WHERE thread_id IN (SELECT ticket_id FROM ost_ticket WHERE ticket_id NOT IN ({ids_sql}));")
    sql(f"DELETE FROM ost_thread WHERE object_type='T' AND object_id NOT IN ({ids_sql});")
    sql(f"DELETE FROM ost_ticket__cdata WHERE ticket_id NOT IN ({ids_sql});")
    sql(f"DELETE FROM ost_ticket WHERE ticket_id NOT IN ({ids_sql});")
    sql("DELETE FROM ost_user_email WHERE user_id IN (2,3);")
    sql("DELETE FROM ost_user WHERE id IN (2,3);")

    stmts = []
    for number, case in sorted(by_ticket.items()):
        row = query(f"SELECT ticket_id, created FROM ost_ticket WHERE number={q(number)};")
        if not row:
            continue
        ticket_id, created = row[0][0], row[0][1]
        sev = str(case.get("highest_severity") or "LOW")
        status = str(case.get("status") or "OPEN")
        subject = ticket_subject(case)
        body = ticket_body(case)
        due = (datetime.strptime(created, "%Y-%m-%d %H:%M:%S") + timedelta(hours=grace_hours_for(sev))).strftime("%Y-%m-%d %H:%M:%S")
        if status == "ESCALATED":
            dept, team, staff, topic, status_id = 4, 2, l2, 15, 1
            entry_type, reply_text = "N", ("Tier 1 triage complete. Process chain and raw events captured in Lynx. "
                                           "Activity is consistent with the detection profile and not with the host baseline. "
                                           "Escalating for containment.")
        elif status == "CLOSED":
            dept, team, staff, topic, status_id = 1, 1, l1, 17, 3
            entry_type, reply_text = "R", ("Reviewed the detection against the host baseline and the case evidence. "
                                           "The finding matches the documented closure reason, so the ticket is closed. "
                                           "Reopen if the activity returns.")
        else:
            dept, team, staff, topic, status_id = 1, 1, l1, 17, 1
            entry_type, reply_text = "R", ("Acknowledged. We are reviewing the process tree and the detections in the same window. "
                                           "Next update after triage, within the SLA for this priority.")
        sla = {"CRITICAL": 2, "HIGH": 3, "MEDIUM": 4}.get(sev.upper(), 1)
        priority = priority_for(sev)
        closed = f", closed={q(created)}" if status == "CLOSED" else ""
        stmts.append(
            f"UPDATE ost_ticket SET user_id=4,user_email_id=4,status_id={status_id},dept_id={dept},sla_id={sla},topic_id={topic},"
            f"staff_id={staff},team_id={team},isanswered=1,isoverdue=0,duedate={q(due)},est_duedate={q(due)}{closed},"
            f"lastupdate={q(NOW)},updated={q(NOW)} WHERE ticket_id={ticket_id};"
        )
        stmts.append(
            f"INSERT INTO ost_ticket__cdata (ticket_id,subject,priority) VALUES ({ticket_id},{q(subject)},{q(str(priority))})"
            f" ON DUPLICATE KEY UPDATE subject=VALUES(subject),priority=VALUES(priority);"
        )
        stmts.append(
            f"UPDATE ost_thread_entry SET user_id=4,title={q(subject)},body={q(body)},poster='Lynx Detection',source='API',format='text'"
            f" WHERE thread_id={ticket_id} AND type='M' ORDER BY id LIMIT 1;"
        )
        stmts.append(f"UPDATE ost_thread SET lastmessage={q(created)},lastresponse={q(created)} WHERE id={ticket_id};")
        stmts.append(f"DELETE FROM ost_thread_entry WHERE thread_id={ticket_id} AND type IN ('R','N');")
        when = (datetime.strptime(created, "%Y-%m-%d %H:%M:%S") + timedelta(minutes=40)).strftime("%Y-%m-%d %H:%M:%S")
        stmts.append(
            f"INSERT INTO ost_thread_entry (thread_id,staff_id,user_id,type,flags,poster,source,title,body,format,ip_address,created,updated)"
            f" VALUES ({ticket_id},{staff},0,{q(entry_type)},0,'Boluwaji Adepoju','Agent','',{q(reply_text)},'text','127.0.0.1',{q(when)},{q(when)});"
        )
    sql("\n".join(stmts))

    human_tickets = [
        dict(ticket_id=200, number="510384", user=5, poster="Elena Ricci", dept=1, team=1, topic=10,
             sla=3, priority=3, staff=0,
             subject="Phishing email reported - possible credential harvesting",
             body="A user reported a suspicious email asking for a Microsoft 365 sign-in.\n\n"
                  "Sender: it-support@m365-secure-login.example\nThe sender domain is not ours.\n"
                  "Subject: Action required - mailbox storage full\n"
                  "The link points to a login page outside our tenant.\n\n"
                  "Two colleagues received the same message. No one has clicked the link.\n"
                  "Requested: confirm whether the domain is malicious and block it if needed."),
        dict(ticket_id=201, number="510385", user=6, poster="Luca Bianchi", dept=1, team=1, topic=11,
             sla=3, priority=3, staff=int(l1),
             subject="Repeated MFA prompts - possible push bombing",
             body="Since this morning I keep receiving Microsoft Authenticator prompts that I did not start.\n\n"
                  "Three prompts in the last hour, all denied. My password may be known to someone else.\n"
                  "I am still able to sign in normally.\n\n"
                  "Requested: check for suspicious sign-in attempts and help me secure the account."),
        dict(ticket_id=202, number="510386", user=7, poster="Sara Conti", dept=3, team=3, topic=14,
             sla=4, priority=2, staff=int(noc),
             subject="Shared drive unreachable after maintenance window",
             body="Users on the second floor cannot reach the shared drive since the maintenance window ended.\n\n"
                  "Impact: about 20 users, file access only, email is working.\n"
                  "The server responds to ping, but the share does not mount.\n\n"
                  "Requested: check the service and confirm when the share is available again."),
    ]
    stmts = ["DELETE FROM ost_thread_entry WHERE thread_id IN (200,201,202);",
             "DELETE FROM ost_thread WHERE id IN (200,201,202);",
             "DELETE FROM ost_ticket__cdata WHERE ticket_id IN (200,201,202);",
             "DELETE FROM ost_ticket WHERE ticket_id IN (200,201,202);"]
    for t in human_tickets:
        grace = 4 if t["sla"] == 3 else (8 if t["sla"] == 4 else 1)
        created = (datetime.now(timezone.utc) - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M:%S")
        due = (datetime.now(timezone.utc) + timedelta(hours=grace)).strftime("%Y-%m-%d %H:%M:%S")
        answered = 1 if t["staff"] else 0
        stmts.append(
            f"INSERT INTO ost_ticket (ticket_id,ticket_pid,number,user_id,user_email_id,status_id,dept_id,sla_id,topic_id,staff_id,team_id,email_id,lock_id,flags,sort,ip_address,source,source_extra,isoverdue,isanswered,duedate,est_duedate,reopened,closed,lastupdate,created,updated)"
            f" VALUES ({t['ticket_id']},NULL,{q(t['number'])},{t['user']},{t['user']},1,{t['dept']},{t['sla']},{t['topic']},{t['staff']},{t['team']},0,0,0,0,'127.0.0.1','Web',NULL,0,{answered},{q(due)},{q(due)},NULL,NULL,{q(created)},{q(created)},{q(created)});"
        )
        stmts.append(f"INSERT INTO ost_ticket__cdata (ticket_id,subject,priority) VALUES ({t['ticket_id']},{q(t['subject'])},{q(str(t['priority']))});")
        stmts.append(f"INSERT INTO ost_thread (id,object_id,object_type,extra,lastresponse,lastmessage,created) VALUES ({t['ticket_id']},{t['ticket_id']},'T',NULL,{q(created)},{q(created)},{q(created)});")
        stmts.append(
            f"INSERT INTO ost_thread_entry (thread_id,staff_id,user_id,type,flags,poster,source,title,body,format,ip_address,created,updated)"
            f" VALUES ({t['ticket_id']},0,{t['user']},'M',0,{q(t['poster'])},'Web',{q(t['subject'])},{q(t['body'])},'text','127.0.0.1',{q(created)},{q(created)});"
        )
    sql("\n".join(stmts))

    config = {
        "helpdesk_title": "Lynx Security Operations",
        "helpdesk_url": "http://localhost:8080/",
        "date_format": "dd/MM/yy",
        "datetime_format": "dd/MM/yy HH:mm",
        "time_format": "HH:mm",
        "default_sla_id": "1",
        "default_priority_id": "2",
    }
    for key, value in config.items():
        sql(f"UPDATE ost_config SET value={q(value)} WHERE namespace='core' AND {BT}key{BT}={q(key)};")

    # --------------------------------------------------------------- branding
    if BRANDING.exists():
        for src, dst in [
            (BRANDING / "client-logo.png", "/data/upload/assets/default/images/logo.png"),
            (BRANDING / "staff-logo.png", "/data/upload/scp/images/ost-logo.png"),
            (BRANDING / "login-backdrop.png", "/data/upload/scp/images/login-headquarters.jpg"),
        ]:
            if src.exists():
                subprocess.run(["docker", "cp", str(src), "osticket-osticket-1:" + dst], check=True)
        subprocess.run(["docker", "exec", "osticket-osticket-1", "chmod", "644",
                        "/data/upload/assets/default/images/logo.png",
                        "/data/upload/scp/images/ost-logo.png",
                        "/data/upload/scp/images/login-headquarters.jpg"], check=True)
    # Company name is a dynamic-form entry (footer copyright + client header alt text)
    sql("UPDATE ost_form_entry_values SET value='Lynx Security Operations' WHERE entry_id=2 AND field_id=23;")

    counts = {
        "departments": scalar("SELECT COUNT(*) FROM ost_department;"),
        "teams": scalar("SELECT COUNT(*) FROM ost_team;"),
        "roles": scalar("SELECT COUNT(*) FROM ost_role;"),
        "agents": scalar("SELECT COUNT(*) FROM ost_staff;"),
        "help topics": scalar("SELECT COUNT(*) FROM ost_help_topic;"),
        "SLA plans": scalar("SELECT COUNT(*) FROM ost_sla;"),
        "canned responses": scalar("SELECT COUNT(*) FROM ost_canned_response;"),
        "tickets": scalar("SELECT COUNT(*) FROM ost_ticket;"),
        "open tickets": scalar("SELECT COUNT(*) FROM ost_ticket WHERE status_id=1;"),
    }
    print("\nConfiguration applied:")
    for name, value in counts.items():
        print(f"  {name}: {value}")
    print("\nAgent logins (password: " + PASSWORD + "):")
    for user in query("SELECT username, CONCAT(firstname,' ',lastname), dept_id, role_id FROM ost_staff ORDER BY staff_id;"):
        print("  " + " / ".join(user))


if __name__ == "__main__":
    try:
        run()
    except Exception as exc:
        print("ERROR:", exc, file=sys.stderr)
        sys.exit(1)
