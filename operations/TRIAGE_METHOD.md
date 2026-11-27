# How to triage — the method (read this first)

*Written for L1 analysts. Simple English. Read it once, then use the playbooks.*

## What triage means

Triage = you look at one alert. You find out what happened. You decide what to do.
You do not fix the attacker. You decide and you write it down.

## The 7 steps

1. **Read the alert.** What fired? Which rule? Which computer? Which user? What time?
2. **Check the data is real.** Open the raw event. Do not trust the alert text. See the real command line, the real path, the real process.
3. **Add context.** Who is the user? Is the machine important? What happened 10 minutes before? Is this normal for this machine?
4. **How far did it go?** Look for children, children of children, network connections, file writes, new accounts. Small answer is fine. Write what you looked at.
5. **Decide.** Close (not an attack) / Watch (weird but no proof) / Escalate (needs tier 2) / Incident (big, call the team).
6. **Act.** Write the ticket. Close with an outcome and a reason. Or escalate with a handoff pack.
7. **Write it down and hand over.** Short notes. What you checked, what you found, what you decided, what you did not check.

## Decision table

| Situation | Decision | What to do |
| --- | --- | --- |
| Activity is normal for this user and machine, and you checked it | **Close as false positive** | Outcome + reason (20+ characters). No ticket needed |
| Activity is real and allowed, but strange | **Close as benign activity** | Write why it is allowed. Add it to the known-noise list |
| You cannot explain it, but nothing bad is visible yet | **Watch** | Note what to check next. Escalate if it repeats |
| Clear bad signs: persistence, credential access, download, lateral movement | **Escalate to L2** | Handoff pack + ticket, in the console |
| Many hosts, or data leaving, or the machine is critical | **Incident** | Call the shift lead, open a ticket immediately |

## What a good note looks like

Bad note: "Looks fine."

Good note: "whoami and ipconfig from the helpdesk admin session, 09:12. No child processes. No network. No file writes. Same task as ticket 4412 (inventory refresh). Closed as false positive."

The good note has four parts: **what fired, what I checked, what I found, what I decided.**

## Rules you never break

1. Never close an alert without an outcome and a reason.
2. Never escalate without a handoff pack: summary, findings, ruled out, evidence.
3. Say "I checked X and saw Y". Never say "I think".
4. If you are not sure, escalate. A wrong escalation is cheap. A missed attack is not.
5. Write the note while you work, not at the end of the shift.

## Where to do each step in this lab

| Step | Where |
| --- | --- |
| Read the alert and raw event | Kibana Discover, or the console Raw events tab |
| Process chain | Console Process tree tab |
| Network context | Console Cross-layer tab |
| Known patterns | Console Detection logic tab, and hunt templates |
| Ticket | Console Tickets tab (manual, you decide) |
| Notes and decision | Console Actions panel: take case, note, escalate, close |

## Five common mistakes

1. Trusting the alert title instead of the raw event.
2. Closing because "it is probably fine" without writing what you checked.
3. Escalating with one line and no pack, so tier 2 starts from zero.
4. Ignoring the user and the machine. The same command can be normal or very bad.
5. Looking only at the alert time. Attackers are quiet before and after. Check 30 minutes around it.
