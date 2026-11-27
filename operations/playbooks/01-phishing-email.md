# Playbook 01 — Phishing email

**Why L1 cares:** phishing is the most common way an attacker gets in. One click can be the start of everything.
**ATT&CK:** T1566.001 (attachment), T1566.002 (link), T1204.001 / T1204.002 (user action).

## What you see

- A user reports an email, or the mail gateway flags it.
- Strange sender, urgent words ("verify", "suspended", "invoice"), a link or an attachment.
- A login page that is not the real login page.

## Step-by-step L1 checks

1. **Get the raw email.** Full headers and body. Do not use a screenshot.
2. **Look at the sender.** From, Reply-To, Return-Path. Do they match? Is the domain the real company domain?
3. **Check the links.** Write down every URL. Open them only in a safe way. Check the domain age and reputation.
4. **Check the attachments.** Name, type, hash. Do not open the file on your computer.
5. **Check authentication.** SPF, DKIM, DMARC results in the headers. Fail means the sender is not allowed to send for that domain.
6. **Check who received it.** One user or many? Did anyone click? Use proxy or mail logs.
7. **If someone clicked:** check sign-ins for that user in the last 24 hours. New country? MFA failed? New inbox rule? New OAuth app?
8. **Write the note** with: message ID, sender, URLs, attachment hash, users who received, users who clicked, what you checked.

**In this lab:** use the Phishing tab (deterministic analyzer) to get score, indicators and MITRE mapping, then follow steps 6 and 7 by hand.

## Signals

| True positive | False positive | Benign positive |
| --- | --- | --- |
| Bad domain or IP link + user clicked + strange sign-in | Real company marketing email | Real phishing, blocked by the gateway before any click |
| Brand name in display name, wrong domain | The user forwarded an old legitimate email | Internal phishing test |
| Attachment with .exe, .js, .hta, .iso | Newsletter with many links | Reported by a careful user |

## Decision

- **Close as false positive:** no click, domain good, authentication passes, user confirms it is expected.
- **Close as benign positive:** real phishing but blocked, no click. Add domain to the block list.
- **Escalate:** any click, or any strange sign-in, or money/credentials were requested. Escalate within 30 minutes.
- **Incident:** several users clicked, or credentials were used.

## Handoff pack for tier 2

1. Summary: who received, who clicked, what the attacker asked for.
2. Findings: sender, URLs, hashes, sign-in anomalies.
3. Ruled out: legitimate campaign, internal test, old email.
4. Evidence: message IDs, users, timestamps, screenshots of headers.
5. Recommendation: block domain, reset passwords for clickers, revoke sessions.

## Real example in this repo

The phishing test sample in tests/test_phishing.py: fake Microsoft sender, Reply-To and Return-Path mismatch, IP-literal URL, punycode domain, bait words. Score is high and the mapping is T1566.002 + T1204.001.

## Mistake to avoid

Do not open the attachment and do not click the link on your own machine. Check the hash and the URL, not the file.
