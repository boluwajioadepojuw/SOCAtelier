# DomainSieve to Suricata gateway integration

This is the real integration between the DomainSieve side project and the
SOCAtelier network layer.

DomainSieve turns the newly registered domains feed into Suricata DNS, TLS and
HTTP rules. SOCAtelier's Suricata gateway is the vm-lab container that loads one
aggregate rules file. The loader stages the generated rules into that file as a
managed block and reloads the gateway when it is running.

## The moving parts

| Part | Role |
|---|---|
| DomainSieve/sieve_rule_builder.py | generates sieve.rules: 3 rules per suspicious domain |
| DomainSieve/sieve.rules | generated rules with tracked SIDs |
| SOCAtelier/scripts/load_domain_sieve_rules.sh | validates, stages and reloads |
| vm-lab/et-all.rules | aggregate rules file mounted by the Suricata container |
| suricata-lab | gateway container, host network, interface vboxnet0 |

## Usage

Generate the rules in DomainSieve:

    cd ../DomainSieve
    python3 sieve_rule_builder.py

Dry run the loader from SOCAtelier:

    cd ../SOCAtelier
    bash scripts/load_domain_sieve_rules.sh --dry-run

Stage the block into the real gateway file:

    bash scripts/load_domain_sieve_rules.sh

Options:

    --rules PATH          generated rules file
    --target PATH         gateway aggregate rules file
    --container NAME      Suricata container name (default suricata-lab)
    --dry-run             validate and print, do not write
    --no-reload           stage but do not reload
    --validate-only       only run the Suricata rule check
    --no-backup           do not copy the target before writing

The loader:

1. validates the generated file with Suricata in a container
2. checks for duplicate SIDs inside the file
3. checks for SID conflicts with rules outside the managed block
4. replaces or appends the marked block
5. backs up the target
6. writes the file atomically
7. calls suricatasc reload-rules if the container is running, otherwise says
   the rules are staged for the next start

## Validation evidence

DomainSieve tests:

    11 passed

Generated sample:

    9 rules, SIDs 7458782..7458790
    3 domains x DNS/TLS/HTTP

Suricata 8.0.7 configuration check:

    Configuration provided was successfully loaded. Exiting.

Offline alert test: three DNS queries in a synthetic PCAP, one for each
generated domain. Result: three alerts in fast.log, SIDs 7458782, 7458785 and
7458788:

    SIEVE typosquat lookup fiche-entreprise-google.fr
    SIEVE typosquat lookup gmails-google.com
    SIEVE typosquat lookup liveness-binance.com

Loader test on a temporary target:

    dry run: source 9 rules, target changed True, nothing written
    apply: block written, backup created
    re-apply: target changed False, one block, one pair of markers

Real gateway staging:

    target: /home/boluwajioadepoju/MY_JOB/vm-lab/et-all.rules
    block: lines 145550-145560
    9 SIEVE rules in the file
    backup: et-all.rules.bak.<timestamp>

The gateway container is not running at the time of writing, so the rules are
staged in the file and will load on the next start. The container needs the
vboxnet0 interface from the VirtualBox lab VM.

## Limits

- The committed sample is three domains. Regenerate from the feed before a
  demo; do not load the full 729k-rule expansion into a home gateway.
- The loader is manual. There is no cron or systemd timer.
- The gateway needs the VM network interface. Without it, Suricata exits and
  the staged rules stay inactive.
- The rule text is a literal domain match. It does not replace a full NRD
  scoring pipeline.
