#!/usr/bin/env bash
# Stage DomainSieve rules into the SOCAtelier Suricata gateway.
#
# The gateway is the vm-lab Suricata container. It loads one aggregate rules
# file (et-all.rules). This script validates the generated DomainSieve file,
# replaces a marked block in the aggregate file, and reloads the container when
# it is running.
#
# Usage:
#   bash scripts/load_domain_sieve_rules.sh --dry-run
#   bash scripts/load_domain_sieve_rules.sh
#   bash scripts/load_domain_sieve_rules.sh --target /tmp/et-all.rules --no-reload
#
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DEFAULT_RULES="$ROOT/../DomainSieve/sieve.rules"
TARGET="$SURICATA_RULES_FILE"
CONTAINER="$SURICATA_CONTAINER"
IMAGE="$SURICATA_IMAGE"
RULES="$DEFAULT_RULES"
DRY_RUN=0
NO_RELOAD=0
VALIDATE_ONLY=0
NO_BACKUP=0

if [ -z "$TARGET" ]; then TARGET="$HOME/MY_JOB/vm-lab/et-all.rules"; fi
if [ -z "$CONTAINER" ]; then CONTAINER="suricata-lab"; fi
if [ -z "$IMAGE" ]; then IMAGE="jasonish/suricata:latest"; fi

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --rules) RULES="$2"; shift 2 ;;
    --target) TARGET="$2"; shift 2 ;;
    --container) CONTAINER="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --no-reload) NO_RELOAD=1; shift ;;
    --validate-only) VALIDATE_ONLY=1; shift ;;
    --no-backup) NO_BACKUP=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

die() { echo "ERROR: $*" >&2; exit 1; }

[ -f "$RULES" ] || die "rules file not found: $RULES (run python3 sieve_rule_builder.py in DomainSieve first)"
[ -s "$RULES" ] || die "rules file is empty: $RULES"

echo "[1/4] validate DomainSieve rules with Suricata"
VALIDATION_OUTPUT=""
if command -v suricata >/dev/null 2>&1; then
  VALIDATION_OUTPUT="$(suricata -T -S "$RULES" 2>&1)" || true
elif docker image inspect "$IMAGE" >/dev/null 2>&1; then
  VALIDATION_OUTPUT="$(docker run --rm -v "$RULES:/rules/sieve.rules:ro" "$IMAGE" -T -S /rules/sieve.rules 2>&1)" || true
else
  die "neither a local suricata binary nor the $IMAGE Docker image is available"
fi
if echo "$VALIDATION_OUTPUT" | grep -q "successfully loaded"; then
  echo "      rules loaded successfully"
elif echo "$VALIDATION_OUTPUT" | grep -q "rules failed\|Loading signatures failed\|error parsing signature"; then
  echo "$VALIDATION_OUTPUT" | tail -20 >&2
  die "Suricata rejected the generated rules"
else
  echo "$VALIDATION_OUTPUT" | tail -20 >&2
  die "could not confirm that Suricata loaded the rules"
fi

if [ "$VALIDATE_ONLY" = 1 ]; then
  echo "[2/4] validate-only: done"
  exit 0
fi

echo "[2/4] stage into $TARGET"
python3 - "$RULES" "$TARGET" "$DRY_RUN" "$NO_BACKUP" <<'PY'
import os
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone

rules_path, target_path, dry_run, no_backup = sys.argv[1:5]
dry_run = dry_run == "1"
no_backup = no_backup == "1"

rules = open(rules_path, encoding="utf-8").read().rstrip() + "\n"
begin = "# BEGIN DomainSieve managed block"
end = "# END DomainSieve managed block"

source_sids = re.findall(r"sid:(\d+)", rules)
if not source_sids:
    raise SystemExit("no sid: values found in the generated rules")
if len(source_sids) != len(set(source_sids)):
    raise SystemExit("duplicate SIDs inside the generated rules")
block = begin + "\n" + rules + end + "\n"

target = ""
if os.path.exists(target_path):
    target = open(target_path, encoding="utf-8").read()

if begin in target:
    pattern = re.compile(re.escape(begin) + r".*?" + re.escape(end) + r"\n?", re.S)
    new_target = pattern.sub(block, target, count=1)
else:
    separator = "" if target.endswith("\n") or not target else "\n"
    new_target = target + separator + block

remaining = new_target.replace(block, "")
existing_sids = set(re.findall(r"sid:(\d+)", remaining))
conflicts = sorted(set(source_sids) & existing_sids)
if conflicts:
    raise SystemExit("SID conflict with existing gateway rules: " + ", ".join(conflicts))

print("      source rules: " + str(len(source_sids)) + ", SIDs " + source_sids[0] + ".." + source_sids[-1])
print("      target: " + target_path)
print("      target changed: " + str(new_target != target))

if dry_run:
    print("      dry run: not writing")
    raise SystemExit(0)

if target and not no_backup:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup = target_path + ".bak." + stamp
    shutil.copy2(target_path, backup)
    print("      backup: " + backup)

directory = os.path.dirname(os.path.abspath(target_path))
fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".sieve-rules-", text=True)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(new_target)
    os.replace(tmp_path, target_path)
finally:
    if os.path.exists(tmp_path):
        os.unlink(tmp_path)
print("      block written")
PY

if [ "$DRY_RUN" = 1 ]; then
  echo "[3/4] dry run: gateway not reloaded"
  echo "[4/4] done"
  exit 0
fi

echo "[3/4] reload Suricata"
if [ "$NO_RELOAD" = 1 ]; then
  echo "      --no-reload: skipping"
elif docker ps --format '{{.Names}}' | grep -qx "$CONTAINER"; then
  if docker exec "$CONTAINER" suricatasc -c reload-rules 2>&1 | tail -3; then
    echo "      reload requested on $CONTAINER"
  else
    echo "      suricatasc failed; restarting $CONTAINER"
    docker restart "$CONTAINER" >/dev/null
    echo "      restarted $CONTAINER"
  fi
else
  echo "      $CONTAINER is not running; rules are staged for its next start"
fi

echo "[4/4] done"
