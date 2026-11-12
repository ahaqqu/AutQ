#!/usr/bin/env bash
# AutQ nightly backup (§5, D19): SQLite snapshot via the online `.backup`
# API (WAL-consistent), restic client-side encryption to R2.
#
# D19 key policy: SIGNING KEYS ARE NOT BACKED UP HERE. A lost signing key
# is a forced rotation (cheap, see docs/RUNBOOK-key-rotation.md); a backed-up
# stolen key is a fleet-wide compromise. One R2 credential + restic
# passphrase must never yield both identity data AND forgery capability.
# The restic password itself needs an offline copy, or this is not a backup.
#
# Deployed to /etc/cron.d/ or a systemd timer by the vps applier.

set -euo pipefail

STATE_DIR=/var/lib/autq
BACKUP_DIR=/var/backups/autq
RESTIC_REPO=${AUTQ_RESTIC_REPO:?set AUTQ_RESTIC_REPO (r2:...)}
RESTIC_PASSWORD_FILE=${AUTQ_RESTIC_PASSWORD_FILE:?set AUTQ_RESTIC_PASSWORD_FILE (0600)}
# R2 credentials via env file (0600), sourced by the timer unit.
[ -r /etc/autq/backup.env ] && . /etc/autq/backup.env

umask 077
mkdir -p "$BACKUP_DIR"

# Online-consistent snapshot (never copy the live db file directly).
sqlite3 "$STATE_DIR/autq.db" ".backup '$BACKUP_DIR/autq.db.snapshot'"
sqlite3 "$BACKUP_DIR/autq.db.snapshot" "PRAGMA integrity_check;" >/dev/null

# Identity state only — no secrets, no keys.
restic backup "$BACKUP_DIR/autq.db.snapshot" \
    --tag autq --tag identity-state \
    --host autq-prod

# Retention: nightly 7, weekly 5, monthly 12 (≥ 1 year audit retention, §4.12).
restic forget --keep-daily 7 --keep-weekly 5 --keep-monthly 12 --prune

rm -f "$BACKUP_DIR/autq.db.snapshot"
echo "autq backup complete $(date -Iseconds)"
