#!/usr/bin/env bash
set -euo pipefail

# Sao lưu PostgreSQL từ container honeypot-postgres thành file .sql.gz
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

DB_USER="${DB_USER:-honeypot}"
DB_NAME="${DB_NAME:-honeypot_db}"
BACKUP_DIR="${BACKUP_DIR:-backups}"
TIMESTAMP="$(date -u +%Y%m%d_%H%M%S)"
OUT_FILE="${BACKUP_DIR}/honeypot_${TIMESTAMP}.sql.gz"

mkdir -p "${BACKUP_DIR}"
docker exec honeypot-postgres pg_dump -U "${DB_USER}" -d "${DB_NAME}" --clean --if-exists | gzip > "${OUT_FILE}"
echo "Backup created: ${OUT_FILE}"
