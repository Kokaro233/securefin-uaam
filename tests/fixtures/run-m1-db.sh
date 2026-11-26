#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
root=$PWD
port=${M1_TEST_PORT:-15432}
redis_port=${M2_REDIS_PORT:-16379}
pg="securefin-m1-pg-$$"
redis="securefin-m1-redis-$$"
db=securefin_m1_test
admin_password=$(openssl rand -hex 24)
migration_password=$(openssl rand -hex 24)
runtime_password=$(openssl rand -hex 24)
audit_password=$(openssl rand -hex 24)
maintenance_password=$(openssl rand -hex 24)
export APP_ENV=test
docker_cmd=(docker)
if [[ -n ${M1_DOCKER_CONTEXT:-} ]]; then
    docker_cmd+=(--context "$M1_DOCKER_CONTEXT")
fi

"${docker_cmd[@]}" run -d --rm --name "$pg" -p "127.0.0.1:$port:5432" \
    --tmpfs /var/lib/postgresql/data:uid=70,gid=70,mode=700 -e "POSTGRES_DB=$db" \
    -e "POSTGRES_PASSWORD=$admin_password" "${M1_POSTGRES_IMAGE:-postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73}" >/dev/null
trap '"${docker_cmd[@]}" stop "$pg" >/dev/null 2>&1 || true' EXIT
"${docker_cmd[@]}" run -d --rm --name "$redis" -p "127.0.0.1:$redis_port:6379" --tmpfs /data \
    "${M2_REDIS_IMAGE:-redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe}" >/dev/null
trap '"${docker_cmd[@]}" stop "$pg" "$redis" >/dev/null 2>&1 || true' EXIT

for attempt in {1..30}; do
    if "${docker_cmd[@]}" exec "$pg" pg_isready -h 127.0.0.1 -U postgres -d "$db" >/dev/null; then
        break
    fi
    sleep 1
done
"${docker_cmd[@]}" exec -i -e "MIGRATION_PASSWORD=$migration_password" \
    -e "RUNTIME_PASSWORD=$runtime_password" "$pg" psql -X -U postgres -d "$db" \
    < infra/local/database-roles.sql
"${docker_cmd[@]}" exec "$redis" redis-cli ping | grep -Fx PONG

export MIGRATION_DATABASE_URL="postgresql+asyncpg://securefin_migration:$migration_password@127.0.0.1:$port/$db"
export M1_TEST_DATABASE_URL="postgresql+asyncpg://securefin_runtime:$runtime_password@127.0.0.1:$port/$db"
export M2_TEST_REDIS_URL="redis://127.0.0.1:$redis_port/0"
export MAINTENANCE_DATABASE_URL="postgresql+asyncpg://securefin_maintenance:$maintenance_password@127.0.0.1:$port/$db"
"${docker_cmd[@]}" exec "$pg" psql -X -U postgres -d "$db" -c "ALTER ROLE securefin_maintenance PASSWORD '$maintenance_password';" >/dev/null
cd apps/api
"$root/.venv/bin/alembic" upgrade head
"${docker_cmd[@]}" exec -i "$pg" psql -X -U postgres -d "$db" < "$root/infra/local/audit-role.sql"
export AUDIT_TEST_DATABASE_URL="postgresql+asyncpg://securefin_audit_worker:$audit_password@127.0.0.1:$port/$db"
"${docker_cmd[@]}" exec "$pg" psql -X -U postgres -d "$db" -c "ALTER ROLE securefin_audit_worker PASSWORD '$audit_password';" >/dev/null
"$root/.venv/bin/alembic" current
"$root/.venv/bin/alembic" check
"$root/.venv/bin/python" -m pytest -ra --junitxml="${BACKEND_JUNIT_PATH:-/private/tmp/securefin-backend-results.xml}"
if [[ ${B2_LIVE_ACCEPTANCE:-0} == 1 ]]; then
    PYTHONPATH="$root/apps/api" "$root/.venv/bin/python" "$root/tests/fixtures/verify-b2-outbox.py"
fi
"${docker_cmd[@]}" exec "$pg" createdb -U postgres -O securefin_migration securefin_restore_test
"${docker_cmd[@]}" exec "$pg" pg_dump -U postgres -d "$db" --format=custom \
    | "${docker_cmd[@]}" exec -i "$pg" pg_restore -U postgres -d securefin_restore_test --exit-on-error
for table in users email_challenges mfa_credentials mfa_recovery_codes mail_jobs security_events audit_outbox demo_sandboxes; do
    query="SELECT md5(COALESCE(string_agg(row_to_json(t)::text, ',' ORDER BY row_to_json(t)::text), '')) FROM $table t;"
    before=$("${docker_cmd[@]}" exec "$pg" psql -X -U postgres -d "$db" -Atc "$query")
    restored=$("${docker_cmd[@]}" exec "$pg" psql -X -U postgres -d securefin_restore_test -Atc "$query")
    [[ "$before" == "$restored" ]]
done
echo "Disposable database backup/restore verified across identity, MFA, mail and audit tables."
"$root/.venv/bin/alembic" downgrade base
"$root/.venv/bin/alembic" upgrade head
"${docker_cmd[@]}" exec -i "$pg" psql -X -U postgres -d "$db" < "$root/infra/local/audit-role.sql"
"$root/.venv/bin/alembic" check
"$root/.venv/bin/python" -m pytest -q tests/test_database.py
