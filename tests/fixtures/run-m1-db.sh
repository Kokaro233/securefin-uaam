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
docker_cmd=(docker)
if [[ -n ${M1_DOCKER_CONTEXT:-} ]]; then
    docker_cmd+=(--context "$M1_DOCKER_CONTEXT")
fi

"${docker_cmd[@]}" run -d --rm --name "$pg" -p "127.0.0.1:$port:5432" \
    --tmpfs /var/lib/postgresql/data -e "POSTGRES_DB=$db" \
    -e "POSTGRES_PASSWORD=$admin_password" postgres:17-alpine >/dev/null
trap '"${docker_cmd[@]}" stop "$pg" >/dev/null 2>&1 || true' EXIT
"${docker_cmd[@]}" run -d --rm --name "$redis" -p "127.0.0.1:$redis_port:6379" --tmpfs /data redis:7-alpine >/dev/null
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
cd apps/api
"$root/.venv/bin/alembic" upgrade head
"$root/.venv/bin/alembic" current
"$root/.venv/bin/alembic" check
"$root/.venv/bin/python" -m pytest -q
"$root/.venv/bin/alembic" downgrade base
"$root/.venv/bin/alembic" upgrade head
"$root/.venv/bin/alembic" check
"$root/.venv/bin/python" -m pytest -q tests/test_database.py
