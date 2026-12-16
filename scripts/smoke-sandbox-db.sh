#!/usr/bin/env bash
# Functional database smoke for the sandbox image (RFC-150 bootstrap paths, RFC-151 §3.4 S1),
# run as an arbitrary non-root UID with no network, as the host runs TEST. Unlike
# `rsolv-sandbox bootstrap`, which logs preparation failures and still answers ok, every step
# here fails the run.
#   - Postgres, as ensurePostgresql does it: nss_wrapper, initdb, pg_ctl start, then
#     createdb -h localhost (pg_wrapper's choice of client), a psql round trip, a plain
#     pg_dump reloaded with psql ON_ERROR_STOP, and a pg_dump -Fc archive through pg_restore.
#   - Native builds: a C program against libpq (as the pg gem and psycopg link) and one
#     against libsqlite3 (the sqlite path's native library, in WAL mode).
# Prints the architecture and the resolved package versions first, so the two architecture
# builds of one release can be compared.
#   smoke-sandbox-db.sh <image>
set -euo pipefail
img=${1:?usage: smoke-sandbox-db.sh <image>}
docker run -i --rm --user 1001:118 -e HOME=/opt/home --network none --read-only \
  --tmpfs /tmp:rw,exec,size=1g --entrypoint sh "$img" -s <<'SMOKE'
set -eu
cd /tmp
echo "arch: $(uname -m)"
dpkg-query -W -f '${Package} ${Version}\n' libpq5 libsqlite3-0 postgresql-17 \
  $(dpkg-query -W -f '${Package}\n' 'postgresql-client-[0-9]*')

printf 'postgres:x:%s:%s::/tmp:/bin/sh\n' "$(id -u)" "$(id -g)" >/tmp/passwd
LD_PRELOAD=libnss_wrapper.so NSS_WRAPPER_PASSWD=/tmp/passwd NSS_WRAPPER_GROUP=/etc/group \
  initdb -D /tmp/pg -A trust -U postgres >/dev/null
LD_PRELOAD=libnss_wrapper.so NSS_WRAPPER_PASSWD=/tmp/passwd NSS_WRAPPER_GROUP=/etc/group \
  pg_ctl -D /tmp/pg -l /tmp/pg.log -o "-k /tmp -c listen_addresses=localhost" -w start >/dev/null
export PGHOST=localhost PGUSER=postgres
q() { psql -X -v ON_ERROR_STOP=1 -Atq "$@"; }

createdb -h localhost -U postgres app_test
q -d app_test -c 'CREATE TABLE t(id int PRIMARY KEY, v text)' -c "INSERT INTO t VALUES (1, 'smoke')"
[ "$(q -d app_test -c 'SELECT v FROM t WHERE id = 1')" = smoke ]
echo "server: $(q -d app_test -c 'SHOW server_version')"
echo "clients: $(createdb --version) / $(psql --version) / $(pg_dump --version)"

pg_dump -d app_test -f /tmp/plain.sql
createdb plain
q -d plain -f /tmp/plain.sql
[ "$(q -d plain -c 'SELECT v FROM t WHERE id = 1')" = smoke ]

pg_dump -Fc -d app_test -f /tmp/archive.dump
createdb archive
pg_restore --exit-on-error -d archive /tmp/archive.dump
[ "$(q -d archive -c 'SELECT v FROM t WHERE id = 1')" = smoke ]

cat >/tmp/pq.c <<'C'
#include <stdio.h>
#include <string.h>
#include <libpq-fe.h>
int main(void) {
  PGconn *c = PQconnectdb("host=localhost user=postgres dbname=app_test");
  if (PQstatus(c) != CONNECTION_OK) { fprintf(stderr, "%s", PQerrorMessage(c)); return 1; }
  PGresult *r = PQexec(c, "SELECT v FROM t WHERE id = 1");
  if (PQresultStatus(r) != PGRES_TUPLES_OK || strcmp(PQgetvalue(r, 0, 0), "smoke") != 0) return 1;
  printf("libpq %d\n", PQlibVersion());
  PQclear(r); PQfinish(c); return 0;
}
C
cc -o /tmp/pq /tmp/pq.c -I"$(pg_config --includedir)" -lpq
/tmp/pq

cat >/tmp/sq.c <<'C'
#include <stdio.h>
#include <sqlite3.h>
int main(void) {
  sqlite3 *db; sqlite3_stmt *s; int ok;
  if (sqlite3_open("/tmp/test.sqlite3", &db) != SQLITE_OK) return 1;
  if (sqlite3_exec(db, "PRAGMA journal_mode=WAL; CREATE TABLE t(v text); INSERT INTO t VALUES ('smoke');",
                   0, 0, 0) != SQLITE_OK) return 1;
  if (sqlite3_prepare_v2(db, "SELECT v FROM t", -1, &s, 0) != SQLITE_OK || sqlite3_step(s) != SQLITE_ROW) return 1;
  ok = sqlite3_column_text(s, 0)[0] == 's';
  sqlite3_finalize(s); sqlite3_close(db);
  printf("sqlite %s\n", sqlite3_libversion());
  return ok ? 0 : 1;
}
C
cc -o /tmp/sq /tmp/sq.c -lsqlite3
/tmp/sq

pg_ctl -D /tmp/pg -m fast stop >/dev/null
echo "smoke ok"
SMOKE
