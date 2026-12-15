#!/usr/bin/env bash
# RFC-151 §3.4 (S1): the sandbox image's Postgres majors (/usr/lib/postgresql/*) equal the
# allowlist, scripts/sandbox-pg-majors.txt (which mirrors RsolvCore.Sidecars' postgres majors),
# and each major's pg_dump, psql and pg_restore report that major. initdb and pg_ctl on PATH stay
# the Debian server's (17), which the bootstrap's ensurePostgresql runs.
#   check-sandbox-pg-clients.sh <image>
set -euo pipefail
img=${1:?usage: check-sandbox-pg-clients.sh <image>}
here=$(cd "$(dirname "$0")" && pwd)
run() { docker run --rm --user 1001:118 -e HOME=/opt/home --entrypoint "$@"; }
want=$(sort -n "$here/sandbox-pg-majors.txt" | tr '\n' ' ')
have=$(run sh "$img" -c 'ls /usr/lib/postgresql' | sort -n | tr '\n' ' ')
[ "$have" = "$want" ] || { echo "::error::client majors are '$have', the allowlist is '$want'" >&2; exit 1; }
for m in $want; do
  for b in pg_dump psql pg_restore; do
    # Both the exit status and the version: a binary that prints the right version and then
    # fails is broken.
    status=0
    v=$(run "/usr/lib/postgresql/$m/bin/$b" "$img" --version 2>&1) || status=$?
    [[ $status = 0 && $v =~ \(PostgreSQL\)\ $m\. ]] || { echo "::error::major $m $b (exit $status): $v" >&2; exit 1; }
  done
done
s=$(run sh "$img" -c 'readlink -f "$(command -v initdb)" "$(command -v pg_ctl)"' | tr '\n' ' ')
[ "$s" = "/usr/lib/postgresql/17/bin/initdb /usr/lib/postgresql/17/bin/pg_ctl " ] ||
  { echo "::error::initdb and pg_ctl resolve to '$s'" >&2; exit 1; }
echo "ok: $want"
