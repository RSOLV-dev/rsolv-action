#!/bin/sh
# Installs the PGDG apt signing key to $1, as a binary keyring, for the v5 sandbox image
# (RFC-151 §3.4, S1). Refused unless the download AND the keyring apt will trust each hold
# exactly one primary key, the pinned fingerprint: gpg --dearmor keeps every armored block,
# so checking only the download isn't enough.
set -eu

PGDG_FPR=B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8
url=${PGDG_KEY_URL:-https://www.postgresql.org/media/keys/ACCC4CF8.asc}
dest=$1

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
GNUPGHOME="$work/gnupg"
export GNUPGHOME
mkdir -m 0700 "$GNUPGHOME"

# "<count of primary keys>:<last primary fingerprint>" must be "1:<pin>".
only_pinned() {
  [ "$(gpg --show-keys --with-colons "$1" 2>/dev/null |
    awk -F: '$1 == "pub" { n++; getline; f = $10 } END { print n + 0 ":" f }')" = "1:$PGDG_FPR" ]
}
refuse() {
  echo "$1 from $url is not exactly the pinned PGDG key $PGDG_FPR; refusing it" >&2
  exit 1
}

curl -fsSL --proto '=https,file' -o "$work/key.asc" "$url"
only_pinned "$work/key.asc" || refuse "the key file"
gpg --batch --yes --dearmor -o "$work/key.gpg" "$work/key.asc"
only_pinned "$work/key.gpg" || refuse "the dearmored keyring"
install -D -m 0644 "$work/key.gpg" "$dest"
