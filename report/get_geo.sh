#!/usr/bin/env bash
# Downloads the DB-IP city databases (CC BY 4.0) into the folder given and prints their edition.
set -euo pipefail
out="${1:?Give a folder outside this repository}"
mkdir -p "$out"
read -r version url integrity < <(curl -fsSL https://registry.npmjs.org/@ip-location-db%2Fdbip-city-mmdb/latest \
  | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d["version"], d["dist"]["tarball"], d["dist"]["integrity"])')
curl -fsSL "$url" -o "$out/geo.tgz"
[ "sha512-$(openssl dgst -sha512 -binary "$out/geo.tgz" | base64 -w0)" = "$integrity" ] || { echo "Checksum mismatch"; exit 1; }
tar xzf "$out/geo.tgz" -C "$out" --strip-components=1 package/dbip-city-ipv4.mmdb package/dbip-city-ipv6.mmdb
rm "$out/geo.tgz"
stamp="${version##*.}"
date -d "${stamp:0:8}" +"%B %Y"
