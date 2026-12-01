#!/usr/bin/env bash
# Network rules for LanRing's Rust code (run by CI):
#
# 1. No listening sockets and no explicit binds. Windows Firewall shows
#    "Windows Defender Firewall has blocked some features of this app" when
#    a program listens (or binds a fixed port) without an allow rule, and
#    for a standard user it silently adds block rules tied to the exe path.
#    LanRing sends from implicitly bound ephemeral sockets only.
# 2. No URLs in code other than the allowlisted ones (Support links) and
#    LAN URLs built from a scanned host's IP (`http://{ip}...`). LanRing
#    makes no internet requests.
#
# Comment lines are not checked. A line that has to break a rule (a test
# listener on 127.0.0.1, say) carries `net-rules: allow` and a reason.
#
#   scripts/check-net-rules.sh            # checks crates/*/src and crates/*/examples
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

mapfile -t files < <(find crates -path '*/target' -prune -o \( -path '*/src/*' -o -path '*/examples/*' -o -path '*/tests/*' \) -name '*.rs' -print | sort)
if ((${#files[@]} == 0)); then
  echo "error: no Rust sources found" >&2
  exit 1
fi

# URL prefixes allowed in code.
allowed_urls=(
  'https://github.com/dimanester/'
  'https://send.monobank.ua/jar/'
  'http://{'
  'https://{'
)

bad=0
report() {
  echo "  $1:$2: $3"
  echo "      $4"
  bad=1
}

for f in "${files[@]}"; do
  n=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    trimmed="${line#"${line%%[![:space:]]*}"}"
    [[ "$trimmed" == //* ]] && continue
    [[ "$line" == *"net-rules: allow"* ]] && continue
    if [[ "$line" =~ (^|[^A-Za-z0-9_])(listen|bind)[[:space:]]*\( ]] \
      || [[ "$line" =~ TcpListener::bind|UdpSocket::bind|\.bind\( ]]; then
      report "$f" "$n" "listening socket or explicit bind" "$trimmed"
    fi
    rest="$line"
    while [[ "$rest" =~ (https?://[^[:space:]\"\'\)\>]*) ]]; do
      url="${BASH_REMATCH[1]}"
      rest="${rest#*"$url"}"
      ok=0
      for a in "${allowed_urls[@]}"; do
        [[ "$url" == "$a"* ]] && ok=1
      done
      if ((ok == 0)); then
        report "$f" "$n" "URL not on the allowlist: $url" "$trimmed"
      fi
    done
  done <"$f"
done

if ((bad)); then
  echo "error: network rules violated (see scripts/check-net-rules.sh)" >&2
  exit 1
fi
echo "network rules: ok (${#files[@]} files)"
