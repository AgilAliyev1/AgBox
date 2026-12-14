#!/bin/sh
# Run as root on a lab host. For every listening TCP port it records the program,
# the Debian/Ubuntu package that owns it (if any), the source package and the
# installed version. Output: one line "port <p> <exe> <pkg> <srcpkg> <version>".
OUT=${1:-/tmp/inv.txt}
{
echo "release $(lsb_release -cs 2>/dev/null)"
if command -v netstat >/dev/null 2>&1; then
  netstat -tlnp 2>/dev/null | awk 'NR>2 {print $4, $7}'
else
  ss -tlnp 2>/dev/null | awk 'NR>1 {pid=$6; sub(/.*pid=/, "", pid); sub(/,.*/, "", pid); print $4, pid}'
fi | while read addr prog; do
  port=${addr##*:}; pid=${prog%%/*}
  case "$pid" in ''|-) echo "port $port - - - -"; continue;; esac
  exe=$(readlink /proc/$pid/exe | sed 's/ (deleted)$//')
  if [ "${exe##*/}" = systemd ]; then   # socket activation (e.g. ssh.socket): find the real daemon
    unit=$(systemctl list-sockets --no-legend 2>/dev/null | awk -v p=":$port\$" '$1 ~ p {print $3; exit}')
    bin=$(systemctl show -p ExecStart "$unit" 2>/dev/null | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -1)
    [ -n "$bin" ] && exe=$bin
  fi
  case "${exe##*/}" in xinetd|inetd)   # super-server: find the program it starts for this port
    name=$(awk -v p="$port/tcp" '$2 == p {print $1; exit}' /etc/services)
    srv=$(cat /etc/xinetd.d/* 2>/dev/null | awk -v n="$name" '$1 == "service" {on = ($2 == n)} on && $1 == "server" {print $3; exit}')
    [ -z "$srv" ] && srv=$(awk -v n="$name" '$1 == n && $3 == "tcp" {print $6; exit}' /etc/inetd.conf 2>/dev/null)
    [ -n "$srv" ] && exe=$srv;;
  esac
  pkg=$(dpkg -S "$exe" 2>/dev/null | head -1 | cut -d: -f1)
  if [ -z "$pkg" ] && [ -n "$exe" ]; then   # merged /usr: try the other spelling
    alt=$(echo "$exe" | sed 's#^/usr/#/#'); pkg=$(dpkg -S "$alt" 2>/dev/null | head -1 | cut -d: -f1)
  fi
  if [ -n "$pkg" ]; then
    ver=$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null | head -1)
    src=$(dpkg-query -W -f='${Source}' "$pkg" 2>/dev/null | head -1); src=${src%% *}
    [ -z "$src" ] && src=$pkg
  else
    pkg=-; src=-; ver=-
  fi
  echo "port $port ${exe:--} $pkg $src $ver"
done | sort -u
} > "$OUT"
echo "written $OUT"
