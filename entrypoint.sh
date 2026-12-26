#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Alex Lane (modem7)

# Check the ports, write the web page, apply the ports, then run the command.
# A problem writing a file is a warning: the command must still run.
set -u

# "why" prints JSON too, so nothing may come before it. Only the full image has it.
if [ "${1:-}" = why ] && command -v why >/dev/null 2>&1; then
  exec "$@"
fi

WEB_ROOT=/usr/share/nginx/html
NGINX_CONF=/etc/nginx/nginx.conf
# Kubernetes sets these to tcp://... for a Service named "http" or "https".
case ${HTTP_PORT:-} in tcp://*) HTTP_PORT="" ;; esac
case ${HTTPS_PORT:-} in tcp://*) HTTPS_PORT="" ;; esac
http=${HTTP_PORT:-80}
https=${HTTPS_PORT:-443}

valid_port() {
  case $2 in
    '' | 0* | *[!0-9]*) ;;
    *) [ "${#2}" -le 5 ] && [ "$2" -le 65535 ] && return 0 ;;
  esac
  echo "Invalid $1: '$2' (use a number from 1 to 65535, without a leading zero)" >&2
  exit 1
}

valid_port HTTP_PORT "$http"
valid_port HTTPS_PORT "$https"
if [ "$http" = "$https" ]; then
  echo "Invalid HTTP_PORT and HTTPS_PORT: both are $http, they must differ" >&2
  exit 1
fi

ip=$(ip -j route get 1 2>/dev/null | jq -r '.[0].prefsrc // empty' 2>/dev/null)
line="Network MultiTool (with NGINX) - $(hostname) - ${ip:-unknown} - HTTP: $http , HTTPS: $https"
echo "$line"

# A mounted directory or index.html is the user's own: leave it alone.
# Not "mount": it lists nothing when the line for / is long, as in a many-layer image.
if grep -q "$WEB_ROOT" /proc/mounts 2>/dev/null; then
  echo "$WEB_ROOT is mounted, so index.html is left as it is."
elif ! { echo "$line" >"$WEB_ROOT/index.html"; } 2>/dev/null; then
  echo "Warning: cannot write $WEB_ROOT/index.html" >&2
fi

# Both lines are found by their marker, so swapped ports and restarts work.
if ! grep -q "listen $http; # HTTP_PORT\$" "$NGINX_CONF" \
  || ! grep -q "listen $https ssl; # HTTPS_PORT\$" "$NGINX_CONF"; then
  if ! sed -i \
    -e "s/listen [0-9]*; # HTTP_PORT\$/listen $http; # HTTP_PORT/" \
    -e "s/listen [0-9]* ssl; # HTTPS_PORT\$/listen $https ssl; # HTTPS_PORT/" \
    "$NGINX_CONF" 2>/dev/null; then
    echo "Warning: cannot write $NGINX_CONF, so the ports are unchanged" >&2
  fi
fi

exec "$@"
