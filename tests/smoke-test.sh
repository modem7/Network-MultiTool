#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Alex Lane (modem7)

# Smoke test for a built image.
# Usage: smoke-test.sh IMAGE VARIANT   (VARIANT: minimal, extra or full; PLATFORM is optional)
set -u

IMAGE=${1:?usage: smoke-test.sh IMAGE VARIANT}
VARIANT=${2:?usage: smoke-test.sh IMAGE VARIANT}
NAME="nm-smoke-$$"
MTU="nm-smoke-mtu-$$"
TMP=$(mktemp -d)
FAILED=0

case $VARIANT in
  minimal|extra|full) ;;
  *) echo "unknown variant: $VARIANT" >&2; exit 2 ;;
esac

# shellcheck disable=SC2329 # run by the trap below
cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1
  mtu_cleanup
  rm -rf "$TMP"
}
trap cleanup EXIT

run() {
  docker run ${PLATFORM:+--platform "$PLATFORM"} "$@"
}

pass() {
  printf 'PASS %s\n' "$1"
}

fail() {
  printf 'FAIL %s: %s\n' "$1" "$2"
  FAILED=1
}

fetch() {
  docker exec "$NAME" curl -fsSk --max-time 5 "$1" 2>/dev/null
}

# start [docker run options]: run the image detached and wait for a web server.
start() {
  docker rm -f "$NAME" >/dev/null 2>&1
  run -d --name "$NAME" "$@" "$IMAGE" >/dev/null || return 1
  wait_up
}

wait_up() {
  _i=0
  while [ "$_i" -lt 30 ]; do
    docker exec "$NAME" sh -c 'pgrep nginx >/dev/null' 2>/dev/null && { sleep 1; return 0; }
    _i=$((_i + 1))
    sleep 1
  done
  return 1
}

# serves URL HTTP_PORT HTTPS_PORT: the page line names both ports.
serves() {
  case $(fetch "$1") in
    "Network MultiTool (with NGINX) - "*" - HTTP: $2 , HTTPS: $3") return 0 ;;
  esac
  return 1
}

check_nginx_config() {
  if docker exec "$NAME" nginx -t >/dev/null 2>&1; then
    pass nginx-config
  else
    fail nginx-config "nginx -t failed"
  fi
}

check_default() {
  start || { fail page-default "did not start"; return; }
  check_nginx_config
  if serves http://localhost:80/ 80 443 && serves https://localhost:443/ 80 443; then
    pass page-default
  else
    fail page-default "got: $(fetch http://localhost:80/)"
  fi
}

check_custom_ports() {
  start -e HTTP_PORT=1180 -e HTTPS_PORT=11443 || { fail ports-custom "did not start"; return; }
  if serves http://localhost:1180/ 1180 11443 && serves https://localhost:11443/ 1180 11443 \
    && ! fetch http://localhost:80/ >/dev/null; then
    pass ports-custom
  else
    fail ports-custom "custom ports not served"
  fi

  if docker restart "$NAME" >/dev/null && wait_up \
    && serves http://localhost:1180/ 1180 11443 && serves https://localhost:11443/ 1180 11443; then
    pass restart
  else
    fail restart "custom ports not served after a restart"
  fi
}

# Kubernetes sets HTTP_PORT=tcp://... in a namespace with a Service named "http".
check_service_links() {
  start -e HTTP_PORT=tcp://10.0.0.1:80 -e HTTPS_PORT=tcp://10.0.0.2:443 || { fail ports-service-link "did not start"; return; }
  if serves http://localhost:80/ 80 443 && serves https://localhost:443/ 80 443; then
    pass ports-service-link
  else
    fail ports-service-link "defaults not served"
  fi
}

check_swapped_ports() {
  start -e HTTP_PORT=443 -e HTTPS_PORT=80 || { fail ports-swapped "did not start"; return; }
  if serves http://localhost:443/ 443 80 && serves https://localhost:80/ 443 80; then
    pass ports-swapped
  else
    fail ports-swapped "swapped ports not served"
  fi
}

# rejects NAMED_VARIABLE [env options]: start-up stops and names the variable.
rejects() {
  _var=$1
  shift
  if _out=$(run --rm "$@" "$IMAGE" true 2>&1); then
    return 1
  fi
  case $_out in
    *"Invalid"*"$_var"*) return 0 ;;
  esac
  return 1
}

check_invalid_ports() {
  _bad=""
  for _value in 0 65536 080 abc; do
    rejects HTTP_PORT -e "HTTP_PORT=$_value" || _bad="$_bad HTTP_PORT=$_value"
    rejects HTTPS_PORT -e "HTTPS_PORT=$_value" || _bad="$_bad HTTPS_PORT=$_value"
  done
  rejects HTTP_PORT -e HTTP_PORT=8080 -e HTTPS_PORT=8080 || _bad="$_bad equal-ports"
  if [ -z "$_bad" ]; then
    pass ports-invalid
  else
    fail ports-invalid "accepted:$_bad"
  fi
}

check_mounts() {
  mkdir "$TMP/dir"
  echo mine >"$TMP/dir/index.html"
  echo mine >"$TMP/single.html"
  chmod -R a+rwX "$TMP"

  if _out=$(run --rm -v "$TMP/dir:/usr/share/nginx/html" "$IMAGE" true 2>&1) \
    && [ "$(cat "$TMP/dir/index.html")" = mine ]; then
    pass mount-dir
  else
    fail mount-dir "start-up failed or mounted directory was overwritten: $_out"
  fi

  if _out=$(run --rm -v "$TMP/single.html:/usr/share/nginx/html/index.html" "$IMAGE" true 2>&1) \
    && [ "$(cat "$TMP/single.html")" = mine ]; then
    pass mount-file
  else
    fail mount-file "start-up failed or mounted index.html was overwritten: $_out"
  fi
}

# Each layer lengthens the root line of /proc/mounts, and "mount" lists nothing once it is too long.
check_mounts_deep() {
  _deep=nm-smoke-deep-$$
  if ! {
    echo "FROM $IMAGE"
    _n=0
    while [ "$_n" -lt 30 ]; do
      _n=$((_n + 1))
      echo "RUN touch /tmp/layer$_n"
    done
  } | docker buildx build --builder default ${PLATFORM:+--platform "$PLATFORM"} --load -q -t "$_deep" - >/dev/null; then
    fail mount-deep "cannot build a deeper image"
    return
  fi

  mkdir -p "$TMP/deep"
  echo mine >"$TMP/deep/index.html"
  if _out=$(run --rm -v "$TMP/deep:/usr/share/nginx/html" "$_deep" true 2>&1) \
    && [ "$(cat "$TMP/deep/index.html")" = mine ]; then
    pass mount-deep
  else
    fail mount-deep "mounted directory was overwritten: $_out (root line: $(run --rm --entrypoint head "$_deep" -n 1 /proc/mounts | wc -c) bytes)"
  fi
  docker rmi -f "$_deep" >/dev/null 2>&1
}

check_no_network() {
  _out=$(run --rm --network none "$IMAGE" true 2>&1)
  _status=$?
  case "$_status $_out" in
    "0 "*" - unknown - "*) pass no-network ;;
    *) fail no-network "exit $_status: $_out" ;;
  esac
}

check_command_override() {
  if run --rm "$IMAGE" echo ok 2>/dev/null | grep -qx ok; then
    pass command-override
  else
    fail command-override "command was not run"
  fi
}

check_non_root() {
  if run --rm --user 1000 "$IMAGE" echo ok 2>/dev/null | grep -qx ok; then
    pass non-root
  else
    fail non-root "a command does not run as a non-root user"
  fi
}

check_entrypoint_paths() {
  if run --rm --entrypoint sh "$IMAGE" -c 'test -x /docker/entrypoint.sh && test -x /docker-entrypoint.sh' >/dev/null 2>&1; then
    pass entrypoint-paths
  else
    fail entrypoint-paths "an entrypoint path is missing or not executable"
  fi
}

check_certs() {
  if run --rm --entrypoint sh "$IMAGE" -c 'test -s /certs/server.key && openssl x509 -noout -subject -in /certs/server.crt | grep -q localhost' >/dev/null 2>&1; then
    pass certs
  else
    fail certs "certificate or key missing"
  fi
}

# "why" prints only its own output, needs nothing from the web server's settings and no capabilities.
check_why() {
  _out=$(run --rm "$IMAGE" why --help 2>&1)
  case $_out in
    *"Network MultiTool (with NGINX)"*) fail why-quiet "the start-up line was printed" ;;
    "usage: why"*) pass why-quiet ;;
    *) fail why-quiet "got: $_out" ;;
  esac

  if run --rm -e HTTP_PORT=abc "$IMAGE" why --help >/dev/null 2>&1; then
    pass why-bad-port-env
  else
    fail why-bad-port-env "a bad HTTP_PORT stopped it"
  fi

  if run --rm --user 1000 --cap-drop ALL "$IMAGE" why localhost >/dev/null 2>&1; then
    pass why-non-root
  else
    fail why-non-root "failed without root or capabilities"
  fi

  run --rm "$IMAGE" why --compare-dns nonsense localhost >/dev/null 2>&1
  _status=$?
  if [ "$_status" = 2 ]; then
    pass why-compare-bad
  else
    fail why-compare-bad "exit $_status"
  fi

  # localhost is in /etc/hosts, so no server is asked and no network is needed.
  _out=$(run --rm "$IMAGE" why --compare-dns 192.0.2.1 localhost 2>&1)
  case $_out in
    *"skip  compare"*) pass why-compare-hosts ;;
    *) fail why-compare-hosts "got: $_out" ;;
  esac

  # A name that is never sent to a DNS server, so no network is needed.
  _out=$(run --rm "$IMAGE" why a..b 2>&1)
  _status=$?
  case "$_status $_out" in
    "1 "*"not a valid name"*) pass why-bad-name ;;
    *) fail why-bad-name "exit $_status: $_out" ;;
  esac

  # The image's own certificate is self-signed: tls fails and http still answers.
  start || { fail why-self "did not start"; return; }
  _out=$(docker exec "$NAME" why --json https://localhost:443/)
  _status=$?
  if [ "$_status" = 1 ] && printf '%s' "$_out" | docker exec -i "$NAME" jq -e \
    '(.checks | map({(.name): .status}) | add) | .tls == "fail" and .http == "ok"' >/dev/null; then
    pass why-self
  else
    fail why-self "exit $_status: $_out"
  fi

  # nginx never offers STARTTLS, so the upgrade fails and no certificate is checked.
  for _scheme in smtp imap ldap; do
    _out=$(docker exec "$NAME" why --json --timeout 2s "$_scheme://localhost:80")
    _status=$?
    if [ "$_status" = 1 ] && printf '%s' "$_out" | docker exec -i "$NAME" jq -e \
      '(.checks | map({(.name): .status}) | add) | .starttls == "fail" and .tls == "skip"' >/dev/null; then
      pass "why-starttls-$_scheme"
    else
      fail "why-starttls-$_scheme" "exit $_status: $_out"
    fi
  done
}

# proxy_says PROXY TARGET WANTED_EXIT JQ CHECK_NAME: "why" through a proxy, in the running container.
proxy_says() {
  _out=$(docker exec "$NAME" why --json --timeout 2s --proxy "$1" "$2" 2>&1)
  _status=$?
  case $_out in
    *s3cret*) fail "$5" "the password was printed: $_out"; return ;;
  esac
  if [ "$_status" = "$3" ] && printf '%s' "$_out" | docker exec -i "$NAME" jq -e \
    "(.checks | map({(.name): .status}) | add) | $4" >/dev/null; then
    pass "$5"
  else
    fail "$5" "exit $_status: $_out"
  fi
}

# proxy_usage CHECK_NAME ARGS...: "why ARGS" is wrong usage and does not repeat the password.
proxy_usage() {
  _check=$1
  shift
  _out=$(run --rm "$IMAGE" why "$@" 2>&1)
  _status=$?
  case "$_status $_out" in
    *s3cret*) fail "$_check" "the password was printed: $_out" ;;
    "2 why: "*) pass "$_check" ;;
    *) fail "$_check" "exit $_status: $_out" ;;
  esac
}

# "why --proxy", with the image's own nginx and socat as the proxies.
check_why_proxy() {
  _proxy=http://u:s3cret@127.0.0.1:3128
  proxy_usage why-proxy-bad --proxy ftp://u:s3cret@localhost http://localhost/
  proxy_usage why-proxy-target --proxy "$_proxy" smtp://localhost
  proxy_usage why-proxy-compare --proxy "$_proxy" --compare-dns 192.0.2.1 http://localhost/
  proxy_usage why-proxy-watch watch --proxy "$_proxy" localhost
  proxy_usage why-proxy-tui tui --proxy "$_proxy" localhost:1
  proxy_usage why-proxy-mcp mcp --proxy "$_proxy"

  start || { fail why-proxy "did not start"; return; }

  # nginx answers a request for a whole URL itself, whatever host it names. The name does not exist,
  # so only the request to the proxy can succeed.
  proxy_says http://u:s3cret@127.0.0.1:80 http://target.invalid/ 0 \
    '.tcp == "ok" and .http == "ok" and .proxy == null' why-proxy-http

  # nginx refuses CONNECT.
  proxy_says http://u:s3cret@127.0.0.1:80 https://localhost/ 1 \
    '.proxy == "fail" and .tls == "skip" and .http == "skip"' why-proxy-refused

  # As an https proxy: the image's own certificate is self-signed, so nothing is sent to it.
  proxy_says https://u:s3cret@127.0.0.1:443 https://localhost/ 1 \
    '.tcp == "ok" and .proxy == "fail" and .tls == "skip" and .http == "skip"' why-proxy-https

  # A proxy that answers any CONNECT with a tunnel to nginx, whose certificate is self-signed.
  # shellcheck disable=SC2016
  if ! printf '%s\n' \
    'cr=$(printf "\r")' \
    'while IFS= read -r line && [ "$line" != "$cr" ]; do :; done' \
    'printf "HTTP/1.1 200 OK\r\n\r\n"' \
    'exec socat - TCP4:127.0.0.1:443' | docker exec -i "$NAME" sh -c 'cat >/tmp/connect.sh' \
    || ! docker exec -d "$NAME" socat TCP4-LISTEN:3128,bind=127.0.0.1,reuseaddr,fork 'EXEC:sh /tmp/connect.sh'; then
    fail why-proxy-connect "cannot start the proxy"
    return
  fi
  _i=0
  until docker exec "$NAME" sh -c 'ss -ltn | grep -q :3128'; do
    _i=$((_i + 1))
    [ "$_i" -lt 10 ] || break
    sleep 1
  done
  proxy_says "$_proxy" https://localhost/ 1 \
    '.proxy == "ok" and .tls == "fail" and .http == "ok"' why-proxy-connect
}

# "why watch" logs rounds until stopped, and sums up when "docker stop" signals it.
check_watch() {
  start || { fail watch "did not start"; return; }
  # The image's own certificate is self-signed, so tls fails and the exit code is 1.
  _out=$(docker exec "$NAME" why watch --json --for 6s --interval 1s --timeout 1s --slow 1ms https://localhost:443/)
  _status=$?
  # shellcheck disable=SC2016
  if [ "$_status" = 1 ] && printf '%s\n' "$_out" | docker exec -i "$NAME" jq -es \
    '.[0].event == "start" and .[-1].event == "stop" and .[-1].rounds >= 2
      and (map(select(.check == "gateway"))[0].status == "ok")
      and (map(select(.check == "resolver" and (.event == "state" or .event == "change"))) | length) == 1
      and (.[-1].timings | map(.check) | index("tcp") != null)' >/dev/null; then
    pass watch
  else
    fail watch "exit $_status: $_out"
  fi

  # Without root or capabilities the gateway must never look down because ping may not run.
  _out=$(run --rm --user 1000 --cap-drop ALL "$IMAGE" why watch --for 3s --timeout 1s localhost)
  case $_out in
    *"FAIL  gateway"*) fail watch-non-root "got: $_out" ;;
    *"gateway "*"Watched "*) pass watch-non-root ;;
    *) fail watch-non-root "got: $_out" ;;
  esac

  docker rm -f "$NAME" >/dev/null 2>&1
  run -d --name "$NAME" "$IMAGE" why watch localhost >/dev/null
  sleep 3
  docker stop "$NAME" >/dev/null 2>&1
  _out=$(docker logs "$NAME" 2>&1)
  case $_out in
    *"Watched "*) pass watch-stop ;;
    *) fail watch-stop "got: $_out" ;;
  esac
  docker rm -f "$NAME" >/dev/null 2>&1
}

# "why tui" needs a terminal, and on "docker stop" leaves its board and exit code behind.
check_tui() {
  _out=$(run --rm "$IMAGE" why tui --help 2>&1)
  case $_out in
    "usage: why tui"*) pass tui-help ;;
    *) fail tui-help "got: $_out" ;;
  esac

  _out=$(run --rm "$IMAGE" why tui localhost:1 2>&1)
  _status=$?
  case "$_status $_out" in
    "2 "*"docker run -it"*) pass tui-no-terminal ;;
    *) fail tui-no-terminal "exit $_status: $_out" ;;
  esac

  docker rm -f "$NAME" >/dev/null 2>&1
  run -d -t --user 1000 --cap-drop ALL --name "$NAME" "$IMAGE" why tui localhost:1 >/dev/null
  sleep 3
  docker stop "$NAME" >/dev/null 2>&1
  _out=$(docker logs "$NAME" 2>&1)
  _status=$(docker inspect -f '{{.State.ExitCode}}' "$NAME")
  case "$_status $_out" in
    "1 "*"why tui: 1 of 1 targets fail"*) pass tui-report ;;
    *) fail tui-report "exit $_status: $_out" ;;
  esac
}

# ask [docker exec options]: one MCP session against the running container, one reply per line.
ask() {
  {
    printf '%s\n' \
      '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}' \
      '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
      '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
      '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"why_tcp","arguments":{"host":"localhost","port":443}}}'
    sleep 3
  } | docker exec -i "$@" "$NAME" why mcp 2>/dev/null
}

# every line of standard output must be a protocol message.
replies() {
  printf '%s\n' "$1" | docker exec -i "$NAME" jq -es "$2" >/dev/null 2>&1
}

check_mcp() {
  start || { fail mcp "did not start"; return; }

  _out=$(ask)
  # shellcheck disable=SC2016
  if replies "$_out" 'all(.[]; .jsonrpc == "2.0")
      and (map(select(.id == 2))[0].result.tools | length) == 6
      and (map(select(.id == 3))[0].result | .isError and (.content[0].text | contains("WHY_ALLOW")))'; then
    pass mcp-nothing-allowed
  else
    fail mcp-nothing-allowed "got: $_out"
  fi

  run --rm -e WHY_COMPARE_DNS=dns.example "$IMAGE" why mcp </dev/null >/dev/null 2>&1
  _status=$?
  if [ "$_status" -eq 2 ]; then
    pass mcp-compare-bad
  else
    fail mcp-compare-bad "exit $_status"
  fi

  _out=$(ask -e WHY_ALLOW=localhost -e WHY_COMPARE_DNS=192.0.2.1)
  # shellcheck disable=SC2016
  if replies "$_out" 'map(select(.id == 2))[0].result.tools
      | map(select(.description | contains("192.0.2.1")) | .name) | sort == ["why", "why_dns"]'; then
    pass mcp-compare-listed
  else
    fail mcp-compare-listed "got: $_out"
  fi

  _out=$(ask -e WHY_ALLOW=localhost)
  if replies "$_out" 'map(select(.id == 3))[0].result.structuredContent.checks
      | map(select(.name == "tcp"))[0].status | . == "ok" or . == "warn"'; then
    pass mcp-allowed
  else
    fail mcp-allowed "got: $_out"
  fi
}

check_no_why() {
  if run --rm --entrypoint sh "$IMAGE" -c '! command -v why' >/dev/null 2>&1; then
    pass why-absent
  else
    fail why-absent "only the full image has why"
  fi
}

check_why_link() {
  case $(run --rm --user 1000 --cap-drop ALL "$IMAGE" why link --for 0 --json 2>&1) in
    *'"interface":"eth0"'*) pass why-link ;;
    *) fail why-link "did not report eth0 without root or capabilities" ;;
  esac
}

mtu_cleanup() {
  docker rm -f "$MTU-client" "$MTU-router" "$MTU-server" >/dev/null 2>&1
  docker network rm "$MTU-near" "$MTU-far" >/dev/null 2>&1
}

# mtu_address CONTAINER NETWORK
mtu_address() {
  docker inspect -f "{{(index .NetworkSettings.Networks \"$MTU-$2\").IPAddress}}" "$MTU-$1"
}

# A client and a silent server on two networks, with a router between them. The two talk from
# addresses of their own (CLIENT and SERVER) because Docker can drop its own containers' addresses
# when they come from another network.
mtu_path() {
  docker network create "$MTU-near" >/dev/null && docker network create "$MTU-far" >/dev/null \
    && docker run -d --name "$MTU-router" --network "$MTU-near" --cap-add NET_ADMIN \
      --sysctl net.ipv4.ip_forward=1 "$IMAGE" sleep 600 >/dev/null \
    && docker network connect "$MTU-far" "$MTU-router" \
    && docker run -d --name "$MTU-client" --network "$MTU-near" --cap-add NET_ADMIN "$IMAGE" sleep 600 >/dev/null \
    && docker run -d --name "$MTU-server" --network "$MTU-far" --cap-add NET_ADMIN "$IMAGE" nc -lk 8443 >/dev/null \
    && docker exec "$MTU-client" ip address add "$CLIENT/32" dev lo \
    && docker exec "$MTU-server" ip address add "$SERVER/32" dev lo \
    && docker exec "$MTU-client" ip route add "$SERVER" via "$(mtu_address router near)" src "$CLIENT" \
    && docker exec "$MTU-server" ip route add "$CLIENT" via "$(mtu_address router far)" src "$SERVER" \
    && mtu_route "$CLIENT" client near && mtu_route "$SERVER" server far || return 1
  _i=0
  until docker exec "$MTU-server" sh -c 'ss -ltn | grep -q :8443'; do
    _i=$((_i + 1))
    [ "$_i" -lt 10 ] || return 1
    sleep 1
  done
}

# mtu_route ADDRESS CONTAINER NETWORK [mtu lock BYTES]: the router's way to one end.
mtu_route() {
  _address=$1
  _via=$(mtu_address "$2" "$3")
  shift 3
  docker exec "$MTU-router" ip route replace "$_address" via "$_via" "$@"
}

# mtu_says CHECK_NAME WANTED: the status and evidence of the mtu check begin with WANTED.
mtu_says() {
  _out=$(docker exec "$MTU-client" why --json --timeout 2s "tls://$SERVER:8443" 2>&1)
  _status=$?
  _mtu=$(printf '%s' "$_out" | docker exec -i "$MTU-client" jq -r \
    '.checks[] | select(.name == "mtu") | .status + ": " + .evidence' 2>/dev/null)
  case "$_status $_mtu" in
    "1 $2"*) pass "$1 ($_mtu)" ;;
    *) fail "$1" "exit $_status: $_out" ;;
  esac
}

# "why" measures the path MTU when a handshake gets no answer. The smaller path is a locked route MTU
# on the router, so the router says what is too big. A smaller link MTU would drop it in silence.
check_why_mtu() {
  CLIENT=198.51.100.1
  SERVER=203.0.113.1
  if ! _out=$(mtu_path 2>&1); then
    fail why-mtu "cannot set up the routed path: $_out"
    mtu_cleanup
    return
  fi

  mtu_says why-mtu-full "ok: "

  # A Linux target sends its reply in fragments, so a small way back does not show.
  mtu_route "$CLIENT" client near mtu lock 1400
  mtu_says why-mtu-return "ok: "
  mtu_route "$CLIENT" client near

  # Nothing larger is sent than the client's own route allows, so that is full size.
  _via=$(mtu_address router near)
  docker exec "$MTU-client" ip route replace "$SERVER" via "$_via" src "$CLIENT" mtu 1400
  mtu_says why-mtu-route "ok: full-size packets (1400 bytes, the route's MTU)"
  docker exec "$MTU-client" ip route replace "$SERVER" via "$_via" src "$CLIENT"

  # Last, because the client remembers the smaller path. The second run finds it remembered, and must
  # not take it for the route's own MTU.
  mtu_route "$SERVER" server far mtu lock 1400
  _warn="warn: the largest ping that got through to $SERVER was 1400 bytes, below the interface MTU"
  mtu_says why-mtu-forward "$_warn"
  if docker exec "$MTU-client" ip route get "$SERVER" | grep -q 'mtu 1400'; then
    mtu_says why-mtu-remembered "$_warn"
  else
    fail why-mtu-remembered "the client did not remember the smaller path"
  fi
  mtu_cleanup
}

# tools CHECK_NAME TOOL...
tools() {
  _check=$1
  shift
  # shellcheck disable=SC2016
  if ! _missing=$(run --rm --entrypoint sh "$IMAGE" -c 'for t in "$@"; do command -v "$t" >/dev/null || printf " %s" "$t"; done' sh "$@"); then
    fail "$_check" "could not run the image"
  elif [ -z "$_missing" ]; then
    pass "$_check"
  else
    fail "$_check" "missing:$_missing"
  fi
}

check_default
check_custom_ports
check_swapped_ports
check_service_links
check_invalid_ports
check_mounts
check_mounts_deep
check_no_network
check_command_override
check_non_root
check_entrypoint_paths
check_certs
tools tools-minimal arping bash curl dig ifconfig ip jq mtr netstat nginx nslookup openssl ping ps route rsync scp ss ssh tcpdump tcptraceroute telnet tracepath traceroute wget
if [ "$VARIANT" != minimal ]; then
  tools tools-extra ab ethtool git iperf3 lftp mysql nc snmpget nmap psql smbclient socat tshark
fi
if [ "$VARIANT" = full ]; then
  tools tools-full arp-scan avahi-browse chronyc conntrack dhcping fping http iftop ipset iptables ldapsearch \
    ldns-dane lsof mdns-scan mosquitto_pub mosquitto_sub ndisc6 nethogs nft ngrep nping rdisc6 step strace websocat wg
  check_why
  check_why_link
  check_why_proxy
  # The networks and routes are the same on every platform, and emulation is slow.
  [ -n "${PLATFORM:-}" ] || check_why_mtu
  check_watch
  check_tui
  check_mcp
else
  check_no_why
fi

exit "$FAILED"
