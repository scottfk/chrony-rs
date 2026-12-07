#!/usr/bin/env bash
# 20261207 - Created by Claude (claude.ai, Anthropic) - scottfk
#
# One NTS session over a real network, for tests/nts_interop.rs: an NTS server
# and an NTS client chronyd (either C's or Rust's) on the loopback of a private
# network namespace, both with -x and as root of a user namespace. Run inside
# `unshare --user --map-root-user --net`.
#
# Usage: nts-interop.sh DIR SERVER SERVER_ARGS CLIENT CLIENT_ARGS CHRONYC CERTTOOL
#   SERVER_ARGS and CLIENT_ARGS are extra chronyd options in one word each
#   (e.g. "-F 1"; "" for none). The server has NTS-KE helper processes; the
#   client names the server `localhost`, resolved (with -F 1) by the privops
#   helper. Waits up to 30 seconds for the client to have an authenticated
#   sample, then prints the client's `authdata` and `sources`, the server's
#   `serverstats`, and both logs.

set -u

dir=$1 server=$2 server_args=$3 client=$4 client_args=$5 chronyc=$6 certtool=$7

ip link set lo up || exit 1
cd "$dir" || exit 1

year=$(date -u +%Y)
cat > cert.cfg <<EOF
cn = "localhost"
dns_name = "localhost"
ip_address = "127.0.0.1"
serial = 001
activation_date = "$((year - 1))-01-01 00:00:00 UTC"
expiration_date = "$((year + 2))-01-01 00:00:00 UTC"
signing_key
encryption_key
EOF
"$certtool" --generate-privkey --key-type=ed25519 --outfile server.key || exit 1
"$certtool" --generate-self-signed --load-privkey server.key --template cert.cfg \
	--outfile server.crt || exit 1
chmod 600 server.key

mkdir -p server client
chmod 750 server client
cat > server.conf <<EOF
local stratum 1
allow 127.0.0.1
allow ::1
port 11123
ntsport 11460
ntsserverkey $dir/server.key
ntsservercert $dir/server.crt
ntsprocesses 2
ntsdumpdir $dir/server
pidfile $dir/server/chronyd.pid
bindcmdaddress $dir/server/chronyd.sock
cmdport 0
EOF
cat > client.conf <<EOF
server localhost port 11123 nts ntsport 11460 iburst minpoll -2 maxpoll -2
ntstrustedcerts $dir/server.crt
nosystemcert
ntsdumpdir $dir/client
pidfile $dir/client/chronyd.pid
bindcmdaddress $dir/client/chronyd.sock
cmdport 0
port 0
EOF

# shellcheck disable=SC2086
"$server" -f server.conf -x -d $server_args > server.log 2>&1 &
server_pid=$!
sleep 1
# shellcheck disable=SC2086
"$client" -f client.conf -x -d $client_args > client.log 2>&1 &
client_pid=$!

ok=0
for _ in $(seq 1 60); do
	sleep 0.5
	if "$chronyc" -h "$dir/client/chronyd.sock" -n sourcestats 2> /dev/null |
		grep -q '^\(127\.0\.0\.1\|::1\) *[1-9]'; then
		ok=1
		break
	fi
done

echo "== synced $ok"
echo "== client authdata"
"$chronyc" -h "$dir/client/chronyd.sock" -n authdata
echo "== client sources"
"$chronyc" -h "$dir/client/chronyd.sock" -n sources
echo "== server serverstats"
"$chronyc" -h "$dir/server/chronyd.sock" serverstats

kill "$client_pid" "$server_pid"
wait "$client_pid"
echo "== client exit $?"
wait "$server_pid"
echo "== server exit $?"
echo "== server log"
cat server.log
echo "== client log"
cat client.log
