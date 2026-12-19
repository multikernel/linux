#!/bin/bash
# SPDX-License-Identifier: GPL-2.0

cd "$(dirname "$0")" || exit 1
if [[ $EUID -ne 0 ]] || ! command -v ip >/dev/null || ! command -v tc >/dev/null; then
	echo '1..0 # SKIP requires root, ip and tc'
	exit 4
fi

tmp=$(mktemp -d) || exit 1
ns1=uto-client-$$
ns2=uto-server-$$
cleanup_topology()
{
	local ns

	for ns in "$ns1" "$ns2"; do
		ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
		ip netns del "$ns" 2>/dev/null
	done
}

cleanup()
{
	cleanup_topology
	rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

wait_marker()
{
	local i

	for ((i = 0; i < 200; i++)); do
		[[ -e $1 ]] && return 0
		kill -0 "$2" 2>/dev/null || return 1
		sleep 0.025
	done
	return 1
}

setup()
{
	local idx

	ip netns add "$ns1" && ip netns add "$ns2" || return 1
	for ns in "$ns1" "$ns2"; do
		ip -n "$ns" link set lo up || return 1
		ip netns exec "$ns" sysctl -qw net.mptcp.enabled=1 || return 1
	done
	for idx in 1 2; do
		ip -n "$ns1" link add "v$idx" type veth peer name "v$idx" netns "$ns2" &&
		ip -n "$ns1" addr add "10.0.$idx.1/24" dev "v$idx" &&
		ip -n "$ns2" addr add "10.0.$idx.2/24" dev "v$idx" &&
		ip -n "$ns1" link set "v$idx" up &&
		ip -n "$ns2" link set "v$idx" up || return 1
	done
}

run_case()
{
	local mode=$1 listener=mptcp-server server client
	local idx rc=0

	setup || return 1
	if [[ $mode == fallback ]]; then
		listener=tcp-server
	elif [[ $mode == survive ]]; then
		ip -n "$ns1" mptcp limits set subflows 2 add_addr_accepted 2 &&
		ip -n "$ns2" mptcp limits set subflows 2 add_addr_accepted 2 &&
		ip -n "$ns2" mptcp endpoint add 10.0.2.2 dev v2 signal id 2 &&
		ip -n "$ns1" route add 10.0.2.2/32 dev v2 src 10.0.2.1 || return 1
	fi
	ip netns exec "$ns2" ./mptcp_user_timeout "$listener" 0 "$tmp/server" - &
	server=$!
	wait_marker "$tmp/server" "$server" || return 1
	ip netns exec "$ns1" ./mptcp_user_timeout "$mode" 10.0.1.2 "$tmp/client" "$tmp/go" &
	client=$!
	wait_marker "$tmp/client" "$client" || return 1
	for idx in 1 2; do
		[[ $mode != survive || $idx == 1 ]] || continue
		ip netns exec "$ns1" tc qdisc replace dev "v$idx" root netem loss 100% &&
		ip netns exec "$ns2" tc qdisc replace dev "v$idx" root netem loss 100% || return 1
	done
	touch "$tmp/go"
	wait "$client" || rc=1
	kill "$server" 2>/dev/null
	wait "$server" 2>/dev/null
	return "$rc"
}

echo 'TAP version 13'
echo '1..3'
n=0
rc=0
for mode in stall survive fallback; do
	n=$((n + 1))
	if run_case "$mode"; then echo "ok $n - $mode"; else echo "not ok $n - $mode"; rc=1; fi
	cleanup_topology
	rm -f -- "$tmp"/{server,client,go}
done
exit "$rc"
