# nftestsuite test case functions.
#
# Sourced by every generated test case script, which sets TESTCASE, NC, PING,
# PROBE_TIMEOUT and PROBE_COUNT, sources this file and then calls:
#
#   listener <network> <tcp|udp> <port> [--host <address>]
#            [--group <multicast group> --dev <interface>]
#            [--families "<4 and/or 6>"]                     (zero or more)
#   testcase_start
#   probe <network> <tcp|udp|icmp> <destination> <port> <accept|reject|timeout>
#         [--source <address>] [--expect-source <address>]
#         [--broadcast | --multicast <ttl>]
#         [--destination-network <network>]                  (one or more)
#   testcase_finish
#
# <network> is the name of a test network (which is also the name of its
# network namespace), or "main" for the device's own network namespace.
#
# Listeners and probes use ncat (NC), from Nmap: nothing else has the
# --sh-exec and -k behaviour the listeners rely on.  A listener with a host
# or multicast group listens on that address; one without listens on all of
# its namespace's addresses, IPv4 and IPv6 (one ncat opens both sockets).
# --families lists the families such a listener must be listening on before
# the probes run (default: those of its host or group, else IPv4).
#
# A test case:
# 1. joins the multicast groups of its multicast listeners and starts every
#    listener inside its network namespace: one long-lived "ncat -k -l" per
#    listener, which accepts any number of connections (TCP) or senders
#    (UDP).  For each one, ncat runs a tiny recorder (--sh-exec) that reads
#    the first line received and appends "<sender address>|<line>" to the
#    listener's .rec file, so the sender of each probe is known exactly;
# 2. waits until every listener is listening;
# 3. runs each probe: ncat sends a unique token from the probe's namespace
#    and the result is classified as
#      accept   the token reached one of this test case's listeners
#      reject   ncat reported the connection refused / unreachable /
#               prohibited (for UDP: an ICMP error came back while the probe
#               was running, which is why its input is kept open)
#      timeout  anything else (no answer within PROBE_TIMEOUT seconds)
#    A TCP connection that succeeds without the token reaching a listener
#    (e.g. something else on the path answered) is reported as
#    "accept-elsewhere", which never matches an expectation.  With
#    --expect-source, an accepted probe also has to arrive from that address
#    (to check SNAT / masquerading); otherwise it is "accept from <address>".
#    ncat allows broadcasts by itself.  Multicast probes raise the TTL of
#    their packets with a rule in the sender's namespace (ncat sends
#    multicast with TTL 1, which no router forwards).
#    icmp probes (port "-") ping instead: accept is an echo reply, reject an
#    ICMP destination unreachable, timeout neither (see ping_probe).  With
#    --expect-source they also need --destination-network, the test network
#    that has the destination address, where the request's source is seen;
# 4. stops every listener (and whatever their recorders left running), leaves
#    the multicast groups and removes the TTL and source-checking rules on
#    exit, whether it passed, failed or was interrupted.
#
# Exit codes: 0 all probes passed, 1 at least one probe failed, 2 failed with
# an error before all probes ran (e.g. a listener could not be started).
#
# Set by the main script in the environment:
#   STOP_ON_FAILURE=1   stop at the first probe that fails
#   RESULTS_FILE        file to append the results to, one line each, fields
#                       separated by '|':
#                         result|<test case>|<passed>|<failed>
#                         failure|<test case>|<description of the failed probe>
#                         error|<test case>|<why it stopped early>
#
# Written for POSIX sh / busybox ash (OpenWRT): no arrays, no [[ ]], no
# 'local'.  Function-internal variables are prefixed with '_' plus a short
# function tag so nested calls don't clobber each other.

# The network name that means the device's own namespace (config.MAIN_NETWORK)
MAIN_NETWORK=main

log() {
	_log_level="$1"
	shift
	printf '[%s] [ %s ] [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$_log_level" "$TESTCASE" "$*"
}

# ns_exec <network> <command...>: run a command in the network's namespace,
# or directly for the main network.
ns_exec() {
	_ne_ns="$1"
	shift
	if [ "$_ne_ns" = "$MAIN_NETWORK" ]; then
		"$@"
	else
		ip netns exec "$_ne_ns" "$@"
	fi
}

# ns_spawn <network> <command...>: like ns_exec, but replaces the shell.  For
# starting a command in the background ("ns_spawn ... &"): the subshell that
# runs the function then becomes the command, so $! is the command's own PID
# and killing it stops the command (rather than only the subshell, which would
# leave the command running).
ns_spawn() {
	_ns_ns="$1"
	shift
	if [ "$_ns_ns" = "$MAIN_NETWORK" ]; then
		exec "$@"
	else
		exec ip netns exec "$_ns_ns" "$@"
	fi
}

# ns_prefix <network>: how ns_exec runs a command, for log messages.
ns_prefix() {
	if [ "$1" != "$MAIN_NETWORK" ]; then
		printf 'ip netns exec %s ' "$1"
	fi
}

# ---------------------------------------------------------------------------
# Listeners
# ---------------------------------------------------------------------------

LISTENER_COUNT=0
LISTENER_PIDS=""
JOINED_GROUPS=""
WORKDIR=""

# family <address>: print 6 for an IPv6 address, else 4.
family() {
	case "$1" in
	*:*) echo 6 ;;
	*) echo 4 ;;
	esac
}

# listener <network> <tcp|udp> <port> [--host <address>] [--group <group> --dev <interface>]
#          [--families "<4 and/or 6>"]: declare a listener.
listener() {
	LISTENER_COUNT=$((LISTENER_COUNT + 1))
	_li_ns="$1"
	_li_proto="$2"
	_li_port="$3"
	shift 3
	_li_host=""
	_li_group=""
	_li_dev=""
	_li_fams=""
	while [ $# -gt 0 ]; do
		case "$1" in
		--host) _li_host="$2" ;;
		--group) _li_group="$2" ;;
		--dev) _li_dev="$2" ;;
		--families) _li_fams="$2" ;;
		*)
			echo "listener: unknown option $1" >&2
			exit 2
			;;
		esac
		shift 2
	done
	if [ -z "$_li_fams" ]; then
		_li_fams=$(family "$_li_host$_li_group")
	fi
	eval "LISTENER_${LISTENER_COUNT}_NS=\$_li_ns LISTENER_${LISTENER_COUNT}_PROTO=\$_li_proto" \
		"LISTENER_${LISTENER_COUNT}_PORT=\$_li_port LISTENER_${LISTENER_COUNT}_HOST=\$_li_host" \
		"LISTENER_${LISTENER_COUNT}_GROUP=\$_li_group LISTENER_${LISTENER_COUNT}_DEV=\$_li_dev" \
		"LISTENER_${LISTENER_COUNT}_FAMS=\$_li_fams LISTENER_${LISTENER_COUNT}_PID="
}

# listener_get <index>: load listener <index> into _l_ns, _l_proto, _l_port,
# _l_host, _l_group, _l_dev, _l_fams (the families it must listen on: "4",
# "6" or "4 6"), _l_bind (the address ncat binds to: host, group or
# nothing), _l_porthex (port as in /proc/net), _l_state (the /proc/net socket
# state of an idle listening socket) and _l_desc.
listener_get() {
	eval "_l_ns=\$LISTENER_$1_NS _l_proto=\$LISTENER_$1_PROTO _l_port=\$LISTENER_$1_PORT" \
		"_l_host=\$LISTENER_$1_HOST _l_group=\$LISTENER_$1_GROUP _l_dev=\$LISTENER_$1_DEV" \
		"_l_fams=\$LISTENER_$1_FAMS"
	_l_bind="$_l_host$_l_group"
	_l_porthex=$(printf '%04X' "$_l_port")
	if [ "$_l_proto" = udp ]; then
		_l_state=07
	else
		_l_state=0A
	fi
	_l_desc="$_l_proto/$_l_port in $_l_ns${_l_host:+ on $_l_host}${_l_group:+, member of $_l_group}"
	if [ -z "$_l_bind" ]; then
		_l_desc="$_l_desc ($(families_text "$_l_fams"))"
	fi
}

# families_text <families>: "IPv4", "IPv6" or "IPv4 and IPv6".
families_text() {
	_ft_text=""
	for _ft_fam in $1; do
		_ft_text="${_ft_text:+$_ft_text and }IPv$_ft_fam"
	done
	echo "$_ft_text"
}

# join_group <network> <group> <interface>: make the network's namespace a
# member of a multicast group, unless an earlier listener already did.  An
# address with the "autojoin" flag joins the group without any help from
# ncat (which cannot join groups).
join_group() {
	case " $JOINED_GROUPS " in
	*" $1|$2|$3 "*) return 0 ;;
	esac
	case "$2" in
	*:*) _jg_addr="$2/128" ;;
	*) _jg_addr="$2/32" ;;
	esac
	log INFO "Joining multicast group $2 on $3 in $1"
	if ! _jg_err=$(ns_exec "$1" ip addr add "$_jg_addr" dev "$3" autojoin 2>&1); then
		log ERROR "  $(ns_prefix "$1")ip addr add $_jg_addr dev $3 autojoin: $_jg_err"
		log ERROR "  (joining a group needs the 'autojoin' address flag: install ip-full if this ip does not know it)"
		abort_testcase "could not join multicast group $2 in $1, so no probes were run"
	fi
	JOINED_GROUPS="$JOINED_GROUPS $1|$2|$3"
}

leave_groups() {
	for _lg_entry in $JOINED_GROUPS; do
		_lg_ns=${_lg_entry%%|*}
		_lg_rest=${_lg_entry#*|}
		_lg_group=${_lg_rest%|*}
		_lg_dev=${_lg_rest#*|}
		case "$_lg_group" in
		*:*) _lg_addr="$_lg_group/128" ;;
		*) _lg_addr="$_lg_group/32" ;;
		esac
		log DEBUG "Leaving multicast group $_lg_group on $_lg_dev in $_lg_ns"
		ns_exec "$_lg_ns" ip addr del "$_lg_addr" dev "$_lg_dev" 2>/dev/null ||
			log WARNING "Could not leave multicast group $_lg_group on $_lg_dev in $_lg_ns"
	done
	JOINED_GROUPS=""
}

# start_listeners: start one ncat per listener, in its namespace.
#
#   ncat -k -n -v -l [-u] [host or group] port --sh-exec RECORDER
#
# -k keeps ncat listening after a connection (TCP) or sender (UDP) instead of
# exiting (or, for UDP, locking onto the first sender).  -n: numeric
# addresses only; without it a name lookup could hang inside the namespace,
# where the device's resolver is unreachable (musl waits 5 seconds per
# lookup).  The bind address is a positional argument (ncat refuses -l with
# -s); without one, ncat listens on IPv4 and IPv6.  -v writes "Connection
# from ..." for each connection to the listener's .err file, for
# diagnostics only.
#
# RECORDER runs (/bin/sh -c) for every connection or sender, with the
# connection as its input: it reads the first line (a probe's token) and
# appends "<NCAT_REMOTE_ADDR>|<line>" to the listener's .rec file.  The file
# name is written into the command itself, so the recorders (and ncat) can be
# found by it when the listeners are stopped (see kill_leftovers).
start_listeners() {
	_sl_i=1
	while [ "$_sl_i" -le "$LISTENER_COUNT" ]; do
		listener_get "$_sl_i"
		if [ -n "$_l_group" ]; then
			join_group "$_l_ns" "$_l_group" "$_l_dev"
		fi
		_sl_file="$WORKDIR/listener_$_sl_i"
		: >"$_sl_file.rec"
		set -- -k -n -v -l
		if [ "$_l_proto" = udp ]; then
			set -- "$@" -u
		fi
		if [ -n "$_l_bind" ]; then
			set -- "$@" "$_l_bind"
		fi
		set -- "$@" "$_l_port" --sh-exec \
			"IFS= read -r l; printf '%s|%s\\n' \"\$NCAT_REMOTE_ADDR\" \"\$l\" >>'$_sl_file.rec'"
		printf '%s\n' "$(ns_prefix "$_l_ns")$NC $*" >"$_sl_file.cmd"
		log INFO "Starting listener $_sl_i: $_l_desc"
		# shellcheck disable=SC2086 # NC may include options
		ns_spawn "$_l_ns" $NC "$@" </dev/null >/dev/null 2>"$_sl_file.err" &
		eval "LISTENER_${_sl_i}_PID=\$!"
		LISTENER_PIDS="$LISTENER_PIDS $!"
		_sl_i=$((_sl_i + 1))
	done
}

# listener_ready <network> <protocol> <port in hex> <socket state> <families>:
# is there a socket listening on the port for each of the families (IPv4:
# /proc/net/tcp or udp, IPv6: /proc/net/tcp6 or udp6)?
listener_ready() {
	for _lr_fam in $5; do
		_lr_v=""
		if [ "$_lr_fam" = 6 ]; then
			_lr_v=6
		fi
		if ! ns_exec "$1" cat "/proc/net/$2$_lr_v" 2>/dev/null |
			grep -qE "^ *[0-9]+: [0-9A-F]+:$3 [0-9A-F]+:[0-9A-F]+ $4 "; then
			return 1
		fi
	done
	return 0
}

# listener_diagnostics <index>: explain why listener <index> (already loaded
# with listener_get) is not listening.
listener_diagnostics() {
	_ld_file="$WORKDIR/listener_$1"
	if [ -f "$_ld_file.cmd" ]; then
		log ERROR "  command: $(cat "$_ld_file.cmd")"
	fi
	eval "_ld_pid=\$LISTENER_$1_PID"
	if [ -n "$_ld_pid" ] && proc_running "$_ld_pid"; then
		log ERROR "  ncat is running (pid $_ld_pid) but has no $(families_text "$_l_fams") $_l_proto socket listening on port $_l_port"
	else
		log ERROR "  ncat is not running: it exited (e.g. the port is in use, or the address is missing)"
	fi
	awk '!seen[$0]++' "$_ld_file.err" >"$_ld_file.diag" 2>/dev/null
	if [ -s "$_ld_file.diag" ]; then
		log_file "ncat: " "$_ld_file.diag"
	else
		log ERROR "  ncat printed no error message"
	fi
}

# listener_up <index>: is listener <index> (already loaded with listener_get)
# running and listening?  (The socket alone could belong to another listener
# on the same port, while this one's ncat quit because the port was taken.)
listener_up() {
	eval "_lu_pid=\$LISTENER_$1_PID"
	proc_running "$_lu_pid" && listener_ready "$_l_ns" "$_l_proto" "$_l_porthex" "$_l_state" "$_l_fams"
}

# wait_listeners: wait until every listener has a listening socket.  When
# giving up, reports which ones are not ready and returns 1.
wait_listeners() {
	_wl_tries=0
	while :; do
		_wl_ready=1
		_wl_i=1
		while [ "$_wl_i" -le "$LISTENER_COUNT" ]; do
			listener_get "$_wl_i"
			if ! listener_up "$_wl_i"; then
				_wl_ready=0
				break
			fi
			_wl_i=$((_wl_i + 1))
		done
		if [ "$_wl_ready" -eq 1 ]; then
			return 0
		fi
		_wl_tries=$((_wl_tries + 1))
		if [ "$_wl_tries" -ge "$WAIT_TRIES" ]; then
			break
		fi
		sleep "$WAIT_STEP"
	done
	_wl_i=1
	while [ "$_wl_i" -le "$LISTENER_COUNT" ]; do
		listener_get "$_wl_i"
		if ! listener_up "$_wl_i"; then
			log ERROR "Listener $_wl_i ($_l_desc) is not listening"
			listener_diagnostics "$_wl_i"
		fi
		_wl_i=$((_wl_i + 1))
	done
	return 1
}

# kill_leftovers: kill every process whose command line names one of this
# test case's listener files: the listeners' ncat and the recorders they
# started.  A recorder outlives its ncat while its connection stays open,
# and is then no longer ncat's child, so it is found by the file name in its
# command line, which nothing else has.
kill_leftovers() {
	_kl_pat="$WORKDIR/listener_"
	if command -v pkill >/dev/null 2>&1; then
		pkill -KILL -f "$(printf '%s\n' "$_kl_pat" | sed 's/[].[^$*\\]/\\&/g')" 2>/dev/null
		return 0
	fi
	# Without pkill (procps-ng-pkill on OpenWRT), look through /proc
	for _kl_dir in /proc/[0-9]*; do
		_kl_cmd=$(tr '\0' ' ' <"$_kl_dir/cmdline" 2>/dev/null)
		case "$_kl_cmd" in
		*"$_kl_pat"*) kill -KILL "${_kl_dir#/proc/}" 2>/dev/null ;;
		esac
	done
	return 0
}

stop_listeners() {
	if [ -z "$LISTENER_PIDS" ]; then
		return 0
	fi
	log INFO "Stopping $LISTENER_COUNT listener(s)"
	for _st_pid in $LISTENER_PIDS; do
		kill -TERM "$_st_pid" 2>/dev/null
	done
	_st_tries=0
	while [ "$_st_tries" -lt "$WAIT_TRIES" ]; do
		_st_alive=0
		for _st_pid in $LISTENER_PIDS; do
			if proc_running "$_st_pid"; then
				_st_alive=1
			fi
		done
		if [ "$_st_alive" -eq 0 ]; then
			break
		fi
		_st_tries=$((_st_tries + 1))
		sleep "$WAIT_STEP"
	done
	for _st_pid in $LISTENER_PIDS; do
		if proc_running "$_st_pid"; then
			log WARNING "Listener process $_st_pid did not stop, killing it"
		fi
	done
	kill_leftovers
	wait 2>/dev/null
	LISTENER_PIDS=""
}

# ---------------------------------------------------------------------------
# What the listeners received
# ---------------------------------------------------------------------------

# token_received <token>: did any listener receive the token?
token_received() {
	cat "$WORKDIR"/listener_*.rec 2>/dev/null | grep -qF "|$1"
}

# received_from <token>: print where each listener connection that received
# the token came from, one address per line ("unknown" if ncat did not
# say).
received_from() {
	cat "$WORKDIR"/listener_*.rec 2>/dev/null |
		awk -F'|' -v t="$1" '$2 == t { if ($1 == "") print "unknown"; else print $1 }'
}

# ---------------------------------------------------------------------------
# Multicast TTL
# ---------------------------------------------------------------------------

TTL_UNDO=""

# set_ttl <network> <destination> <protocol> <port> <ttl>: make the packets
# of a multicast probe leave the network's namespace with the given TTL (hop
# limit for IPv6).  ncat sends multicast with TTL 1, which the device
# would not forward.  The rule lives in the test network's own namespace
# (nftables if possible, else iptables' TTL/HL target), never in the
# device's firewall.  Returns 1, with PROBE_ERROR set, if neither works.
set_ttl() {
	case "$2" in
	*:*) _ttl_fam=ip6 _ttl_field="ip6 hoplimit" _ttl_ipt=ip6tables _ttl_target="HL --hl-set" ;;
	*) _ttl_fam=ip _ttl_field="ip ttl" _ttl_ipt=iptables _ttl_target="TTL --ttl-set" ;;
	esac
	_ttl_err="$WORKDIR/ttl.err"
	: >"$_ttl_err"
	if command -v nft >/dev/null 2>&1; then
		if ns_exec "$1" nft add table "$_ttl_fam" nftestsuite_ttl 2>>"$_ttl_err"; then
			TTL_UNDO="$1 nft delete table $_ttl_fam nftestsuite_ttl"
			if ns_exec "$1" nft add chain "$_ttl_fam" nftestsuite_ttl output \
				'{ type filter hook output priority 0; }' 2>>"$_ttl_err" &&
				ns_exec "$1" nft add rule "$_ttl_fam" nftestsuite_ttl output \
					$_ttl_fam daddr "$2" "$3" dport "$4" $_ttl_field set "$5" 2>>"$_ttl_err"; then
				log DEBUG "TTL of $2 $3/$4 set to $5 in $1 (nftables)"
				return 0
			fi
			clear_ttl
		fi
	fi
	if command -v "$_ttl_ipt" >/dev/null 2>&1; then
		# Addresses, protocol, port and TTL never contain blanks
		_ttl_rule="OUTPUT -d $2 -p $3 --dport $4 -j $_ttl_target $5"
		# shellcheck disable=SC2086 # _ttl_rule is a word list
		if ns_exec "$1" "$_ttl_ipt" -t mangle -A $_ttl_rule 2>>"$_ttl_err"; then
			TTL_UNDO="$1 $_ttl_ipt -t mangle -D $_ttl_rule"
			log DEBUG "TTL of $2 $3/$4 set to $5 in $1 ($_ttl_ipt)"
			return 0
		fi
	fi
	PROBE_ERROR="could not raise the TTL of multicast packets in the sender's namespace (needs nft, or $_ttl_ipt with the ${_ttl_target%% *} target)"
	while IFS= read -r _ttl_line; do
		log ERROR "  $_ttl_line"
	done <"$_ttl_err"
	return 1
}

clear_ttl() {
	if [ -n "$TTL_UNDO" ]; then
		# shellcheck disable=SC2086 # TTL_UNDO is a word list
		ns_exec $TTL_UNDO 2>/dev/null || log WARNING "Could not remove the multicast TTL rule: $TTL_UNDO"
		TTL_UNDO=""
	fi
}

# ---------------------------------------------------------------------------
# ICMP echo (ping) probes
# ---------------------------------------------------------------------------

SRC_NS=""
SRC_FAM=""

# icmp_errors <network> <destination>: print how many ICMP "destination
# unreachable" messages the network's namespace has received so far (the
# kernel keeps this count per namespace, in /proc/net/snmp and snmp6).  A
# ping that a firewall REJECTs gets one of these back, but busybox ping does
# not report it (it prints nothing, exactly as for a DROP), so a change in
# this count is how a reject is told from a timeout.
icmp_errors() {
	case "$2" in
	*:*) ns_exec "$1" awk '$1 == "Icmp6InDestUnreachs" { print $2 }' /proc/net/snmp6 ;;
	*)
		ns_exec "$1" awk '$1 == "Icmp:" {
			if (!_ie_head) { for (_ie_i = 1; _ie_i <= NF; _ie_i++) if ($_ie_i == "InDestUnreachs") _ie_col = _ie_i; _ie_head = 1 }
			else if (_ie_col) print $_ie_col
		}' /proc/net/snmp
		;;
	esac 2>/dev/null
}

# watch_sources <network> <destination>: record the source address of every
# echo request to <destination> that arrives in the network's namespace, in
# the set "seen" of an nftables table there.  The table lives in a test
# network's own namespace, never in the device's firewall, and is removed by
# clear_sources.  Returns 1, with PROBE_ERROR set, if that is not possible.
watch_sources() {
	case "$2" in
	*:*) _ws_fam=ip6 _ws_type=ipv6_addr _ws_match="icmpv6 type echo-request ip6 daddr" _ws_saddr="ip6 saddr" ;;
	*) _ws_fam=ip _ws_type=ipv4_addr _ws_match="icmp type echo-request ip daddr" _ws_saddr="ip saddr" ;;
	esac
	if ! command -v nft >/dev/null 2>&1; then
		PROBE_ERROR="expectSource on an icmp probe needs nft on the device, to see where the echo request arrives from"
		return 1
	fi
	_ws_err="$WORKDIR/sources.err"
	if ns_exec "$1" nft add table "$_ws_fam" nftestsuite_src 2>"$_ws_err"; then
		SRC_NS="$1"
		SRC_FAM="$_ws_fam"
		# shellcheck disable=SC2086 # _ws_match is a word list
		if ns_exec "$1" nft add set "$_ws_fam" nftestsuite_src seen "{ type $_ws_type; flags dynamic; }" 2>>"$_ws_err" &&
			ns_exec "$1" nft add chain "$_ws_fam" nftestsuite_src input \
				'{ type filter hook input priority -300; }' 2>>"$_ws_err" &&
			ns_exec "$1" nft add rule "$_ws_fam" nftestsuite_src input \
				$_ws_match "$2" add @seen "{ $_ws_saddr }" 2>>"$_ws_err"; then
			log DEBUG "Watching where echo requests to $2 arrive from in $1"
			return 0
		fi
		clear_sources
	fi
	log ERROR "Could not set up the nftables set that shows where probe $PROBE_NUM's echo request arrives from, in $1:"
	log_file "nft: " "$_ws_err"
	PROBE_ERROR="could not check where the echo request of probe $PROBE_NUM arrives from (nftables in $1)"
	return 1
}

# watched_sources: print the addresses that watch_sources has seen, one per
# line.
watched_sources() {
	ns_exec "$SRC_NS" nft list set "$SRC_FAM" nftestsuite_src seen 2>/dev/null | tr '\n\t' '  ' |
		sed -n 's/.*elements = {\([^}]*\)}.*/\1/p' | tr ', ' '\n\n' | grep -v '^$'
}

clear_sources() {
	if [ -n "$SRC_NS" ]; then
		ns_exec "$SRC_NS" nft delete table "$SRC_FAM" nftestsuite_src 2>/dev/null ||
			log WARNING "Could not remove the nftables table $SRC_FAM nftestsuite_src in $SRC_NS"
		SRC_NS=""
		SRC_FAM=""
	fi
}

# ping_probe <network> <destination> <source> <output file> <watch network>:
# send one ICMP echo request from the network's namespace and set
# PING_RESULT to
#   accept   an echo reply came back
#   reject   an ICMP "destination unreachable" came back (see icmp_errors)
#   timeout  nothing came back within PROBE_TIMEOUT seconds
# and PING_CMD to the command.  With a watch network (for expectSource), also
# sets PING_PEERS to the addresses the request arrived from there.  As for
# ncat, ping runs in the background and the script decides when the probe
# is over.  Returns 1, with PROBE_ERROR set, if the probe could not be run.
ping_probe() {
	_pp_ns="$1"
	_pp_dst="$2"
	_pp_src="$3"
	_pp_out="$4"
	_pp_watch="$5"
	PING_RESULT=""
	PING_PEERS=""
	PING_CMD=""
	if ! command -v "${PING%% *}" >/dev/null 2>&1; then
		PROBE_ERROR="ping command '${PING%% *}' not found (set 'ping' in testsuite.yaml)"
		return 1
	fi
	if [ -n "$_pp_watch" ] && ! watch_sources "$_pp_watch" "$_pp_dst"; then
		return 1
	fi
	# -n: numeric output, no DNS (see listener_loop); -c 1: a single echo
	# request; -W: how long ping waits for the reply.  These are understood by
	# busybox ping and iputils ping.
	set -- -n -c 1 -W "$PROBE_TIMEOUT"
	case "$_pp_dst" in
	*:*) set -- "$@" -6 ;;
	esac
	if [ -n "$_pp_src" ]; then
		set -- "$@" -I "$_pp_src"
	fi
	set -- "$@" "$_pp_dst"
	PING_CMD="$(ns_prefix "$_pp_ns")$PING $*"
	log DEBUG "+ $PING_CMD"
	_pp_before=$(icmp_errors "$_pp_ns" "$_pp_dst")
	if [ -z "$_pp_before" ]; then
		log WARNING "Cannot read the ICMP error count in $_pp_ns, so a rejected ping will be reported as timeout"
	fi
	# shellcheck disable=SC2086 # PING may include options
	ns_spawn "$_pp_ns" $PING "$@" </dev/null >"$_pp_out" 2>&1 &
	PROBE_PID=$!

	_pp_ticks=0
	while :; do
		if grep -q ' bytes from ' "$_pp_out"; then
			PING_RESULT=accept
			break
		fi
		if [ -n "$_pp_before" ] && [ "$(icmp_errors "$_pp_ns" "$_pp_dst")" != "$_pp_before" ]; then
			PING_RESULT=reject
			break
		fi
		if ! proc_running "$PROBE_PID" || [ "$_pp_ticks" -ge "$PROBE_TICKS" ]; then
			break
		fi
		sleep "$WAIT_STEP"
		_pp_ticks=$((_pp_ticks + 1))
	done
	stop_probe

	if [ -z "$PING_RESULT" ]; then
		# ping only writes its output out when it exits
		if grep -q ' bytes from ' "$_pp_out"; then
			PING_RESULT=accept
		elif [ -n "$_pp_before" ] && [ "$(icmp_errors "$_pp_ns" "$_pp_dst")" != "$_pp_before" ]; then
			PING_RESULT=reject
		elif grep -qiE 'unreachable|prohibited' "$_pp_out"; then
			# iputils ping reports the error itself
			PING_RESULT=reject
		elif grep -qiE 'invalid option|illegal option|unrecognized option|unknown option|usage|bad address|unknown host|are you root|socket:' "$_pp_out"; then
			log ERROR "Could not run probe $PROBE_NUM: ping failed"
			log ERROR "  command: $PING_CMD"
			log_file "ping: " "$_pp_out"
			clear_sources
			PROBE_ERROR="ping could not send the echo request of probe $PROBE_NUM"
			return 1
		else
			# Including "sendto: Operation not permitted", which is what a
			# DROP in the device's OUTPUT chain does to a ping from main
			PING_RESULT=timeout
		fi
	fi
	if [ -n "$_pp_watch" ]; then
		PING_PEERS=$(watched_sources)
		clear_sources
	fi
	return 0
}

# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------

PROBE_NUM=0
PROBE_PID=""
FEED_PID=""
PROBE_ERROR=""
PASSED=0
FAILED=0

# proc_running <pid>: is the process alive?  (A finished child the shell has
# not reaped yet is a zombie, which "kill -0" would still report as alive.)
proc_running() {
	[ -r "/proc/$1/stat" ] && ! grep -qE '^[0-9]+ \(.*\) Z' "/proc/$1/stat" 2>/dev/null
}

# stop_probe: stop the probe's ncat (or ping), and the process that feeds a
# UDP probe's input.
stop_probe() {
	for _sp_pid in $PROBE_PID $FEED_PID; do
		kill "$_sp_pid" 2>/dev/null
		wait "$_sp_pid" 2>/dev/null
	done
	PROBE_PID=""
	FEED_PID=""
}

# log_file <prefix> <file>: log every line of a file at ERROR level.
log_file() {
	while IFS= read -r _lf_line; do
		log ERROR "  $1$_lf_line"
	done <"$2"
}

# run_probe <index> <network> <protocol> <destination> <port> <expect> [options]
#
# Options: --source <address>, --expect-source <address>, --broadcast,
# --multicast <ttl>, --destination-network <network> (see the top of this
# file).  <port> is "-" for icmp, which pings (see ping_probe).
#
# ncat runs in the background and the script decides when the probe is over:
# as soon as the token reaches a listener, ncat exits by itself (refused,
# unreachable, connect timeout), or PROBE_TIMEOUT plus a little grace has
# passed.  A TCP probe sends the token and ends its input, after which ncat
# quits.  A UDP probe's input stays open until the deadline instead: ncat only
# notices an ICMP error (a reject) while it is still running, and it quits as
# soon as its input ends.
#
# Returns 0 if the probe passed, 1 if it failed, 2 on error (with the reason
# in PROBE_ERROR).
run_probe() {
	_rp_ns="$2"
	_rp_proto="$3"
	_rp_dst="$4"
	_rp_port="$5"
	_rp_expect="$6"
	_rp_token="nftestsuite-$TESTCASE-probe$1-$$"
	_rp_out="$WORKDIR/probe_$1.out"
	shift 6
	_rp_src=""
	_rp_esrc=""
	_rp_cast=unicast
	_rp_ttl=""
	_rp_watch=""
	while [ $# -gt 0 ]; do
		case "$1" in
		--source)
			_rp_src="$2"
			shift
			;;
		--destination-network)
			_rp_watch="$2"
			shift
			;;
		--expect-source)
			_rp_esrc="$2"
			shift
			;;
		--broadcast) _rp_cast=broadcast ;;
		--multicast)
			_rp_cast=multicast
			_rp_ttl="$2"
			shift
			;;
		*)
			PROBE_ERROR="probe $PROBE_NUM has an unknown option $1"
			return 2
			;;
		esac
		shift
	done
	_rp_kind=""
	if [ "$_rp_cast" != unicast ]; then
		_rp_kind="$_rp_cast "
	fi
	_rp_what="$_rp_proto/$_rp_port"
	if [ "$_rp_proto" = icmp ]; then
		_rp_what="icmp echo"
	fi
	_rp_desc="probe $PROBE_NUM: $_rp_ns${_rp_src:+ ($_rp_src)} -> $_rp_kind$_rp_dst $_rp_what"
	PROBE_ERROR=""

	# Make sure the listeners are still listening
	if [ "$LISTENER_COUNT" -gt 0 ] && ! wait_listeners; then
		log ERROR "Listeners stopped listening before $_rp_desc"
		PROBE_ERROR="a listener stopped listening"
		return 2
	fi
	if [ "$_rp_cast" = multicast ] && ! set_ttl "$_rp_ns" "$_rp_dst" "$_rp_proto" "$_rp_port" "$_rp_ttl"; then
		return 2
	fi

	_rp_connected=0
	if [ "$_rp_proto" = icmp ]; then
		if ! ping_probe "$_rp_ns" "$_rp_dst" "$_rp_src" "$_rp_out" "$_rp_watch"; then
			return 2
		fi
		_rp_result="$PING_RESULT"
		_rp_cmd="$PING_CMD"
	else
		# -n: no DNS (see start_listeners); -w: connect timeout.  ncat picks
		# the address family from the destination, and allows broadcasts by
		# itself (SO_BROADCAST).
		set -- -n -v -w "$PROBE_TIMEOUT"
		if [ "$_rp_proto" = udp ]; then
			set -- "$@" -u
		fi
		if [ -n "$_rp_src" ]; then
			set -- "$@" -s "$_rp_src"
		fi
		set -- "$@" "$_rp_dst" "$_rp_port"
		_rp_cmd="$(ns_prefix "$_rp_ns")$NC $*"
		log DEBUG "+ $_rp_cmd"
		if [ "$_rp_proto" = udp ]; then
			# The input is a FIFO, fed by a process of its own (so that its
			# PID is known and stop_probe can end it): the token, then nothing
			# until after the deadline.
			_rp_fifo="${_rp_out%.out}.in"
			if ! mkfifo "$_rp_fifo"; then
				PROBE_ERROR="could not create the FIFO $_rp_fifo for probe $PROBE_NUM"
				return 2
			fi
			# shellcheck disable=SC2086 # NC may include options
			ns_spawn "$_rp_ns" $NC "$@" <"$_rp_fifo" >"$_rp_out" 2>&1 &
			PROBE_PID=$!
			{
				echo "$_rp_token"
				exec sleep "$((PROBE_TIMEOUT + 1))"
			} >"$_rp_fifo" &
			FEED_PID=$!
		else
			# shellcheck disable=SC2086 # NC may include options
			echo "$_rp_token" | ns_spawn "$_rp_ns" $NC "$@" >"$_rp_out" 2>&1 &
			PROBE_PID=$!
		fi

		_rp_result=""
		_rp_ticks=0
		while :; do
			if token_received "$_rp_token"; then
				_rp_result=accept
				break
			fi
			if ! proc_running "$PROBE_PID" || [ "$_rp_ticks" -ge "$PROBE_TICKS" ]; then
				break
			fi
			sleep "$WAIT_STEP"
			_rp_ticks=$((_rp_ticks + 1))
		done
		stop_probe
		clear_ttl

		if [ -z "$_rp_result" ]; then
			# Problems with the probe itself, rather than with the firewall
			if grep -qiE 'invalid option|illegal option|unrecognized option|unknown option' "$_rp_out"; then
				log ERROR "Could not run $_rp_desc: ncat did not accept its options"
				log ERROR "  command: $_rp_cmd"
				log_file "ncat: " "$_rp_out"
				PROBE_ERROR="ncat did not accept the options of probe $PROBE_NUM"
				return 2
			fi
			# A source address ncat cannot bind to: it reports that, and then
			# "Connection refused" as well, which is not a reject
			if grep -qiE 'bind to .* failed|address not available|cannot assign requested address' "$_rp_out"; then
				log ERROR "Could not run $_rp_desc: ncat could not send from ${_rp_src:-the network's address}"
				log ERROR "  command: $_rp_cmd"
				log_file "ncat: " "$_rp_out"
				PROBE_ERROR="ncat could not use the source address of probe $PROBE_NUM"
				return 2
			fi
			if [ "$_rp_cast" = broadcast ] && grep -qiE 'network (is )?unreachable' "$_rp_out"; then
				log ERROR "Could not run $_rp_desc: there is no route for the broadcast in $_rp_ns"
				log ERROR "  command: $_rp_cmd"
				log_file "ncat: " "$_rp_out"
				log ERROR "  (255.255.255.255 is sent by the route it matches: give the network a default route, or the probe a source:)"
				PROBE_ERROR="ncat could not send the broadcast of probe $PROBE_NUM (no route)"
				return 2
			fi
			if [ "$_rp_cast" = broadcast ] && grep -qi 'permission denied' "$_rp_out"; then
				log ERROR "Could not run $_rp_desc: ncat was not allowed to send a broadcast"
				log ERROR "  command: $_rp_cmd"
				log_file "ncat: " "$_rp_out"
				log ERROR "  (ncat normally allows broadcasts itself: is '$NC' ncat?)"
				PROBE_ERROR="ncat could not send the broadcast of probe $PROBE_NUM"
				return 2
			fi
		fi

		# ncat: "Connected to ..." (for UDP that is only the local connect())
		if grep -qi 'connected to' "$_rp_out"; then
			_rp_connected=1
		fi
		if [ -n "$_rp_result" ]; then
			:
		elif grep -qiE 'refused|unreachable|no route|prohibited|permission denied' "$_rp_out"; then
			# ncat: "Connection refused." (TCP RST, ICMP port unreachable),
			# "Host is unreachable." (ICMP admin prohibited, host unreachable)
			# and "Permission denied." (ICMPv6 administratively prohibited,
			# e.g. ip6tables REJECT --reject-with icmp6-adm-prohibited)
			_rp_result=reject
		elif [ "$_rp_proto" = udp ] || [ "$_rp_connected" -eq 1 ]; then
			# The listener may still be writing out what it received
			_rp_tries=0
			while [ "$_rp_tries" -lt "$POLL_TRIES" ]; do
				sleep "$WAIT_STEP"
				if token_received "$_rp_token"; then
					_rp_result=accept
					break
				fi
				_rp_tries=$((_rp_tries + 1))
			done
		fi
		if [ -z "$_rp_result" ]; then
			if [ "$_rp_proto" = tcp ] && [ "$_rp_connected" -eq 1 ]; then
				_rp_result=accept-elsewhere
			else
				_rp_result=timeout
			fi
		fi
	fi

	_rp_want="$_rp_expect"
	_rp_got="$_rp_result"
	_rp_ok=0
	if [ "$_rp_result" = "$_rp_expect" ]; then
		_rp_ok=1
	fi
	_rp_unknown=0
	_rp_peers=""
	if [ "$_rp_result" = accept ] && [ "$_rp_proto" = icmp ]; then
		# Only known with --destination-network (expectSource)
		_rp_peers="$PING_PEERS"
		if [ -n "$_rp_watch" ] && [ -z "$_rp_peers" ]; then
			_rp_peers=unknown
		fi
	elif [ "$_rp_result" = accept ]; then
		# The recorder writes the sender with the token, but give it a moment
		_rp_tries=0
		while :; do
			_rp_peers=$(received_from "$_rp_token" | awk '!seen[$0]++')
			case "$_rp_peers" in
			*unknown*) ;;
			*) break ;;
			esac
			_rp_tries=$((_rp_tries + 1))
			if [ "$_rp_tries" -ge "$POLL_TRIES" ]; then
				break
			fi
			sleep "$WAIT_STEP"
		done
	fi
	if [ -n "$_rp_peers" ]; then
		log DEBUG "Probe $PROBE_NUM was received from: $(echo $_rp_peers)"
	fi
	if [ "$_rp_result" = accept ]; then
		if [ -n "$_rp_esrc" ] && [ "$_rp_expect" = accept ]; then
			_rp_want="accept from $_rp_esrc"
			_rp_from=""
			for _rp_peer in $_rp_peers; do
				if [ "$_rp_peer" = unknown ]; then
					_rp_unknown=1
					_rp_ok=0
					_rp_peer="an unknown address"
				elif [ "$_rp_peer" != "$_rp_esrc" ]; then
					_rp_ok=0
				fi
				_rp_from="${_rp_from:+$_rp_from, }$_rp_peer"
			done
			_rp_got="accept from $_rp_from"
		fi
	fi
	if [ -n "$_rp_esrc" ] && [ "$_rp_expect" != accept ]; then
		log DEBUG "Probe $PROBE_NUM: expectSource $_rp_esrc ignored, the probe expects $_rp_expect"
	fi

	if [ "$_rp_ok" -eq 1 ]; then
		log INFO "PASS $_rp_desc: expected $_rp_want, got $_rp_got"
		return 0
	fi
	log ERROR "FAIL $_rp_desc: expected $_rp_want, got $_rp_got"
	record_result failure "$_rp_desc: expected $_rp_want, got $_rp_got"
	if [ "$_rp_result" = accept-elsewhere ]; then
		log ERROR "  (the connection succeeded, but none of this test case's listeners received the probe)"
	fi
	if [ "$_rp_result" = reject ] && [ "$_rp_proto" = icmp ]; then
		log ERROR "  (an ICMP destination unreachable came back to $_rp_ns: the firewall or a router on the way refused the ping)"
	fi
	if [ "$_rp_unknown" -eq 1 ] && [ "$_rp_proto" = icmp ]; then
		log ERROR "  (an echo reply came back, but no echo request to $_rp_dst was seen arriving in $_rp_watch:"
		log ERROR "   something else on the way, e.g. the router itself, may have answered it)"
	elif [ "$_rp_unknown" -eq 1 ]; then
		log ERROR "  (the listener's ncat did not say where the probe came from: its recorder got no"
		log ERROR "   NCAT_REMOTE_ADDR.  Is '$NC' ncat?  The listener's ncat said:)"
		for _rp_lrec in $(grep -lF "|$_rp_token" "$WORKDIR"/listener_*.rec 2>/dev/null); do
			log_file "listener ncat: " "${_rp_lrec%.rec}.err"
		done
	fi
	if [ "$_rp_proto" = icmp ]; then
		log_file "ping: " "$_rp_out"
	else
		log_file "ncat: " "$_rp_out"
	fi
	return 1
}

# probe <network> <tcp|udp|icmp> <destination> <port> <accept|reject|timeout> [options]
probe() {
	PROBE_NUM=$((PROBE_NUM + 1))
	run_probe "$PROBE_NUM" "$@"
	case $? in
	0) PASSED=$((PASSED + 1)) ;;
	1)
		FAILED=$((FAILED + 1))
		if [ "${STOP_ON_FAILURE:-0}" = 1 ] && [ "$PROBE_NUM" -lt "$PROBE_COUNT" ]; then
			if [ "$((PROBE_NUM + 1))" -eq "$PROBE_COUNT" ]; then
				log ERROR "Stopping at the first failure (--stop-on-failure): probe $PROBE_COUNT was not run"
			else
				log ERROR "Stopping at the first failure (--stop-on-failure): probes $((PROBE_NUM + 1)) to $PROBE_COUNT were not run"
			fi
			exit 1
		fi
		;;
	*)
		if [ "$PROBE_NUM" -eq "$PROBE_COUNT" ]; then
			abort_testcase "${PROBE_ERROR:-probe $PROBE_NUM failed with an error}, so probe $PROBE_NUM was not run"
		fi
		abort_testcase "${PROBE_ERROR:-probe $PROBE_NUM failed with an error}, so probes $PROBE_NUM to $PROBE_COUNT were not run"
		;;
	esac
}

# ---------------------------------------------------------------------------
# Test case start and finish
# ---------------------------------------------------------------------------

# record_result <kind> <text...>: append a line to RESULTS_FILE (if set).
record_result() {
	if [ -n "${RESULTS_FILE:-}" ]; then
		_rr_kind="$1"
		shift
		printf '%s|%s|%s\n' "$_rr_kind" "$TESTCASE" "$*" >>"$RESULTS_FILE"
	fi
}

# abort_testcase <reason>: the test case failed with an error before all of
# its probes could run.
abort_testcase() {
	log ERROR "Test case FAILED: $1"
	record_result error "$1"
	exit 2
}

# Runs on exit, however the test case ends.
cleanup() {
	trap '' INT TERM HUP PIPE
	stop_probe
	clear_ttl
	clear_sources
	stop_listeners
	leave_groups
	if [ -n "$WORKDIR" ]; then
		rm -rf "$WORKDIR"
	fi
	record_result result "$PASSED|$FAILED"
}

# check_ncat: abort unless NC is ncat (from Nmap), which the listeners and
# probes rely on (-k, --sh-exec, and its messages).
check_ncat() {
	if ! command -v "${NC%% *}" >/dev/null 2>&1; then
		abort_testcase "ncat command '${NC%% *}' not found (install the ncat package in a hook, or set 'netcat' in testsuite.yaml)"
	fi
	# shellcheck disable=SC2086 # NC may include options
	_cn_version=$($NC --version 2>&1 | head -n 1)
	case "$_cn_version" in
	Ncat:*) log DEBUG "Using $_cn_version" ;;
	*)
		log ERROR "'$NC --version' said: $_cn_version"
		abort_testcase "'$NC' is not ncat: nftestsuite's listeners and probes need ncat (from Nmap, the ncat package)"
		;;
	esac
}

testcase_start() {
	# Report results however the test case ends from here on
	trap cleanup EXIT
	trap 'abort_testcase "interrupted"' INT TERM HUP
	trap 'exit 2' PIPE

	# Sub-second sleeps if busybox supports them, otherwise whole seconds
	if sleep 0.1 2>/dev/null; then
		WAIT_STEP=0.1
		WAIT_TRIES=50
		POLL_TRIES=5
		PROBE_TICKS=$((PROBE_TIMEOUT * 10 + 5))
	else
		WAIT_STEP=1
		WAIT_TRIES=5
		POLL_TRIES=1
		PROBE_TICKS=$((PROBE_TIMEOUT + 1))
	fi

	check_ncat

	# nftestsuite --cleanup finds leftovers by this prefix (TESTCASE_WORKDIR_PREFIX in scriptgen.py)
	WORKDIR=$(mktemp -d /tmp/nftestsuite-tc.XXXXXX) || abort_testcase "could not create a temporary directory"

	log INFO "Starting test case: $LISTENER_COUNT listener(s), $PROBE_COUNT probe(s)"
	start_listeners
	if [ "$LISTENER_COUNT" -gt 0 ] && ! wait_listeners; then
		abort_testcase "not all listeners could be started, so no probes were run"
	fi
}

testcase_finish() {
	if [ "$FAILED" -eq 0 ]; then
		log INFO "Test case PASSED: all $PASSED probe(s) behaved as expected"
		exit 0
	fi
	log ERROR "Test case FAILED: $FAILED of $PROBE_COUNT probe(s) did not behave as expected"
	exit 1
}

