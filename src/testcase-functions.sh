# nftestsuite test case functions.
#
# Sourced by every generated test case script, which sets TESTCASE, NC,
# PROBE_TIMEOUT and PROBE_COUNT, sources this file and then calls:
#
#   listener <namespace> <tcp|udp> <port> [<host>]     (zero or more)
#   testcase_start
#   probe <namespace> <tcp|udp> <destination> <port> <accept|reject|timeout> [<source>]
#                                                      (one or more)
#   testcase_finish
#
# A test case:
# 1. starts every listener inside its network namespace.  A listener is a loop
#    that restarts netcat after each connection and appends whatever it
#    receives to a file;
# 2. waits until every listener is listening;
# 3. runs each probe: netcat sends a unique token from the probe's namespace
#    and the result is classified as
#      accept   the token reached one of this test case's listeners
#      reject   netcat reported the connection refused / unreachable
#      timeout  anything else (no answer within PROBE_TIMEOUT seconds)
#    A TCP connection that succeeds without the token reaching a listener
#    (e.g. something else on the path answered) is reported as
#    "accept-elsewhere", which never matches an expectation;
# 4. stops every listener on exit, whether it passed, failed or was
#    interrupted.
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
# This file is also run directly (sh testcase-functions.sh --listener ...)
# inside a namespace to run one listener.
#
# Written for POSIX sh / busybox ash (OpenWRT): no arrays, no [[ ]], no
# 'local'.  Function-internal variables are prefixed with '_' plus a short
# function tag so nested calls don't clobber each other.

log() {
	_log_level="$1"
	shift
	printf '[%s] [ %s ] [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$_log_level" "$TESTCASE" "$*"
}

# ---------------------------------------------------------------------------
# Listeners
# ---------------------------------------------------------------------------

LISTENER_COUNT=0
LISTENER_PIDS=""
WORKDIR=""

# listener <namespace> <tcp|udp> <port> [<host>]: declare a listener.
listener() {
	LISTENER_COUNT=$((LISTENER_COUNT + 1))
	eval "LISTENER_${LISTENER_COUNT}_NS=\$1 LISTENER_${LISTENER_COUNT}_PROTO=\$2" \
		"LISTENER_${LISTENER_COUNT}_PORT=\$3 LISTENER_${LISTENER_COUNT}_HOST=\${4:-}"
}

# listener_get <index>: load listener <index> into _l_ns, _l_proto, _l_port,
# _l_host, _l_porthex (port as in /proc/net) and _l_state (the /proc/net
# socket state of an idle listening socket).
listener_get() {
	eval "_l_ns=\$LISTENER_$1_NS _l_proto=\$LISTENER_$1_PROTO _l_port=\$LISTENER_$1_PORT _l_host=\$LISTENER_$1_HOST"
	_l_porthex=$(printf '%04X' "$_l_port")
	if [ "$_l_proto" = udp ]; then
		_l_state=07
	else
		_l_state=0A
	fi
	_l_desc="$_l_proto/$_l_port in $_l_ns${_l_host:+ on $_l_host}"
}

# listener_loop <netcat> <protocol> <port> <host> <output file> <pid file>
#
# Runs inside the listener's namespace.  Restarts netcat after every
# connection, since a plain netcat listener exits after one, and appends
# everything received to the output file.
listener_loop() {
	_ll_nc="$1"
	_ll_proto="$2"
	_ll_port="$3"
	_ll_host="$4"
	_ll_out="$5"
	_ll_pidfile="$6"
	_ll_child=""
	trap 'if [ -n "$_ll_child" ]; then kill "$_ll_child" 2>/dev/null; fi; exit 0' TERM INT HUP
	# -n: numeric addresses only.  Without it netcat may try DNS, which
	# hangs inside the namespace (the device's resolver is unreachable there;
	# musl waits 5 seconds per lookup).
	set -- -n -l -p "$_ll_port"
	if [ "$_ll_proto" = udp ]; then
		set -- -u "$@"
	fi
	if [ -n "$_ll_host" ]; then
		set -- "$@" -s "$_ll_host"
	fi
	echo "$_ll_nc $*" >"${_ll_pidfile%.pid}.cmd"
	while :; do
		$_ll_nc "$@" </dev/null >>"$_ll_out" 2>>"$_ll_out.err" &
		_ll_child=$!
		echo "$_ll_child" >"$_ll_pidfile"
		wait "$_ll_child"
		_ll_rc=$?
		_ll_child=""
		# Back off if netcat fails straight away (e.g. the port is in use)
		if [ "$_ll_rc" -ne 0 ]; then
			sleep 1
		fi
	done
}

start_listeners() {
	_sl_i=1
	while [ "$_sl_i" -le "$LISTENER_COUNT" ]; do
		listener_get "$_sl_i"
		log INFO "Starting listener $_sl_i: $_l_desc"
		ip netns exec "$_l_ns" sh "$TESTCASE_LIB" --listener "$NC" "$_l_proto" "$_l_port" "$_l_host" \
			"$WORKDIR/listener_$_sl_i.out" "$WORKDIR/listener_$_sl_i.pid" \
			2>>"$WORKDIR/listener_$_sl_i.out.err" &
		LISTENER_PIDS="$LISTENER_PIDS $!"
		_sl_i=$((_sl_i + 1))
	done
}

# listener_ready <namespace> <protocol> <port in hex> <socket state>
listener_ready() {
	ip netns exec "$1" cat "/proc/net/$2" "/proc/net/${2}6" 2>/dev/null |
		grep -qE "^ *[0-9]+: [0-9A-F]+:$3 [0-9A-F]+:[0-9A-F]+ $4 "
}

# udp_listener_locked <namespace> <port in hex>: is a UDP socket on the port
# connected to a peer?  Some netcats (e.g. OpenBSD) lock a UDP listener onto
# the first sender, after which it ignores everyone else.
udp_listener_locked() {
	ip netns exec "$1" cat /proc/net/udp /proc/net/udp6 2>/dev/null |
		grep -qE "^ *[0-9]+: [0-9A-F]+:$2 [0-9A-F]+:[0-9A-F]+ 01 "
}

# restart_listener <index>: kill the listener's current netcat; its loop
# starts a fresh one.
restart_listener() {
	if [ -f "$WORKDIR/listener_$1.pid" ]; then
		log DEBUG "Restarting listener $1"
		kill "$(cat "$WORKDIR/listener_$1.pid")" 2>/dev/null
	fi
}

# listener_diagnostics <index>: explain why listener <index> (already loaded
# with listener_get) is not listening.
listener_diagnostics() {
	_ld_file="$WORKDIR/listener_$1"
	if [ -f "$_ld_file.cmd" ]; then
		log ERROR "  command: ip netns exec $_l_ns $(cat "$_ld_file.cmd")"
	fi
	_ld_pid=$(cat "$_ld_file.pid" 2>/dev/null)
	if [ -n "$_ld_pid" ] && kill -0 "$_ld_pid" 2>/dev/null; then
		log ERROR "  netcat is running (pid $_ld_pid) but has no $_l_proto socket listening on port $_l_port; check that this netcat supports these options"
	else
		log ERROR "  netcat is not running: it exited straight away"
	fi
	if [ -s "$_ld_file.out.err" ]; then
		# The loop retries every second, so collapse the repeated errors
		uniq "$_ld_file.out.err" | while IFS= read -r _ld_line; do
			log ERROR "  netcat: $_ld_line"
		done
	else
		log ERROR "  netcat printed no error message"
	fi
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
			if ! listener_ready "$_l_ns" "$_l_proto" "$_l_porthex" "$_l_state"; then
				_wl_ready=0
				if [ "$_l_proto" = udp ] && udp_listener_locked "$_l_ns" "$_l_porthex"; then
					restart_listener "$_wl_i"
				fi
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
		if ! listener_ready "$_l_ns" "$_l_proto" "$_l_porthex" "$_l_state"; then
			log ERROR "Listener $_wl_i ($_l_desc) is not listening"
			listener_diagnostics "$_wl_i"
		fi
		_wl_i=$((_wl_i + 1))
	done
	return 1
}

stop_listeners() {
	if [ -z "$LISTENER_PIDS" ]; then
		return 0
	fi
	log INFO "Stopping $LISTENER_COUNT listener(s)"
	for _st_pid in $LISTENER_PIDS; do
		kill -TERM "$_st_pid" 2>/dev/null
	done
	# Give the loops a moment to stop their netcat, then force it
	_st_tries=0
	while [ "$_st_tries" -lt "$WAIT_TRIES" ]; do
		_st_alive=0
		for _st_pid in $LISTENER_PIDS; do
			if kill -0 "$_st_pid" 2>/dev/null; then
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
		if kill -0 "$_st_pid" 2>/dev/null; then
			log WARNING "Listener process $_st_pid did not stop, killing it"
			kill -KILL "$_st_pid" 2>/dev/null
		fi
	done
	for _st_pidfile in "$WORKDIR"/listener_*.pid; do
		if [ -f "$_st_pidfile" ]; then
			kill -KILL "$(cat "$_st_pidfile")" 2>/dev/null
		fi
	done
	wait 2>/dev/null
	LISTENER_PIDS=""
}

# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------

PROBE_NUM=0
PROBE_PID=""
PASSED=0
FAILED=0

# token_received <token>: did any listener receive the token?
token_received() {
	cat "$WORKDIR"/listener_*.out 2>/dev/null | grep -qF "$1"
}

# proc_running <pid>: is the process alive?  (A finished child the shell has
# not reaped yet is a zombie, which "kill -0" would still report as alive.)
proc_running() {
	[ -r "/proc/$1/stat" ] && ! grep -qE '^[0-9]+ \(.*\) Z' "/proc/$1/stat" 2>/dev/null
}

stop_probe() {
	if [ -n "$PROBE_PID" ]; then
		kill "$PROBE_PID" 2>/dev/null
		wait "$PROBE_PID" 2>/dev/null
		PROBE_PID=""
	fi
}

# run_probe <index> <namespace> <protocol> <destination> <port> <expect> [<source>]
#
# netcat runs in the background and the script decides when the probe is
# over, because netcat variants disagree on when to quit (some keep an idle
# connection open forever after stdin EOF, ignoring -w).  The probe ends as
# soon as the token reaches a listener, netcat exits by itself (refused,
# connect timeout), or PROBE_TIMEOUT plus a little grace has passed.
#
# Returns 0 if the probe passed, 1 if it failed, 2 on error.
run_probe() {
	_rp_ns="$2"
	_rp_proto="$3"
	_rp_dst="$4"
	_rp_port="$5"
	_rp_expect="$6"
	_rp_src="${7:-}"
	_rp_desc="probe $1: $_rp_ns${_rp_src:+ ($_rp_src)} -> $_rp_dst $_rp_proto/$_rp_port"
	_rp_token="nftestsuite-$TESTCASE-probe$1-$$"
	_rp_out="$WORKDIR/probe_$1.out"
	# Listeners restart after each connection; make sure they are back
	if [ "$LISTENER_COUNT" -gt 0 ] && ! wait_listeners; then
		log ERROR "Listeners stopped listening before $_rp_desc"
		return 2
	fi
	set -- -n -v -w "$PROBE_TIMEOUT"
	if [ "$_rp_proto" = udp ]; then
		set -- "$@" -u
	fi
	if [ -n "$_rp_src" ]; then
		set -- "$@" -s "$_rp_src"
	fi
	set -- "$@" "$_rp_dst" "$_rp_port"
	log DEBUG "+ ip netns exec $_rp_ns $NC $*"
	echo "$_rp_token" | ip netns exec "$_rp_ns" $NC "$@" >"$_rp_out" 2>&1 &
	PROBE_PID=$!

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

	_rp_connected=0
	if grep -qiE 'succeeded|connected to|[[:space:]]open$' "$_rp_out"; then
		_rp_connected=1
	fi
	if [ -n "$_rp_result" ]; then
		:
	elif grep -qiE 'refused|unreachable|no route|prohibited' "$_rp_out"; then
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

	if [ "$_rp_result" = "$_rp_expect" ]; then
		log INFO "PASS $_rp_desc: expected $_rp_expect, got $_rp_result"
		return 0
	fi
	log ERROR "FAIL $_rp_desc: expected $_rp_expect, got $_rp_result"
	record_result failure "$_rp_desc: expected $_rp_expect, got $_rp_result"
	if [ "$_rp_result" = accept-elsewhere ]; then
		log ERROR "  (the connection succeeded, but none of this test case's listeners received the probe)"
	fi
	while IFS= read -r _rp_line; do
		log ERROR "  netcat: $_rp_line"
	done <"$_rp_out"
	return 1
}

# probe <namespace> <tcp|udp> <destination> <port> <accept|reject|timeout> [<source>]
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
	*) abort_testcase "a listener stopped listening, so probes $PROBE_NUM to $PROBE_COUNT were not run" ;;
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
	stop_listeners
	if [ -n "$WORKDIR" ]; then
		rm -rf "$WORKDIR"
	fi
	record_result result "$PASSED|$FAILED"
}

testcase_start() {
	# Sub-second sleeps if busybox supports them, otherwise whole seconds
	# Report results however the test case ends from here on
	trap cleanup EXIT
	trap 'abort_testcase "interrupted"' INT TERM HUP
	trap 'exit 2' PIPE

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

	if ! command -v "${NC%% *}" >/dev/null 2>&1; then
		abort_testcase "netcat command '${NC%% *}' not found (set 'netcat' in testsuite.yaml, or install it in a hook)"
	fi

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

# ---------------------------------------------------------------------------
# Listener mode: sh testcase-functions.sh --listener <listener_loop args>
# ---------------------------------------------------------------------------

if [ "${1:-}" = "--listener" ]; then
	shift
	listener_loop "$@"
	exit 0
fi
