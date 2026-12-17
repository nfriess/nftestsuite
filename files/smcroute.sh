#!/bin/sh
#
# Start or stop the multicast routing daemon for the multicast test cases
# (conf/testcases/20-multicast.yaml).
#
#   sh /tmp/smcroute.sh start   - beforeTestSuite hook (needs the test networks)
#   sh /tmp/smcroute.sh stop    - afterTestSuite hook
#
# The kernel forwards multicast only along routes that a multicast routing
# daemon has installed, and only while that daemon runs.  This runs a private
# smcrouted instance (its own identity, so its own PID file, IPC socket and
# syslog name) with the routes in /tmp/nftestsuite-smcroute.conf
# (files/smcroute.conf).  -N enables multicast routing only on the
# interfaces that file lists.
#
# Only one multicast routing daemon can use the kernel's multicast routing
# table at a time, so smcroute's own service (or igmpproxy, ...) must not be
# running; see the beforeNetworkSetup hooks in conf/testsuite.yaml.

IDENT=nftestsuite-smcroute
CONF=/tmp/nftestsuite-smcroute.conf
PIDFILE=/var/run/$IDENT.pid

case "$1" in
start)
	# An instance left over from an earlier run (e.g. with --prevent-cleanup)
	# would hold the multicast routing table, so stop it first.
	if smcroutectl -i "$IDENT" kill >/dev/null 2>&1; then
		echo "Stopped an smcrouted ($IDENT) left over from an earlier run"
		sleep 1
	fi
	rm -f "$PIDFILE"

	smcrouted -N -i "$IDENT" -f "$CONF" || exit 1

	# smcrouted detaches before it sets up multicast routing, so its exit
	# code says nothing about that.  It writes its PID file once the
	# routing table is set up and the configuration is read.
	i=0
	while [ ! -e "$PIDFILE" ]; do
		i=$((i + 1))
		if [ "$i" -gt 10 ]; then
			echo "smcrouted did not start; its latest log messages:"
			logread 2>/dev/null | grep "$IDENT" | tail -n 10
			exit 1
		fi
		sleep 1
	done
	echo "smcrouted ($IDENT) is running; multicast routes:"
	# -p: plain output.  Without it smcroutectl queries the terminal size with
	# escape sequences, which nftestsuite would pass on to the user's terminal.
	smcroutectl -p -i "$IDENT" show routes
	;;
stop)
	# smcrouted removes its routes when it exits.  Nothing to stop (e.g. a
	# run that failed before beforeTestSuite, or a second --cleanup) is fine.
	if err=$(smcroutectl -i "$IDENT" kill 2>&1); then
		echo "Stopped smcrouted ($IDENT)"
		exit 0
	fi
	if ps w | grep -v grep | grep -q -- "smcrouted .*-i $IDENT "; then
		echo "Could not stop smcrouted ($IDENT): $err"
		exit 1
	fi
	echo "smcrouted ($IDENT) is not running"
	rm -f "$PIDFILE"
	;;
*)
	echo "Usage: $0 start|stop" >&2
	exit 2
	;;
esac
