#!/bin/bash
# vm-chronycheck.sh - exercise the installed chronyd and chronyc on the test VM, for the packaging rehearsal
#
# 20261207 - Created by Claude (claude.ai, Anthropic) - scottfk
#
# Usage (as root on the VM): vm-chronycheck.sh OUTFILE
#
# Runs the same steps whichever build of net-misc/chrony is installed (C 4.9 or
# chrony-rs), with hydra's configuration (/etc/chrony/chrony.conf with four
# pool servers, rtcsync, and ARGS=" -u ntp -F 2" in /etc/conf.d/chronyd): the
# installed files, the service started through OpenRC, its user, capabilities
# and seccomp filter, synchronization with the pool, chronyc as root over the
# socket and as the test user alice over UDP, the files and the log messages
# it leaves, and the stop. What depends on the network or the time (offsets,
# addresses, counts) is reduced to its shape, so two runs can be diffed.

set -u
out=$1
# metalog's: "Dec 07 21:50:31 [chronyd] message".
log=/var/log/everything/current

# Numbers, addresses and pool names vary from run to run.
shape() {
	sed -E \
		-e 's/[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}/ADDR/g' \
		-e 's/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ADDR/g' \
		-e 's/[A-Za-z0-9.-]+\.(pool\.ntp\.org|ntp\.org|[a-z]+\.(com|net|org|de|nl|uk|ca|us|io))/NAME/g' \
		-e 's/[0-9]+(\.[0-9]+)?/N/g' \
		-e 's/ +/ /g'
}

{
	echo "== version"
	chronyd -v
	chronyc -v
	echo "== installed files"
	qlist net-misc/chrony | grep -v '/usr/share/doc/' | sort | while read -r f; do
		stat -c '%A %U:%G %n' "$f"
	done
	echo "== configuration as chronyd reads it"
	chronyd -p -f /etc/chrony/chrony.conf
	echo "== conf.d"
	grep -v '^#' /etc/conf.d/chronyd | grep -v '^$'

	rc-service chronyd stop >/dev/null 2>&1
	rm -f /var/lib/chrony/drift
	mark=$(wc -l <$log)

	echo "== start"
	rc-service chronyd start 2>&1 | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | shape
	echo "exit ${PIPESTATUS[0]}"
	pid=$(cat /run/chrony/chronyd.pid)
	echo "== process"
	ps -o user=,group=,args= -p "$pid"
	grep -E '^(Uid|Gid|Groups|Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs|Seccomp|Seccomp_filters):' /proc/"$pid"/status
	echo "== sockets"
	ss -lnpuxH 2>/dev/null | grep "pid=$pid," | awk '{print $1, $5}' | shape | sort -u
	echo "== run directory"
	stat -c '%A %U:%G %n' /run/chrony /run/chrony/*
	echo "== waitsync"
	chronyc waitsync 60 0.5 >/dev/null
	echo "exit $?"
	echo "== tracking"
	chronyc tracking | sed -E 's/ *:.*//'
	chronyc tracking | grep -E '^(Stratum|Leap status)' | shape
	echo "== sources"
	chronyc sources | head -2
	chronyc -c sources | awk -F, '{print $1}' | sort | uniq -c | shape
	chronyc -c sources | awk -F, '$2 == "*" {n++} END {print "selected", n + 0}'
	echo "== activity"
	chronyc activity | shape
	echo "== root commands over the socket"
	for c in "burst 1/2" makestep dump "cyclelogs" "rtcdata" "writertc" "serverstats" \
		"ntpdata ADDR-OF-SELECTED" "clients" "authdata" "selectdata" "smoothing" \
		"refresh" "rekey" "reselect" "onoffline" "local stratum 10" "local off" \
		"maxdelay 1.2.3.4 1" "deny 192.0.2.1" "allow 192.0.2.1"; do
		if [[ $c == ntpdata* ]]; then
			c="ntpdata $(chronyc -c -n sources | awk -F, '$2 == "*" {print $3}')"
		fi
		echo "-- $c" | shape
		chronyc -n -m "$c" 2>&1 | sed -E 's/ *:.*//' | shape | head -40
		echo "exit ${PIPESTATUS[0]}"
	done
	echo "== alice over UDP"
	for c in tracking makestep "sources" "serverstats"; do
		echo "-- $c"
		su alice -s /bin/sh -c "chronyc $c" 2>&1 | sed -E 's/ *:.*//' | shape | head -2
		echo "exit ${PIPESTATUS[0]}"
	done
	echo "== alice over the socket"
	su alice -s /bin/sh -c "chronyc -h /run/chrony/chronyd.sock tracking" 2>&1 | head -3
	echo "== restart"
	rc-service chronyd restart 2>&1 | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | shape
	echo "exit ${PIPESTATUS[0]}"
	chronyc waitsync 60 0.5 >/dev/null
	echo "waitsync exit $?"
	echo "== stop"
	rc-service chronyd stop 2>&1 | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | shape
	echo "exit ${PIPESTATUS[0]}"
	sleep 1
	pgrep -x chronyd || echo "no chronyd"
	echo "== files after"
	stat -c '%A %U:%G %n' /run/chrony /run/chrony/* /var/lib/chrony /var/lib/chrony/* /var/log/chrony 2>&1 | shape
	echo "== log"
	sleep 1
	tail -n +"$((mark + 1))" $log | sed -n 's/^.*\[chronyd\] //p' | shape | uniq
} >"$out" 2>&1
