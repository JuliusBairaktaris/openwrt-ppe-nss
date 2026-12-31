#!/bin/sh
# lane-test.sh <rounds> "<us> <us> ..." <port>:<address>...
#
# How long do the resets of a UNIPHY lane have to be? Starts the lane again the way a boot does, once per round and
# length, and pings one device behind every port. A port that does not answer for 10 s is deaf. Needs the test image
# (debugfs file uniphy/<lane>/run). All ports of the lane lose their link in every round: log in over another port or
# Wi-Fi, or start it with "lane-test.sh ... </dev/null >/tmp/lane.out 2>&1 &" and read /tmp/lane.log later.
#
# LANE=7a00000.ethernet-pcs picks the lane (default: the first one that runs), STEPS=7 the steps (1 lane, 2 SerDes
# reset of a QCA8072/QCA8075, 4 link up). What trains on the lane has to start after it: a QCA8072/QCA8075 is reset by
# step 2. For anything else give the command that starts it in AFTER, for example
# AFTER="ip link set wan down; ip link set wan up" for a QCA8081.
D=/sys/kernel/debug/uniphy
O=${OUT:-/tmp/lane.log}
[ $# -ge 3 ] || { sed -n 2,13p "$0" >&2; exit 2; }
[ -d $D ] || { echo "no $D: this is not the test image" >&2; exit 1; }
n=$1 widths=$2
shift 2

if [ -z "$LANE" ]; then
	for f in "$D"/*/run; do
		grep -q 'mode none' "$f" || { LANE=${f%/run}; LANE=${LANE##*/}; break; }
	done
fi
run=$D/$LANE/run
default=$(sed -n 's/.*reset_us \([0-9]*\).*/\1/p' "$run")

# wait up to 10 s for an answer from every device; prints the ports without one
deaf() {
	pids=
	for x in "$@"; do
		(i=0; while [ $i -lt 10 ]; do ping -c 1 -W 1 "${x#*:}" >/dev/null 2>&1 && exit 0; i=$((i + 1)); done; exit 1) &
		pids="$pids $!:${x%%:*}"
	done
	bad=
	for p in $pids; do wait "${p%%:*}" || bad="$bad ${p#*:}"; done
	echo "$bad"
}

start_lane() {
	echo "$1 ${STEPS:-7}" > "$run"
	[ -z "$AFTER" ] || eval "$AFTER"
}

{
	echo "# $(cat /tmp/sysinfo/board_name) $(uname -r) lane $LANE rounds $n lengths $widths ports $*"
	echo "# at boot: $(cat "$run")"
} > "$O"
b=$(deaf "$@")
[ -z "$b" ] || { echo "no answer before the test:$b" | tee -a "$O" >&2; exit 1; }

r=0
while [ $r -lt "$n" ]; do
	r=$((r + 1))
	for w in $widths; do
		start_lane "$w"
		b=$(deaf "$@")
		echo "$r $w deaf:${b:- none} $(cat "$run")" >> "$O"
		[ -z "$b" ] && continue
		k=0
		while [ -n "$b" ] && [ $k -lt 5 ]; do
			k=$((k + 1))
			start_lane "$default"
			b=$(deaf "$@")
		done
		echo "# $r $w healed after $k more starts${b:+, still deaf:$b}" >> "$O"
	done
done

awk '
/^#/ { next }
{
	w = $2; rounds[w]++
	if ($3 != "deaf:" || $4 != "none") bad[w]++
	for (i = 1; i <= NF; i++) if ($i == "calib_us") {
		for (j = 1; j <= 2; j++) {
			v = $(i + j) + 0; k = w " " j
			if (!(k in min) || v < min[k]) min[k] = v
			if (v > max[k]) max[k] = v
		}
	}
	if ($0 !~ / ret 0 /) fail[w]++
}
END {
	for (w in rounds)
		printf "RESULT %6d us: %d rounds, %d with a deaf port, %d without calibration, PLL %d-%d us, soft reset %d-%d us\n",
			w, rounds[w], bad[w], fail[w], min[w " 1"], max[w " 1"], min[w " 2"], max[w " 2"]
}' "$O" | sort -k 2n | tee -a "$O"
