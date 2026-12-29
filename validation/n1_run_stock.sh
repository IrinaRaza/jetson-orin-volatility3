#!/bin/bash
# N1: run the ranked stock Volatility 3 Linux plugins on the six validation images, strictly serial.
#
# Usage (from anywhere; runs detached-safe, appends to work/n1n2/runs.txt):
#   validation/n1_run_stock.sh [IMAGE ...]          # default: D-1 B-1 A-1 D-2 B-2 A-2
# Environment:
#   E04   the page-attribution study directory (required; holds evidence/formal/<RUN>/)
#   ONLY  space-separated run names from the PLUGINS table to run (default: all)
#   TMO   per-run timeout in seconds (default 1800)
#   HEAVY, VOL  the lock/cap wrapper and the Volatility 3 2.28.2 entry point (defaults under ~/.cache)
#
# Every run goes through the host-wide heavy.sh (flock + 6 GiB cap). Outputs go to
# work/n1n2/<IMAGE>/<name>/{stdout.csv,stderr.txt,time.txt}; they can hold command lines and other
# user data and stay in the git-ignored, mode-0700 work/n1n2/. A run whose stdout.csv and
# time.txt already exist is skipped (re-run by moving the directory aside, never by deleting).
set -u
REPO=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
E04=${E04:?set E04 to the page-attribution study directory}
OUT=$REPO/work/n1n2
HEAVY=${HEAVY:-$HOME/.cache/v2-images/heavy.sh}
VOL=${VOL:-$HOME/.cache/pubvenv/bin/vol}
TMO=${TMO:-1800}
export TMPDIR=${TMPDIR:-$HOME/.cache} PYTHONDONTWRITEBYTECODE=1
umask 077
mkdir -p "$OUT"; chmod 700 "$OUT"

declare -A TPID=([D-1]=7593 [B-1]=7496 [A-1]=7477 [D-2]=7450 [B-2]=7494 [A-2]=7447)

# name|plugin|extra args (@TPID@ = target pid). Order: N2 inputs first, timeliner last.
PLUGINS='pslist|linux.pslist.PsList|
pstree|linux.pstree.PsTree|
psaux|linux.psaux.PsAux|
maps|linux.proc.Maps|
psscan|linux.psscan.PsScan|
pidhashtable|linux.pidhashtable.PIDHashTable|
lsmod|linux.lsmod.Lsmod|
check_modules|linux.malware.check_modules.Check_modules|
hidden_modules|linux.malware.hidden_modules.Hidden_modules|
modxview|linux.malware.modxview.Modxview|
check_syscall|linux.malware.check_syscall.Check_syscall|
sockstat|linux.sockstat.Sockstat|
malfind|linux.malware.malfind.Malfind|
bash|linux.bash.Bash|
lsof|linux.lsof.Lsof|
elfs|linux.elfs.Elfs|
library_list|linux.library_list.LibraryList|
kmsg|linux.kmsg.Kmsg|
ebpf|linux.ebpf.EBPF|
ftrace|linux.tracing.ftrace.CheckFtrace|
tracepoints|linux.tracing.tracepoints.CheckTracepoints|
ip_addr|linux.ip.Addr|
ip_link|linux.ip.Link|
envars|linux.envars.Envars|
pagecache_files|linux.pagecache.Files|
mountinfo|linux.mountinfo.MountInfo|
netfilter|linux.malware.netfilter.Netfilter|
check_afinfo|linux.malware.check_afinfo.Check_afinfo|
process_spoofing|linux.malware.process_spoofing.ProcessSpoofing|
vmaregexscan|linux.vmaregexscan.VmaRegExScan|--pid @TPID@ --pattern \x7fELF
boottime|linux.boottime.Boottime|
timeliner|timeliner.Timeliner|'

image_path() {  # dev images in place; hold-out images through their RELOCATED pointer
  local run=$1 p="$E04/evidence/formal/$1/T2/$1-T2.lime"
  if [ -f "$p" ]; then echo "$p"; return 0; fi
  if [ -f "$p.RELOCATED.json" ]; then
    python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["dest"])' "$p.RELOCATED.json"; return 0
  fi
  return 1
}

log() { printf '%s\n' "$*" >> "$OUT/runs.txt"; }

images=("$@"); [ ${#images[@]} -eq 0 ] && images=(D-1 B-1 A-1 D-2 B-2 A-2)
log "# batch start $(date -u +%FT%TZ) pid=$$ images=${images[*]} only=${ONLY:-all} tmo=${TMO}s"
for run in "${images[@]}"; do
  img=$(image_path "$run") || { log "$run - image-missing"; continue; }
  [ -f "$img" ] || { log "$run - image-missing"; continue; }
  mkdir -p "$OUT/$run/cache"
  while IFS='|' read -r name plugin args; do
    [ -z "$name" ] && continue
    if [ -n "${ONLY:-}" ] && [[ " $ONLY " != *" $name "* ]]; then continue; fi
    d=$OUT/$run/$name
    if [ -s "$d/time.txt" ] && [ -e "$d/stdout.csv" ]; then log "$run $name skipped-existing"; continue; fi
    mkdir -p "$d"
    args=${args//@TPID@/${TPID[$run]}}
    q0=$(date +%s)
    # shellcheck disable=SC2086
    ( cd "$REPO" && "$HEAVY" /usr/bin/time -v -o "$d/time.txt" \
        timeout -k 60 "$TMO" "$VOL" -q -r csv -s symbols --plugin-dirs plugins \
        --cache-path "$OUT/$run/cache" -o "$d" -f "$img" $plugin $args ) \
        > "$d/stdout.csv" 2> "$d/stderr.txt" < /dev/null
    rc=$?
    wall=$(awk -F': ' '/Elapsed \(wall clock\)/ {print $2}' "$d/time.txt" 2>/dev/null)
    rss=$(awk -F': ' '/Maximum resident set size/ {print $2}' "$d/time.txt" 2>/dev/null)
    log "$run $name rc=$rc wall=${wall:-?} maxrss_kb=${rss:-?} total_s=$(( $(date +%s) - q0 )) ended=$(date -u +%FT%TZ)"
  done <<< "$PLUGINS"
done
log "# batch end $(date -u +%FT%TZ) pid=$$"
