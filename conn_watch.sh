#!/usr/bin/env bash
# conn_detector.sh
# Basic script to detect and analyse connections
# usage: sudo ./conn_detector.sh [--interval N] [--output DIR] [--enrich] [--dry-run]

set -euo pipefail

#-----------------------------------
# CONSTANTS AND BASE CONFIGURATION
#-----------------------------------

INTERVAL=0  # 0 to run once or N to run each N seconds
LOGDIR="/var/log/conn_detector"
CACHE_DIR="/var/cache/conn_detector"
ENRICH=false
DRY_RUN=false
VERBOSE=false
SNAP_PREFIX="snap"
ROTATE_AFTER=50

mkdir -p "$LOGDIR" 2>/dev/null || true
mkdir -p "$CACHE_DIR" 2>/dev/null || true

log() {
  local level="$1"; shift
  local msg="$*"
  local line="$(date -Iseconds) [$level] $msg"
  echo "$line" | tee -a "$LOGDIR/detector.log"
}

usage() {
  cat <<EOF
Usage: $0 [--interval N] [--output DIR] [--enrich] [--dry-run] [--verbose]
  --interval N   Runs every N seconds (0 = runs only once)
  --output DIR   Logs/snapshots directory (default: /var/log/conn_detector)
  --enrich       Use whois/reverse-dns
  --dry-run      Output only to stdout.
  --verbose      Verbose output
  -h|--help      Show this help screen
EOF
}

# CLI parse
while [[ $# -gt 0 ]]; do
  case "$1" in
    --interval) INTERVAL="$2"; shift 2;;
    --output) LOGDIR="$2"; mkdir -p "$LOGDIR" 2>/dev/null || true; shift 2;;
    --enrich) ENRICH=true; shift;;
    --dry-run) DRY_RUN=true; shift;;
    --verbose) VERBOSE=true; shift;;
    -h|--help) usage; exit 0;;
    *) echo "Unknown option: $1"; usage; exit 1;;
  esac
done

timestamp() { date -Iseconds; }

safe_read_cmdline() {
  local pid="$1"
  if [[ -r "/proc/$pid/cmdline" ]]; then
    tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true
  else
    echo ""
  fi
}

proc_info() {
  local pid="$1"
  if [[ ! -d "/proc/$pid" ]]; then
    echo "pid_not_found"
    return
  fi
  local exe cmd owner start_time
  exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null || echo "")
  cmd=$(safe_read_cmdline "$pid")
  owner=$(stat -c '%U' "/proc/$pid" 2>/dev/null || echo "unknown")
  start_time=$(ps -p "$pid" -o lstart= 2>/dev/null || echo "")
  printf 'exe=%s|cmd=%s|owner=%s|start=%s' "$exe" "$cmd" "$owner" "$start_time"
}

# Simple caching for DNS/WHOIS
cache_lookup() {
  local type="$1" ip="$2"
  local cache_file="$CACHE_DIR/${type}_$(echo "$ip" | tr '/:' '_')"
  if [[ -s "$cache_file" ]]; then
    cat "$cache_file"
    return
  fi
  if [[ "$type" == "rdns" ]]; then
    local res
    res=$(dig +short -x "$ip" 2>/dev/null | tr '\n' ',' | sed 's/,$//' || true)
    echo "$res" > "$cache_file"
    echo "$res"
  elif [[ "$type" == "whois" ]]; then
    local res
    res=$(whois "$ip" 2>/dev/null | awk '/^OrgName:|^NetName:|^Country:|^OrgAbuseEmail:/{print $0}' | tr '\n' ';' || true)
    echo "$res" > "$cache_file"
    echo "$res"
  else
    echo ""
  fi
}

is_suspicious() {
  local pid="$1" raddr="$2" rport="$3" cmdline="$4" exe
  exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null || echo "")

  # check for executables in /tmp or /var/tmp
  if [[ "$exe" == /tmp/* || "$exe" == /var/tmp/* ]]; then
    echo "exe_in_tmp"
    return
  fi

  # check for empty command line
  if [[ -z "$cmdline" ]]; then
    echo "empty_cmdline"
    return
  fi

  # check for "nobody" connections
  local owner
  owner=$(stat -c '%U' "/proc/$pid" 2>/dev/null || echo "")
  if [[ "$owner" == "nobody" || "$owner" == "nfsnobody" ]]; then
    echo "unprivileged_user_$owner"
    return
  fi

  # check for suspicious ports (note: following port set is just an example)
  case "$rport" in
    4444|5555|12345|31337) echo "suspicious_port_$rport"; return;;
  esac

  # check for executables outside /usr, /bin, /sbin, and /lib
  if [[ -n "$exe" && ! ( "$exe" == /usr/* || "$exe" == /bin/* || "$exe" == /sbin/* || "$exe" == /lib/* ) ]]; then
    echo "exe_unusual_location"
    return
  fi

  echo "So far so good..."
}

generate_snapshot() {
  local out_file="$1"
  local ts
  ts=$(timestamp)

  # header
  echo -e "#ts\tproto\tladdr\tlport\traddr\trport\tstate\tpid\tuser\tcmdline" > "$out_file"

  # connections enumeration
  ss -tunap 2>/dev/null | tail -n +2 | while read -r line; do
    
    proto=$(echo "$line" | awk '{print $1}')
    local_field=$(echo "$line" | awk '{print $4}')
    remote_field=$(echo "$line" | awk '{print $5}')
    state_field=$(echo "$line" | awk '{print $2}')

    # trying to extract pid
    pid=$(echo "$line" | grep -oP 'pid=\K[0-9]+' || echo "-")

    # ip:port
    lport=$(echo "$local_field" | awk -F: '{print $NF}')
    laddr=$(echo "$local_field" | sed "s/:${lport}\$//")
    rport=$(echo "$remote_field" | awk -F: '{print $NF}')
    raddr=$(echo "$remote_field" | sed "s/:${rport}\$//")

    if [[ "$pid" != "-" ]]; then
      user=$(ps -o user= -p "$pid" 2>/dev/null || echo "unknown")
      cmd=$(safe_read_cmdline "$pid")
    else
      user="-"; cmd=""
    fi

    # Outoput TSV snapshot
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$ts" "$proto" "$laddr" "$lport" "$raddr" "$rport" "$state_field" "$pid" "$user" "$cmd" >> "$out_file"
  done
}

process_snapshot() {
  local snapfile="$1"
  local suspects_file="$LOGDIR/suspects.log"
  echo "# Suspects generated $(timestamp)" >> "$suspects_file"

  tail -n +2 "$snapfile" | while IFS=$'\t' read -r ts proto laddr lport raddr rport state pid user cmd; do
    # ignore lines without pid
    if [[ "$pid" == "-" || -z "$pid" ]]; then
      continue
    fi

    local reason=$(is_suspicious "$pid" "$raddr" "$rport" "$cmd")
    if [[ -n "$reason" ]]; then
      log "WARN" "Suspicious connection: pid=$pid user=$user exe=$(readlink -f /proc/$pid/exe 2>/dev/null || echo '-') r=$raddr:$rport reason=$reason"
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(timestamp)" "$pid" "$user" "$raddr:$rport" "$reason" "$cmd" "$(readlink -f /proc/$pid/exe 2>/dev/null || echo '-')" >> "$suspects_file"

      if $ENRICH; then
        rdns=$(cache_lookup rdns "$raddr" || true)
        w=$(cache_lookup whois "$raddr" || true)
        printf '  RDNS: %s\n  WHOIS: %s\n' "$rdns" "$w" >> "$suspects_file"
      fi
    else
      $VERBOSE && echo "OK: pid=$pid r=$raddr:$rport cmd=${cmd:0:80}" || true
    fi
  done
}

run_once() {
  local snapfile
  snapfile="$LOGDIR/${SNAP_PREFIX}-$(date +%s).tsv"

  if $DRY_RUN; then
    echo "[dry-run] generate_snapshot -> $snapfile"
    generate_snapshot /dev/stdout
    return
  fi

  generate_snapshot "$snapfile"
  log "INFO" "Generated snapshot: $snapfile"
  process_snapshot "$snapfile"

  local count
  count=$(ls -1 $LOGDIR/${SNAP_PREFIX}-*.tsv 2>/dev/null | wc -l || echo 0)
  if [[ "$count" -gt "$ROTATE_AFTER" ]]; then
    ls -1t $LOGDIR/${SNAP_PREFIX}-*.tsv | tail -n +$ROTATE_AFTER | xargs -r rm -f
  fi
}

# Main loop

if [[ $EUID -ne 0 ]]; then
  echo -e "$You must run this script as root.\n"
  exit 1
fi

if [[ "$INTERVAL" -le 0 ]]; then
  run_once
  exit 0
fi

log "INFO" "Running in loop mode: (interval) ${INTERVAL}s"
while true; do
  run_once
  sleep "$INTERVAL"
done

