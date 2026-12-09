#!/bin/bash
# SPDX-License-Identifier: BUSL-1.1
# corosync RTT probe (role evi_cluster, tasks/rtt.yml), run as `bash -c "<this file>" tulpar-rtt ARGS`.
# ARGS: <name> <address> <via> ... — all peers are pinged in parallel. Output per peer:
#   ### <name> <address> <via>
#   <output of: ping -n -c 5 -i 0.2 -W 1 <address>>   (per-packet RTTs + min/avg/max summary)
#   ### rc=<exit code of ping>
set -u
command -v ping >/dev/null 2>&1 || { echo "ping не найден на узле (пакет iputils-ping)" >&2; exit 127; }
dir=$(mktemp -d) || exit 1
trap 'rm -rf "$dir"' EXIT
i=0
while [ "$#" -ge 3 ]; do
  i=$((i + 1))
  (
    printf '### %s %s %s\n' "$1" "$2" "$3"
    LC_ALL=C ping -n -c 5 -i 0.2 -W 1 "$2" 2>&1
    printf '### rc=%s\n' "$?"
  ) > "$dir/$i" &
  shift 3
done
wait
cat "$dir"/* 2>/dev/null
exit 0
