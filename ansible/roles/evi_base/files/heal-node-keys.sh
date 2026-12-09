#!/bin/bash
# SPDX-License-Identifier: BUSL-1.1
# The keys and certificates of a node not in a cluster, made again when a first boot cut short left them empty or
# missing (docs/STAGE15.md §9, 36, 38, 41–43; the same as tulpar.pvecerts — one lock with it). Run by the base stage
# of the deployment (ansible/roles/evi_base/tasks/certs.yml) as a script of its own: a script given to `bash -c`
# would carry the very words it looks for in the processes of the node.
#   OK — whole (nothing touched: a new certificate would change the fingerprint the console serves);
#   HEALED: <files> — made again; BUSY — another heal or EVI still at it after the limit (exit 3, nothing touched);
#   FAILED: <why> — exit 1.
# The files are EVI's own (PVE::Cluster::Setup): the CA key and the sign-in key in /etc/pve/priv, the CA certificate,
# the public half of the sign-in key and the secret of the web service in /etc/pve, the node's key and certificate in
# its folder. TULPAR_HEAL_ROOT, TULPAR_HEAL_LOCK, TULPAR_HEAL_WAIT_S — for the tests only.
set -u
R=${TULPAR_HEAL_ROOT:-}
LOCK=${TULPAR_HEAL_LOCK:-/run/tulpar-pvecerts.lock}     # /run is root's own: no other user can hold or replace it
WAIT=${TULPAR_HEAL_WAIT_S:-1200}
FILES="$R/etc/pve/priv/pve-root-ca.key $R/etc/pve/pve-root-ca.pem $R/etc/pve/local/pve-ssl.key
$R/etc/pve/local/pve-ssl.pem $R/etc/pve/priv/authkey.key $R/etc/pve/authkey.pub $R/etc/pve/pve-www.key"
end=$((SECONDS + WAIT))
mask=$(umask)
umask 077                                        # the lock owner-only (EVI's files are pmxcfs's: modes of its own)
exec 9>>"$LOCK" || { echo "FAILED: the lock $LOCK"; exit 1; }
umask "$mask"
if ! flock -w "$WAIT" 9; then
  echo "BUSY: another heal of the node's keys still holds the lock"
  exit 3
fi
# openssl genrsa creates its file empty and fills it at the end: an empty key may be one being made (by the node
# itself: the processes of its containers are not EVI's)
while pgrep --ns $$ --nslist pid -f 'pvecm updatecerts|openssl genrsa' > /dev/null; do
  if [ "$SECONDS" -ge "$end" ]; then
    echo "BUSY: EVI is still making the keys of the node"
    exit 3
  fi
  sleep 5
done
missing() {
  local f out=""
  for f in $FILES; do
    [ -s "$f" ] || out="$out $f"
  done
  echo "$out"
}
gaps=$(missing)
if [ -z "$gaps" ]; then
  echo "OK"
  exit 0
fi
for f in $gaps; do
  rm -f -- "$f"
done
case "$gaps" in
  *authkey.pub*) rm -f -- "$R/etc/pve/priv/authkey.key" ;;    # EVI makes the sign-in key only with its public half
esac
if ! out=$(pvecm updatecerts --force 2>&1); then
  echo "FAILED: pvecm updatecerts: $(printf '%s' "$out" | tail -c 300)"
  exit 1
fi
bad=""
for s in pvedaemon pvestatd spiceproxy; do      # 1.22.0: no web service; the SPICE proxy reads the certs
  systemctl reset-failed "$s.service" || true
  systemctl restart "$s.service" || bad="$bad $s"
done
left=$(missing)
if [ -n "$left" ]; then
  echo "FAILED: still empty or missing after pvecm updatecerts:$left"
  exit 1
fi
if [ -n "$bad" ]; then
  echo "FAILED: made again:$gaps; not restarted:$bad"
  exit 1
fi
echo "HEALED:$gaps"
