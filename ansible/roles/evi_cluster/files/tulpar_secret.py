# SPDX-License-Identifier: BUSL-1.1
# Tulpar secrets store on the controller (/etc/tulpar/secrets.json, or $TULPAR_SECRETS), used by tasks/token.yml:
#   python3 -c "<this file>" get KEY   prints the stored value ("" when absent)
#   python3 -c "<this file>" set KEY   stores the value read from stdin; prints "changed" or "unchanged"
#   python3 -c "<this file>" delete KEY   removes the value; prints "changed" or "unchanged" (none stored)
# Uses tulpar.secrets (0600, atomic write) when the package is installed; otherwise (test containers) writes
# the same format the same way.
# 1.21.4: «set» and «delete» read, change and write the store under its lock (tulpar.secrets.locked — the same
# .secrets.json.lock beside it that the console, the CLI, the jobs and the timers take). Without it a writer holding
# the lock saved its copy after this one's and the cluster's service token was gone (the package on EVI, job 227).
import contextlib
import fcntl
import json
import os
import sys
from pathlib import Path

try:
    from tulpar import secrets as store
except ImportError:
    store = None

path = Path(os.environ.get("TULPAR_SECRETS", "/etc/tulpar/secrets.json"))


def load() -> dict:
    if store is not None:
        return store.load(path)
    return json.loads(path.read_text("utf-8")) if path.exists() else {}


def save(data: dict) -> None:
    if store is not None:
        store.save(data, path)
        return
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


@contextlib.contextmanager
def locked():
    """The store read and written under its lock (tulpar.secrets.locked, or the same lock file without the package):
    saved when the block changed it."""
    if store is not None:
        with store.locked(path) as data:
            yield data
        return
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(path.parent / f".{path.name}.lock", "a+") as lf:
        os.chmod(lf.name, 0o600)
        fcntl.flock(lf, fcntl.LOCK_EX)
        data = load()
        before = json.dumps(data, sort_keys=True)
        yield data
        if json.dumps(data, sort_keys=True) != before:
            save(data)


op, key = sys.argv[1], sys.argv[2]
if op == "get":
    print(load().get(key) or "")
elif op == "set":
    value = sys.stdin.read().strip()
    if not key or not value:
        sys.exit("empty key or value")
    with locked() as data:
        same = data.get(key) == value
        data[key] = value
    print("unchanged" if same else "changed")
elif op == "delete":
    if not path.exists():
        print("unchanged")
        sys.exit(0)
    with locked() as data:
        gone = key in data
        data.pop(key, None)
    print("changed" if gone else "unchanged")
else:
    sys.exit(f"unknown operation: {op}")
