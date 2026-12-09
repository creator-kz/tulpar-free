# SPDX-License-Identifier: BUSL-1.1
# Run on the head of a cluster as `python3 -c "<this file>" URL TOKEN_ID`, token secret on stdin. 1.22.0
# (docs/STAGE22.md): the nodes have no web service of the base system — the head's own API service is asked on the
# loopback (http://127.0.0.1:85/), as the console asks it through its SSH link. Prints the HTTP status (200 = the
# token works, 401 = rejected) or "error: ..." when the API service could not be asked.
import sys
import urllib.error
import urllib.request

url, token_id = sys.argv[1:3]
secret = sys.stdin.read().strip()
try:
    if not url.startswith("http://127.0.0.1:85/"):
        raise SystemExit("error: only the node's own API service is probed")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"Authorization": f"PVEAPIToken={token_id}={secret}"})  # noqa: S310
    with opener.open(req, timeout=15) as resp:
        print(resp.status)
except urllib.error.HTTPError as exc:
    print(exc.code)
except Exception as exc:  # noqa: BLE001 - reported to the play, which decides
    print(f"error: {type(exc).__name__}: {exc}"[:300])
