# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""Made-up data for the upgrade test in ci.yml.

  upgrade_data.py create         put data into a running appliance
  upgrade_data.py check <logs>   fail unless all of it is there, with at least <logs> ledger entries
Both print the number of ledger entries. The admin password comes from TUM_ADMIN_PASSWORD.
"""
import json
import os
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:5200"
ADMIN = os.environ["TUM_ADMIN_PASSWORD"]
USER, USER_PASSWORD = "somying", ADMIN + "-2"


def call(method, path, body=None, token=None):
    request = urllib.request.Request(BASE + path, method=method, data=None if body is None else json.dumps(body).encode())
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read() or b"null")
    except urllib.error.HTTPError as error:
        sys.exit(f"{method} {path}: {error.code} {error.read().decode(errors='replace')[:500]}")


def login(user, password):
    return call("POST", "/api/auth/login", {"username": user, "password": password})["token"]


def create(token):
    for n in range(40):
        call("POST", "/api/logs/ingest", {"logId": f"upgrade-{n}", "eventName": "AUTH.FAILED", "clientIp": "8.8.40.1", "userId": "somchai",
                                          "requestPath": "/login", "payloadSanitized": "invalid_credentials user=somchai"}, token)
    call("POST", "/api/users", {"username": USER, "password": USER_PASSWORD, "fullName": "Somying Test"}, token)
    call("POST", "/api/incidents", {"title": "Upgrade test case", "severity": "High"}, token)
    call("POST", "/api/alerts/channels", {"name": "upgrade-channel", "type": "webhook", "endpointUrl": "https://hooks.example.com/x"}, token)


def check(token, at_least):
    ledger = call("POST", "/api/compliance/worm/verify", token=token)
    found = {
        "ledger intact": ledger["chainIntact"],
        f"at least {at_least} logs": ledger["checkedEntries"] >= at_least,
        "case": "Upgrade test case" in json.dumps(call("GET", "/api/incidents", token=token)),
        "alert channel": "upgrade-channel" in json.dumps(call("GET", "/api/alerts/channels", token=token)),
        "second user can sign in": bool(login(USER, USER_PASSWORD)),
    }
    missing = [name for name, ok in found.items() if not ok]
    if missing:
        sys.exit(f"Missing after the upgrade: {', '.join(missing)} (ledger has {ledger['checkedEntries']})")
    print(ledger["checkedEntries"])


admin = login("admin", ADMIN)
if sys.argv[1] == "create":
    create(admin)
check(admin, int(sys.argv[2]) if len(sys.argv) > 2 else 40)
