#!/usr/bin/env python3
"""Session pinning (§5.3): a bogus pinned id must be refused before forwarding;
a real pinned id must be served and cited in the receipt. Usage: probe_pinning.py HOST MODEL SESSION_ID"""
import json, os, secrets, sys
import requests

host, model, good = sys.argv[1:4]
key = os.environ["REDPILL_API_KEY"]


def send(session_ids):
    body = {"model": model, "max_tokens": 8, "messages": [{"role": "user", "content": "Say ok."}],
            "provider": {"aci_session_ids": session_ids}}
    r = requests.post(f"https://{host}/v1/chat/completions", json=body, timeout=120,
                      headers={"Authorization": f"Bearer {key}"})
    rid = r.headers.get("X-Receipt-Id")
    receipt = None
    if rid:
        rr = requests.get(f"https://{host}/v1/aci/receipts/{rid}", timeout=60, headers={"Authorization": f"Bearer {key}"})
        receipt = rr.json() if rr.ok else {"fetch_status": rr.status_code, "body": rr.text[:300]}
    return r, receipt


def summarize(label, r, receipt):
    print(f"== {label}: HTTP {r.status_code}")
    print("   body:", r.text[:300].replace("\n", " "))
    if receipt is None:
        print("   receipt: none (headers:", {k: v for k, v in r.headers.items() if "aci" in k.lower()}, ")")
        return
    events = {e["type"]: e for e in receipt.get("event_log", [])}
    print("   receipt events:", list(events))
    print("   upstream.verified:", json.dumps(events.get("upstream.verified"))[:400])


bogus = secrets.token_hex(32)
summarize(f"pin bogus {bogus[:12]}", *send([bogus]))
summarize(f"pin real {good[:12]}", *send([good]))
