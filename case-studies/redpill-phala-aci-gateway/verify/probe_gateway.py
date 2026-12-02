#!/usr/bin/env python3
"""Reproduce the deployment findings on the shared RedPill/Phala ACI gateway.

Three checks, none of which need an API key:

  G1  whether the legacy /v1/attestation/report endpoint returns a passing
      pre-ACI attestation for a `model` this gateway doesn't serve in a TEE,
      or for one that doesn't exist (found 2026-08-18; fixed 2026-12-02)
  G5  whether one attested keyset spans a TEE-only host and a host where
      attested serving is not forced — compare the catalogs and `tee_only`
  OS  resolve the RTMR3 os-image-hash against dstack's published archive and
      read the cryptographically bound is_dev flag

Usage:  python probe_gateway.py
        python probe_gateway.py --tee-host rapid.inference.phala.com \\
            --tee-host venice.phala.com --open-host rapid.api.redpill.ai

Hosts can also come from the environment: PROBE_TEE_HOSTS (comma-separated)
and PROBE_OPEN_HOST. The first TEE host is the one G1 and OS probe.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import ssl
import sys
import tarfile
import urllib.error
import urllib.request

TEE_HOSTS = ["tee.redpill.ai", "inference.phala.com"]
OPEN_HOST = "api.redpill.ai"  # the host that wasn't TEE-only on 2026-08-18; TEE-only since
ARCHIVE = "https://download.dstack.org/os-images/mr_{}.tar.gz"


def get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "devproof-aci-probe/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def get_json(url: str):
    return json.loads(get(url))


def keccak_address(pubkey_hex: str) -> str:
    from eth_keys import keys
    return keys.PublicKey(bytes.fromhex(pubkey_hex[2:])).to_checksum_address().lower()


def g1_legacy_attests_anything(tee_host: str, open_host: str) -> None:
    print("G1 — legacy /v1/attestation/report, one nonce, several model names")
    nonce = os.urandom(32).hex()
    # A model the host lists in its own catalog, then models it does not serve.
    served = sorted(m["id"] for m in get_json(f"https://{tee_host}/v1/models")["data"])[0]
    cases = [
        (tee_host, served),
        (tee_host, "anthropic/claude-opus-5"),
        (tee_host, "does/not-exist-xyz"),
        (open_host, "openai/gpt-5-nano"),
    ]
    addrs, unserved_attested = set(), 0
    for host, model in cases:
        try:
            r = get_json(f"https://{host}/v1/attestation/report?model={model}&nonce={nonce}")
        except urllib.error.HTTPError as e:
            print(f"   {host:26s} {model:34s} HTTP {e.code} (no attestation returned)")
            continue
        addr = r["signing_address"]
        addrs.add(addr)
        unserved_attested += model != served
        rd = r["attestation"]["report_data"]
        legacy_layout = rd == (bytes.fromhex(addr[2:]).ljust(32, b"\x00") + bytes.fromhex(nonce)).hex()
        derives = keccak_address(r["signing_public_key"]) == addr.lower()
        print(f"   {host:26s} {model:34s} addr={addr[:12]}… "
              f"report_data_binds={legacy_layout} key_derives={derives} quote={bool(r['intel_quote'])}")
    print(f"   -> attestations returned for models the TEE host does not serve: {unserved_attested} of {len(cases) - 1}"
          "  (0 means the model parameter is enforced)")
    print(f"   -> distinct signing addresses across returned attestations: {len(addrs)}\n")


def g5_two_regimes_one_keyset(tee_hosts: list[str], open_host: str) -> None:
    print("G5 — one attested keyset, two serving regimes")
    digests, catalogs = {}, {}
    for host in tee_hosts + [open_host]:
        report = get_json(f"https://{host}/v1/aci/attestation?nonce={os.urandom(32).hex()}")
        digests[host] = report["workload_keyset_digest"]
        catalogs[host] = {m["id"] for m in get_json(f"https://{host}/v1/models")["data"]}
        tee_only = report.get("service_capabilities", {}).get("tee_only", "not reported")
        print(f"   {host:26s} keyset={digests[host][:24]}…  models={len(catalogs[host])}  tee_only={tee_only}")
    same = len(set(digests.values())) == 1
    extra = catalogs[open_host] - catalogs[tee_hosts[0]]
    print(f"   -> same workload keyset on every host: {same}")
    print(f"   -> models on {open_host} absent from the TEE-only hosts: {len(extra)}")
    print(f"      e.g. {sorted(extra)[:5]}\n")


def resolve_os_image(host: str) -> None:
    print("OS — resolve the attested os-image-hash against dstack's published archive")
    report = get_json(f"https://{host}/v1/aci/attestation?nonce={os.urandom(32).hex()}")
    vm = json.loads(report["attestation"]["evidence"]["vm_config"])
    h = vm["os_image_hash"]
    tf = tarfile.open(fileobj=io.BytesIO(get(ARCHIVE.format(h), timeout=180)))
    names = tf.getnames()
    sums = tf.extractfile([n for n in names if n.endswith("sha256sum.txt")][0]).read()
    meta_bytes = tf.extractfile([n for n in names if n.endswith("metadata.json")][0]).read()
    meta = json.loads(meta_bytes)
    # The flag is bound to the attested hash: os_image_hash == sha256(sha256sum.txt),
    # and sha256sum.txt pins metadata.json — so flipping is_dev breaks the quote.
    print(f"   image label       {vm['image']}")
    print(f"   os_image_hash     {h[:32]}…")
    print(f"   hash == sha256(sha256sum.txt):        {hashlib.sha256(sums).hexdigest() == h}")
    print(f"   metadata.json listed in sha256sum.txt: {hashlib.sha256(meta_bytes).hexdigest() in sums.decode()}")
    print(f"   -> version {meta.get('version')}, is_dev={meta.get('is_dev')}\n")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    env_tee = [h for h in os.environ.get("PROBE_TEE_HOSTS", "").split(",") if h.strip()]
    ap.add_argument("--tee-host", action="append", dest="tee_hosts",
                    help=f"TEE-only host, repeatable (default: {', '.join(TEE_HOSTS)})")
    ap.add_argument("--open-host", default=os.environ.get("PROBE_OPEN_HOST", OPEN_HOST),
                    help=f"host to compare against (default: {OPEN_HOST})")
    args = ap.parse_args(argv)
    tee_hosts = [h.strip() for h in (args.tee_hosts or env_tee or TEE_HOSTS)]

    g1_legacy_attests_anything(tee_hosts[0], args.open_host)
    g5_two_regimes_one_keyset(tee_hosts, args.open_host)
    resolve_os_image(tee_hosts[0])
    print("The TDX quote itself is not checked here — run:")
    print(f"  pap verify https://{tee_hosts[0]}   (Private AI Proxy; `aci` is its legacy alias)")
    print("(pap has no OS policy; the OS check above resolves it)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
