# Evidence, 2026-12-02 re-check (prepared by Phala)

Stable channel: `tee.redpill.ai`, `inference.phala.com`, `api.redpill.ai`.
Rapid channel: `rapid.inference.phala.com`, `venice.phala.com`, `rapid.api.redpill.ai`.

- `probe-stable.txt`, `probe-rapid.txt` — `verify/probe_gateway.py` output (G1, G5, OS),
  defaults and `--tee-host rapid.inference.phala.com --tee-host venice.phala.com --open-host rapid.api.redpill.ai`.
- `pap-verify.txt` — `pap verify` (Private AI Proxy 0.12.2) on both channels with the custody policy filled in
  from cloud.phala.com/reference-values (Base KMS root) and each app id, plus the default run, which skips custody.
- `aci-tee.redpill.ai.json`, `aci-rapid.inference.phala.com.json` — the raw ACI attestation reports
  (quote, event log, app compose, keyset), each with the nonce it was fetched with in `*.nonce.txt`,
  so they can be re-verified offline: `pap audit --report aci-tee.redpill.ai.json --nonce $(cat aci-tee.redpill.ai.nonce.txt)`
  (add DCAP collateral for the quote check).
- `os-image-0.5.9.txt` — the 0.5.9 production image attested in August, checked the same way (no sshd).
- `attestation-extracts.txt` — keyset digest, `source_provenance`, OS, and the
  `allowed_envs` / `pre_launch_script` / `public_logs` fields of the measured
  app compose, for both channels, plus each recomputed compose hash.
- `sessions-audit.txt` — `pap sessions <host> --json` grouped by verifier
  (the full JSON is ~70MB and not kept).
- `os-image-0.5.15.txt` — the running OS image resolved to the meta-dstack
  `v0.5.15` release, its dm-verity rootfs checked, and the sshd search.
- `provenance-rebuild.txt` — launcher image rebuild, its GitHub build
  attestation, and the gateway rebuild that reproduces rapid's `build_output_sha256`.

Probes, extracts, `pap verify` and the sessions audit were captured on 2026-12-02 at ~22:25 UTC, after stable's release rolled out. The gateway rebuild (`provenance-rebuild.txt` section 3) ran at ~17:45 UTC against the same commit, source digest and launcher both channels now report. `os-image-0.5.15.txt` and sections 1–2 of `provenance-rebuild.txt` (launcher rebuild and build attestation) are from 2026-12-01 ~23:45–23:50 UTC; the OS image and launcher are unchanged since.
Stable: compose `e9d893dc…`, source `9bbd127f…` (release `gateway-stable-2026-12-02-2`), launcher `f1036f40…` (0.3.0).
Rapid: compose `33b63420…`, source `9bbd127f…` (release `gateway-rapid-2026-12-02-2`), launcher `f1036f40…` (0.3.0).
Both: `os-image-hash` `4597735f…` (dstack 0.5.15, `is_dev: false`).
Current values are in the live status block in `../../SUMMARY.md`.
The receipt probe (`verify/probe_receipts.py`) was not re-run.
