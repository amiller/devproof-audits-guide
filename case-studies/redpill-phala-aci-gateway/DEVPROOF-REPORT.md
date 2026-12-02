# RedPill / Phala shared ACI gateway — DevProof Report

**Prepared by:** Phala, the audited party, on 2026-12-02. It follows this study's method and scripts (plus Phala's open-source `pap` client); every result reproduces from the commands and outputs in `evidence/2026-12-02/`. The verdict is left to the study's author.
**Status as of:** 2026-12-02 · **Platform:** dstack on Intel TDX (`dstack-0.5.15`, `os-image-hash` `4597735f…`, no GPU in this TD)
**Release channels:** the gateway ships on two channels, each its own CVM, app id (on Base) and attested keyset. Each release's measurements are published as `gateway-stable-*` / `gateway-rapid-*` [releases](https://github.com/Dstack-TEE/private-ai-gateway/releases).

| Channel | Hostnames | App id |
|---|---|---|
| Stable | `tee.redpill.ai` · `inference.phala.com` · `api.redpill.ai` | `0x89c51ab8…` |
| Rapid | `rapid.inference.phala.com` · `venice.phala.com` · `rapid.api.redpill.ai` · `inference-beta.phala.com` · `venice.inference.phala.com` | `0x6c752eeb…` |

The running commit, compose hash, release, OS and verification result for each channel change with every release; they are in the **auto-refreshed live status block** in `SUMMARY.md` (`refresh-live-status.sh`, run every ~72h). Values quoted below are from the hand re-check on 2026-12-02. At ~22:30 UTC both channels ran the same gateway commit `9bbd127` with the same launcher: stable as release `gateway-stable-2026-12-02-2` (compose `e9d893dc…`), rapid as `gateway-rapid-2026-12-02-2` (compose `33b63420…`). The two composes differ in hostnames and channel settings.

**Reproduced by:** `verify/probe_gateway.py` (`--tee-host` / `--open-host` select the channel), `pap verify` and `pap sessions` from Private AI Proxy 0.12.2 (`aci` is its legacy alias), and a rebuild of the launcher and gateway that Phala ran locally. Outputs in `evidence/2026-12-02/`. The receipt probe (`verify/probe_receipts.py`) was not re-run; rows that depend on it say so.

**Document set.**
- **This file**: current report.
- `DEVPROOF-REPORT-2026-08-18.md`: the original audit at `30296dd`, frozen as written.
- `SUMMARY.md`: one-page current summary; `SUMMARY-2026-08-18.md` is the original.

**DevProof question:** can the operator read, redirect, or substitute a prompt without it showing up in attestation? This is an aggregator, so the question splits: what the gateway itself can do, and what it can do to the upstream hop.

**Verdict:** *to be re-assessed by the report's author.* The August verdict was ❌ Stage 0, resting on G1 plus the operator surface in G2 and G3. Since then G1, G2, G3 and G5 are closed on both channels; G4 is open.

**Upgrades, as facts.** Each release's measurements are published as a GitHub release, and the compose hash is allowlisted on the app's Base contract, whose owner is a 2-of-3 Safe with no timelock. Phala's stated policy is at least three days' notice for stable, shorter for urgent security updates. Both stable releases this week used the shorter notice: `gateway-stable-2026-12-02-2` was published at 15:56 UTC and rolled out at 21:36 UTC, and its compose hash was already allowlisted on-chain while the release was a pre-release. The previous stable compose (`e5b009c0…`, from before the G1 fix) is still allowlisted for a rollback period that the release notes say will be announced when it ends. Since 2026-12-05 the app contracts require an up-to-date TCB before the KMS releases keys (`requireTcbUpToDate` is true on both), and the repository's releases are immutable: a published release's assets and tag can no longer change. Releases published before that date are not covered.

## Status at a glance

| Finding (2026-08-18) | Stable | Rapid |
|---|---|---|
| **G1** legacy `/v1/attestation/report` attests any `model` | ✅ fixed: unlisted and unknown models get 404 | ✅ same |
| **G2** operator root-key input; sshd on the prod image unknown | ✅ input removed; prod image has no sshd | ✅ same |
| **G3** public logs with raw error detail | ✅ `public_logs: false`, detail logging removed from the source | ✅ same |
| **G4** routing admin-mutable outside the measurement | ❌ open: PhalaDirect verification rules are measured, but they pin the platform, not the upstream workload, and the route is chosen at runtime | ❌ same |
| **G5** one keyset spans a TEE-only host and one that isn't | ✅ every hostname reports `tee_only: true` (meaning: served only through upstreams that pass the measured verifier; see G4 for what that verifier pins) | ✅ same |
| Provenance not rebuilt | ✅ launcher and gateway binary both reproduce | ✅ same |
| Chutes sessions without evidence | ✅ all accepted | ✅ all accepted |
| NEAR upstream TCB stale | ✅ all `asserted` | ✅ all `asserted` |
| Custody skipped by the public client | ⚠️ checkable with the published KMS roots; not on by default | ⚠️ same |

---

## What's proven (constrains the operator)

| Property | Verified |
|---|---|
| Genuine TDX, fresh | `pap verify` → quote verifies to Intel root via `dcap-qvl` + Phala PCCS, TCB `UpToDate`, `report_data` = SHA-256 of the §3.2 statement over our own nonce. Both channels |
| Keyset is the identity | `workload_keyset_digest` recomputes from the served keyset's JCS form; the quote binds that digest — no key appears beside the quote unbound |
| Bound to *this* connection | Each hostname's live TLS SPKI is in its channel's attested keyset (stable: `dd7451ee…` / `506c4c55…` / `08ef73dc…` for the three named hosts). `pap verify` id-6 passes on both channels |
| Production OS, bound | RTMR3 `os-image-hash` `4597735f…` resolved independently against `download.dstack.org` (`os_image_hash == sha256(sha256sum.txt)`, `metadata.json` listed in it) → dstack **0.5.15, `is_dev: false`**, both channels. The current client, `pap` 0.12.2, has no OS policy ([#446](https://github.com/Dstack-TEE/private-ai-gateway/pull/446) removed it; `--require-production-os` is now rejected as an unknown flag, and its docs say clients don't check the OS image), so the hash resolution in `probe_gateway.py` is the check |
| Code measured | Compose hash in RTMR3 and allowlisted on the channel's Base app contract. Seven images, all pinned by digest: ingress, launcher, `dstack-verifier:0.6.5`, Privatemode proxy, `node-exporter`, and two log shippers (see G3) |
| Gateway build reproducible | **Both channels.** Launcher `private-ai-launcher` 0.3.0 (`sha256:f1036f40…`) rebuilds to the same digest from tag `0.3.0` and has a GitHub build attestation from a GitHub-hosted runner. Both reports carry `source_provenance.image_provenance.{launcher_source, source_sha256}` and the same `build_output_sha256` `d3648a65…`; running that launcher on commit `9bbd127f…` with the pinned source digest builds a gateway binary with the same hash (the two earlier rapid releases reproduced too) |
| Control plane sees no prompt text | `consult_pre` sends `apiKeyHash`, `model`, `provider`, `tee`, `endpoint` and request features ([#147](https://github.com/Dstack-TEE/private-ai-gateway/pull/147), `src/middleware/request_features.rs`): estimated prompt tokens, has-tools, input modalities, reasoning intent, response format, and a 32-hex HMAC of the session id or conversation opening under a KMS-derived key, used for cache affinity. It fails closed on any non-200, bad JSON, timeout or transport error. The control plane can link requests that share an opening; it cannot read them |
| Upstream hop is recorded | `pap sessions` accepts every published session on both channels, Chutes included. The set changes as upstreams come and go; current counts are in the live status block. Each PhalaDirect session carries `production_os_image`, `tcb_status` and `kms_root_ca_public_key` |
| Receipts are real | *Last checked 2026-08-18.* A live completion produced a receipt whose ed25519 signature verifies under the attested `receipt_signing_keys` entry, whose `request.received` and `response.returned` hashes match the bytes on our wire, and whose cited session recomputes to its id with `served_at` inside the validity window. All seven §9.3 checks passed |
| Required verification fails closed | *Last checked 2026-08-18.* With `provider.aci_verified: true` on a host that wasn't TEE-only, a `claude-opus-5` request returned **HTTP 503** with `result: failed`, `required: true`, and **no `request.forwarded` event**; the refusal carries a signed receipt |

**Trust boundary:** only the gateway TD is measured. The model CVMs it forwards to are separate workloads, verified by the gateway and published as sessions — their claims are the gateway's assertions about someone else, upgraded to independently checked only if you do the §9.2 deep audit yourself. The control plane (authorization, catalog, route selection, and the upstream table, pulled every 300 s) runs **outside** the TD.

---

## Residual operator surface

### G1 — The legacy endpoint attested anything you named (fixed)

`GET /v1/attestation/report?model=<id>&nonce=<hex>` is still served for pre-ACI clients, in the old Phala shape (`signing_address`, `signing_public_key`, `intel_quote`, `nvidia_payload`). In August it ignored `model` and returned the gateway's own passing quote for any name, including models served by commercial APIs and models that don't exist. A pre-ACI client reads that as "my model runs in a TEE."

[#738](https://github.com/Dstack-TEE/private-ai-gateway/pull/738) answers a `model` only on a TEE-only hostname whose `/v1/models` catalog lists it, returns 404 otherwise, and 502 if the catalog can't be read. That catalog comes from the control plane, outside the measurement, so which model names get a per-model answer follows the operator's catalog; serving itself still fails closed on a TEE-only host. A request without `model` still gets the gateway report, since it makes no per-model claim. For a listed model the body is unchanged: the gateway's quote plus the upstream's evidence. One nonce per channel:

```
tee.redpill.ai             ath-maas/ovisocr3         -> 200, 0x4d308a95…   (listed in its catalog)
tee.redpill.ai             anthropic/claude-opus-5   -> 404
tee.redpill.ai             does/not-exist-xyz        -> 404
api.redpill.ai             openai/gpt-5-nano         -> 404
rapid.inference.phala.com  ath-maas/ovisocr3         -> 200, 0xbe97aa65…   (listed in its catalog)
rapid.inference.phala.com  anthropic/claude-opus-5   -> 404
rapid.inference.phala.com  does/not-exist-xyz        -> 404
rapid.api.redpill.ai       openai/gpt-5-nano         -> 404
```

It reached rapid with `gateway-rapid-2026-12-02` and stable with `gateway-stable-2026-12-02-2`.

Still true on both channels: the quote in a listed model's response is the gateway's, not the model's, so the legacy surface proves "a TEE-only gateway that serves this model answered", not "this model's machine answered". The model machine's own evidence rides along for clients that check it. And `GET /v1/signature/{chat_id}` still signs `<sha256(request)>:<sha256(response)>` with no model, weaker than the `model:sha256(request):sha256(response)` convention in their [related-work note](https://github.com/Dstack-TEE/private-ai-gateway/blob/main/spec/related-work.md). The surface remains *technically conformant* under ACI Appendix B; see the [protocol study](../aci-protocol/DEVPROOF-REPORT.md), **P3**.

### G2 — Operator root-key input (closed)

In August, `allowed_envs` included `DSTACK_ROOT_PUBLIC_KEY` and a measured pre-launch script wrote it to `/home/root/.ssh/authorized_keys`, and whether the production image shipped sshd was unresolved.

- The input is gone. On both channels `allowed_envs` has no `DSTACK_ROOT_PUBLIC_KEY` and the measured app compose has no `pre_launch_script`:
  `curl -s "https://tee.redpill.ai/v1/aci/attestation?nonce=$(openssl rand -hex 32)" | jq '.attestation.evidence.app_compose | fromjson | {allowed_envs, pre_launch_script, public_logs}'`
- The production image has no sshd. In [Dstack-TEE/meta-dstack](https://github.com/Dstack-TEE/meta-dstack) at tag `v0.5.15` (commit `ee82bd6a`, the `git_revision` in the running image's `metadata.json`), openssh is installed only by [`dstack-rootfs-dev.inc` line 3](https://github.com/Dstack-TEE/meta-dstack/blob/v0.5.15/meta-dstack/recipes-core/images/dstack-rootfs-dev.inc#L3). The production recipe [`dstack-rootfs-prod.inc` line 2](https://github.com/Dstack-TEE/meta-dstack/blob/v0.5.15/meta-dstack/recipes-core/images/dstack-rootfs-prod.inc#L2) adds `IMAGE_FEATURES += "nologin"`, which runs `disable_login` ([`dstack-rootfs-base.inc` lines 102–103](https://github.com/Dstack-TEE/meta-dstack/blob/v0.5.15/meta-dstack/recipes-core/images/dstack-rootfs-base.inc#L102-L103)). The recipes read the same at `v0.5.9`, the version audited in August.
- The built artifact agrees. In the `v0.5.15` release, `dstack-0.5.15.tar.gz` has `sha256(sha256sum.txt)` = the attested `4597735f…`, and its rootfs passes `veritysetup verify` against the `dstack.rootfs_hash` in the measured kernel command line. That rootfs has no `sshd`, `ssh` or `dropbear`; the dev rootfs has `/usr/sbin/sshd`.
- Why the August string count matched: the initramfs is byte-identical in the prod and dev archives, and its `openssh` strings all come from `libssh` (a client library used by cryptsetup's ssh token plugin). The server lives in the rootfs, which differs.

### G3 — Public logs with raw error detail (closed)

In August the measured config set `public_logs: true` and `RUST_LOG=info,request_outcome=debug`, publishing up to 240 characters of upstream error bodies, which can echo request content.

Both channels now measure `public_logs: false` and `RUST_LOG=info`. The `request_outcome` target and `detail_snippet` are gone from the source: [#191](https://github.com/Dstack-TEE/private-ai-gateway/pull/191) dropped per-request logging and reports a failure to the usage pipeline as a fixed `ErrorClass` token. Logs still reach the operator: the compose ships the guest journal (all containers) and kernel log to Phala's Loki through `alloy-cvm-runtime` and `cvm-log-collector`. The gateway source treats logs as operator-visible, so what matters is what it writes, and at `info` it writes no per-request lines.

### G4 — Routing is decided outside the measurement (open)

The measured upstream seed is `[]`. The upstream table is pulled from `service.redpill.ai` every 300 s (`upstream_pull` in the measured config), and `PUT /v1/admin/upstreams` still replaces it, guarded by a bearer `admin_token` injected as a dstack encrypted secret. Clients can pin upstream sessions with `provider.aci_session_ids` (§5.3); receipts expose the choice after the fact.

What changed: for Phala's own model CVMs (the PhalaDirect provider), the verification rules are now in the measured source and config, and the runtime table cannot loosen them.

- [#719](https://github.com/Dstack-TEE/private-ai-gateway/pull/719): production OS image and TCB `UpToDate`. Both channels.
- [#721](https://github.com/Dstack-TEE/private-ai-gateway/pull/721): the KMS root CA must be on an allowlist, defaulting to the three KMSes published on [cloud.phala.com/reference-values](https://cloud.phala.com/reference-values). Both channels.
- [#728](https://github.com/Dstack-TEE/private-ai-gateway/pull/728): optional per-KMS app-id allowlist. Both channels; not set, so app ids are not pinned.

Every PhalaDirect session on both channels shows `production_os_image: true`, `tcb_status: UpToDate` and a KMS root on the #721 allowlist (the Phala KMS for most machines, the Base KMS for the rest).

Still open: the measured rules pin the platform (production OS, current TCB, a published KMS), not which workload runs. Any production CVM on the Phala KMS passes PhalaDirect verification, so the operator could deploy one with any compose, add it to the upstream table, and serve TEE-only traffic through it; the session record would disclose its compose, but only after the fact. The app-id allowlist (#728) is not set. The runtime chooses among acceptable upstreams, and the measured rules cover PhalaDirect only. The admin API cannot make an unverified upstream *look* verified — sessions and receipts are produced by measured code. It decides which verified upstream you get, and on a hostname that isn't TEE-only, whether you get a verified one at all.

### G5 — One attested identity, two serving regimes (closed)

In August, `api.redpill.ai` shared the TEE-only hosts' keyset but was not TEE-only: 67 models versus 25, and a live `anthropic/claude-opus-5` request was served by Anthropic's API under the same attested keyset, disclosed only on the receipt. The per-hostname policy sat in the measured compose but not in a typed field a client could check before sending.

Both channels now run [#739](https://github.com/Dstack-TEE/private-ai-gateway/pull/739): every hostname is TEE-only unless the measured `allow_non_tee_domains` lists it, and the attestation report gives `service_capabilities.tee_only` for the requested hostname. Neither channel's measured config lists any `allow_non_tee_domains`.

- **Stable.** The keyset covers `tee.redpill.ai`, `inference.phala.com` and `api.redpill.ai`; each reports `tee_only: true` and serves the same 34 models, with no extras on `api.redpill.ai`. The live opus request was not re-sent (no API key was used).
- **Rapid.** All five hostnames in its keyset (`rapid.inference.phala.com`, `venice.phala.com`, `rapid.api.redpill.ai`, `inference-beta.phala.com`, `venice.inference.phala.com`) report `tee_only: true`; the three probed ones serve the same keyset and the same 34 models.

`tee_only` is the "surface the per-host policy" fix the August summary asked for. Like the other `service_capabilities` fields, a client reads it over the attested, SPKI-pinned channel from measured code; it is not committed by the quote, the spec doesn't define it yet, and `pap verify` doesn't check it. The measured compose stays the authority. The protocol-level half is **P1**.

---

## Not devproof surface

- **Production OS.** `dstack-0.5.15`, `is_dev: false` on both channels. The client no longer has an OS check (see the table), so re-check with `probe_gateway.py`.
- **Custody policy skipped by the public client — but checkable.** The published chain is fully appraisable (`signature_chain[0]` recovers the app key, `signature_chain[1]` recovers the KMS root, `app_id` comes from the RTMR3-verified event log); the one missing input is a KMS root to trust. Those roots are now published on [cloud.phala.com/reference-values](https://cloud.phala.com/reference-values), and with the Base root id-5 passes on both channels: `pap verify https://tee.redpill.ai --accept-subject app-id:0x89c51ab856bee41efe78c40309a4deb277a02a0f --accept-dstack-kms-root-public-key 02a335aea3df11d46ae0a373d3f26fbd1d208572ecc87e630e618dac693b7af721` → `VERIFIED (6 pass)`; same on rapid with app id `0x6c752eeb…`. The client still skips custody by default. The gateway applies the same roots to its PhalaDirect upstreams (#721).
- **Provenance.** Reproduced on both channels (table row "Gateway build reproducible"). The launcher clones and builds the gateway at boot, so the gateway binary is bound by a measured commit, a measured source digest (`PRIVATE_AI_GATEWAY_SOURCE_SHA256`, checked before building) and the reported `build_output_sha256`. The launcher image rebuilds bit-for-bit (`private-ai-launcher` README, "Reproduce the image") and verifies with `gh attestation verify oci://ghcr.io/redpill-ai/private-ai-launcher@sha256:f1036f4008ade50ce894e1daa43c0cf997b534a004d014798c2cb9b782d1b236 --repo redpill-ai/private-ai-launcher --deny-self-hosted-runners`.
- **Chutes sessions carry evidence.** In August all 74 were rejected (a fix had been reverted for log growth). Now `pap sessions` accepts all of them on both channels.
- **NEAR upstream TCB.** In August all 15 NEAR sessions read `refuted`. Now all read `asserted` (`hardware_proven`, "platform TCB status UpToDate") on both channels.
- **`node-exporter` with `pid: host` and `/:/host:ro`.** Same TD, port 9100, basic-auth with a bcrypt hash injected as a secret. Metrics only, off the prompt path. Unchanged.
- **Every request is rewritten before forwarding.** In August `request.forwarded.body_hash` differed from `request.received.body_hash` on all four live requests (the gateway consumes the §5.3 `provider` block and normalizes the model id). Not re-measured; the design is unchanged. The protocol-level limit is [P6](../aci-protocol/DEVPROOF-REPORT.md).
