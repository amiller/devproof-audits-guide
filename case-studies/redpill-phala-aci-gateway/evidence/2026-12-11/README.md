# Evidence, 2026-12-11 independent re-run

Run by the study's author from this repository's scripts, Private AI Proxy 0.14.0 (`private-ai-proxy`, release `desktop-v0.14.0`, tarball checked against the release's `SHA256SUMS`) and Base mainnet reads, starting 15:59 UTC (`started.txt`).

Running at the time: both channels on gateway commit `be2eb416…`, `build_output_sha256` `de94e971…`, launcher `f1036f40…`, OS `dstack-0.5.15` (`is_dev: false`). Stable compose `86024c7a…` (release `gateway-stable-2026-12-07`), rapid compose `d34c56c5…`.

| File | What it shows |
|---|---|
| `pap-verify-{stable,rapid}.txt` | `verify` with the channel's app id and the Base KMS root from cloud.phala.com/reference-values: 6/6 pass on both channels |
| `probe-{stable,rapid}.txt` | `verify/probe_gateway.py`. G1: listed model answered; `claude-opus-5`, an unknown model and `gpt-5-nano` get 404. G5: every hostname shares one keyset, serves 36 models, reports `tee_only: true`. OS resolves to 0.5.15, `is_dev=False` |
| `aci-*.json`, `*.nonce.txt` | Raw ACI attestation reports with their nonces |
| `measured-config.txt` | Measured `allowed_envs` (no `DSTACK_ROOT_PUBLIC_KEY`), `pre_launch_script` null, `public_logs` false, both channels |
| `sessions-{stable,rapid}.txt` | `sessions`: 68/68 and 67/67 integrity ok and accepted under the default claim policy |
| `receipts-{stable,rapid}.txt` | `verify/probe_receipts.py --require` on `qwen/qwen-2.5-7b-instruct`: all seven §9.2/§9.3 checks pass on both channels |
| `receipts-api-opus.txt` | `anthropic/claude-opus-5` on `api.redpill.ai`: HTTP 404 `model_not_found`, no receipt |
| `pin-{stable,rapid}.txt` | `verify/probe_pinning.py`. A random 64-hex `aci_session_ids` pin: HTTP 412 `session_not_accepted`, receipt with no `request.forwarded` event. A pin to an accepted session: served, `upstream.verified` cites that session |
| `session-qwen-2.5-7b-stable.json` | The pinned upstream session record. Its evidence carries the upstream's full app compose (compose `74a670b5…`, OS 0.6.7, one GPU host serving several models; weights prepared from a pinned HuggingFace revision and checked against a sha256 manifest) |
| `onchain-base.txt` | Stable app contract: `allowedComposeHashes` false for `e5b009c0…` and `e9d893dc…`, true for `86024c7a…`. Both app contracts: owner Safe `0x1F2309c1…` (threshold 2 of 3 owners), `requireTcbUpToDate` true, `currentAppEpoch()` reverts (contracts predate app key epochs) |

Key derivation, read in `Dstack-TEE/dstack` at `origin/next` `e6ea4643`: `derive_app_keys` (`dstack/kms/src/main_service.rs:459`) derives the app's k256 key from the root key, app id and app epoch; `GetKey` (`dstack/guest-agent/src/rpc_service.rs:783-788`) derives each path key from that k256 key and the path. The compose hash is not an input. Release `v0.5.16` is the same without epochs: `derive_k256_key(&self.state.k256_key, &app_id)` (`kms/src/main_service.rs:324`), and `GetKey` derives from that key and the path (`guest-agent/src/rpc_service.rs:459`, `:471`). The gateway compose derives its TLS key the same way (`tls/<domain>`; its comment: "The key changes only with a new app ID or KMS").

`provenance-rebuild.txt`: the pinned launcher builds commit `be2eb416…` to `build_output_sha256` `de94e971…`, matching both channels. The launcher's GitHub build attestation was not re-checked; the launcher image is unchanged since `../2026-12-02/provenance-rebuild.txt`.

Not re-run here: the OS-image sshd check (`../2026-12-02/os-image-0.5.15.txt`; the OS image is unchanged).
