# Deployment History

Deployment log for [App Name]. Each entry represents a verified deployment to Phala Cloud.

## Requirements for This Log

1. **Use on-chain (Base or Ethereum) KMS** - On-chain transparency logging
2. **Record every deployment** - Before marking complete
3. **Link to on-chain TX** - Proof that deployment was logged

---

## Active Deployments

| Timestamp | Version | Cluster | Compose Hash | On-Chain TX | Status |
|-----------|---------|---------|--------------|-------------|--------|
| YYYY-MM-DDTHH:MM:SSZ | X.X.X | prod9 | `<hash>` | [View](https://basescan.org/tx/...) | Active |

---

## How to Add an Entry

After running `phala deploy --cvm-id <cvm-id> --compose docker-compose.yml`:

1. Get compose hash (from 8090 if the guest agent is opened, or the `compose-hash` event in the ACI evidence):
   ```bash
   ./tools/verify-compose-hash.py <app-id> <cluster>
   ```

2. Get TX hash from phala CLI output or query on-chain

3. Add row to table above

4. **Deployment is NOT complete until this file is updated**

---

## Verification

To verify any deployment:

1. **Check compose hash matches attestation** (8090 if opened; for ACI services, the `compose-hash` event in `/v1/aci/attestation`):
   ```bash
   ./tools/verify-compose-hash.py <app-id> <cluster>
   ```

2. **Verify on-chain record:**
   - Click TX link → view on BaseScan
   - Logged hash should match compose hash

3. **Compare to source:**
   ```bash
   git checkout <commit>
   sha256sum app-compose.json  # the manifest, not docker-compose.yml
   ```

---

## On-Chain Contracts

| Cluster | Contract Address |
|---------|------------------|
| prod9 | [`0x...`](https://basescan.org/address/0x...) |

---

## Why This Matters

Without this log, users cannot answer: "What version was running on [date]?"

With Pha KMS: Trust Center (offline while it is redesigned, Dec 2026) shows current state only. No history.

With on-chain KMS + this log: Full audit trail. Every upgrade recorded on-chain.
