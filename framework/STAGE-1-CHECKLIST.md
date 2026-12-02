# Stage 1: Dev-Proof Checklist

From ERC-733. **Fail any requirement = Stage 0.**

## Required for Stage 1

### 1. On-Chain Attestation
- [ ] TEE attestation verified on-chain (not just Trust Center)
- [ ] Uses Base or Ethereum KMS (public upgrade log) OR equivalent transparency
- [ ] Compose hash recorded in immutable ledger

**How to verify:**
```bash
# Get the app-compose.json manifest: ./tools/verify-compose-hash.py (if the owner opened 8090)
# or, for ACI services, the attestation evidence:
curl -s "https://$HOST/v1/aci/attestation?nonce=$(openssl rand -hex 32)" | jq -j .attestation.evidence.app_compose > app-compose.json
jq .kms_enabled app-compose.json
# Should be: true. Which KMS is named by the key-provider event in the event log;
# compare it with the KMS entries at https://cloud.phala.com/reference-values.
# On-chain (Base or Ethereum) KMS also has an app contract with compose hash history.

# Query on-chain registry for compose hash history
cast logs --from-block 0 --address $APP_CONTRACT "ComposeHashAdded(bytes32)" --rpc-url $BASE_RPC
# Contracts with epoch policies (DstackApp v0.6.7+) emit ComposeHashAdded only for epoch 0;
# later epochs emit only EpochPolicyChanged(bytes32,bytes32,uint256,bool), so query that too.
```

### 2. Auditable Code
- [ ] Source code is public (GitHub, etc.)
- [ ] OR formal verification with published proofs
- [ ] OR reputable third-party audit with published report

**How to verify:**
```bash
# Check if repo exists and is public
curl -s https://api.github.com/repos/$OWNER/$REPO | jq '.private'
# Should be: false
```

### 3. Reproducible Code Measurement
- [ ] Base images pinned by digest (`@sha256:...`)
- [ ] `SOURCE_DATE_EPOCH` set for deterministic timestamps
- [ ] Lock files committed (`package-lock.json`, `uv.lock`, etc.)
- [ ] Build instructions documented

**How to verify:**
```bash
# Check Dockerfile for pinned base
grep "FROM.*@sha256" Dockerfile

# Check for reproducibility flags
grep "SOURCE_DATE_EPOCH\|rewrite-timestamp" .github/workflows/*.yml
```

### 4. Developer Has No Access to Secrets
- [ ] No hardcoded fallback keys
- [ ] No `DEV_MODE` that bypasses KMS
- [ ] Keys derived deterministically from TEE (via `getKey()`)
- [ ] No operator-accessible secret injection

**How to verify:**
```bash
# Search for fallbacks
grep -rn "fallback\|dev_mode\|hardcoded\|default.*key" --include="*.py" --include="*.ts"

# Check allowed_envs in the app-compose.json manifest (not docker-compose.yml)
jq .allowed_envs app-compose.json
# Should NOT contain SECRET, KEY, TOKEN variables
```

### 5. Upgrade Process with Notice Period
- [ ] Timelock on compose hash changes (e.g., 7 days)
- [ ] OR DAO governance for upgrades
- [ ] Users can withdraw before changes take effect
- [ ] Upgrade history publicly queryable

**How to verify:**
```bash
# Check AppAuth contract for timelock: is the owner a TimelockController?
OWNER=$(cast call $APP_CONTRACT "owner()(address)" --rpc-url $BASE_RPC)
cast call $OWNER "getMinDelay()(uint256)" --rpc-url $BASE_RPC  # fails if the owner is not a timelock

# Query upgrade events
cast logs --from-block 0 --address $APP_CONTRACT "ComposeHashAdded(bytes32)" --rpc-url $BASE_RPC
# Contracts with epoch policies (DstackApp v0.6.7+) emit ComposeHashAdded only for epoch 0;
# later epochs emit only EpochPolicyChanged(bytes32,bytes32,uint256,bool), so query that too.
```

**When this requirement applies:** the "withdraw before changes take effect" sub-item is the load-bearing one — and it only matters when the service holds **persistent data encrypted under keys the operator could later access via a governance upgrade**. The threat model is: user encrypts data today under key K held inside a TEE; operator later upgrades the TEE code to one that exfiltrates K; user's past data is now compromised. Withdraw lets the user move data out before the upgrade lands.

For services with **no persistent encrypted data** (ephemeral inference, where each session's plaintext exists only in-memory inside the TEE and is gone when the session ends), the withdraw requirement is vacuous. There is no past data hostage to a future upgrade. A verifying client that pins the current attested code will reject any future code change it hasn't re-audited; the user simply stops sending new requests if they don't trust the new release. The "upgrade history publicly queryable" sub-item still matters (auditors need to see release events), but the "withdraw" sub-item is satisfied trivially.

This is why some Stage 1 verdicts (e.g. tinfoil-confidential-inference, near-ai-private-inference under closed-chain hermes-class clients) treat §5 as passing despite single-key upgrade authority: the threat that timelock protects against doesn't exist for ephemeral inference.

### 6. No Centralized Infrastructure Dependency
- [ ] No Vercel/Cloudflare for serving (or served from TEE)
- [ ] No centralized database outside TEE
- [ ] No API keys that could be revoked to break the app
- [ ] TEE vendor is only centralized dependency

**How to verify:**
```bash
# Check for external service dependencies
grep -rn "vercel\|cloudflare\|firebase\|supabase" --include="*.yml" --include="*.json"

# Check where frontend is served from
curl -sI https://$APP_DOMAIN | grep -i "server\|via"
```

### 7. No Backdoors or Debug Paths
- [ ] No `debug=True` in production
- [ ] No admin endpoints without TEE-enforced auth
- [ ] No "break glass" recovery keys
- [ ] No logging of sensitive data

**How to verify:**
```bash
# Search for debug flags
grep -rn "debug.*true\|DEBUG\|admin\|break.glass" --include="*.py" --include="*.ts"

# Check for sensitive logging
grep -rn "log.*password\|log.*token\|log.*secret\|console.log.*key" --include="*.py" --include="*.ts"
```

---

## The Operator Gap Test

The critical question: **Can the operator exfiltrate user data?**

```bash
# Find all URLs that handle user data
grep -rn "base_url\|api_url\|endpoint\|_URL" --include="*.py" --include="*.ts"

# For each URL found, check if it's hardcoded in compose
grep "$URL_NAME" docker-compose.yml

# If it appears as ${VAR} or is in allowed_envs, it's operator-configurable
# That's a FAIL for Stage 1
```

**Good:**
```yaml
environment:
  - API_URL=https://trusted.com/v1  # Hardcoded
```

**Bad:**
```yaml
environment:
  - API_URL=${API_URL}  # Operator can override
```

```json
// OR in the app-compose.json manifest (not in docker-compose.yml itself):
{
  "allowed_envs": ["API_URL"]  // Operator can set at deploy time
}
```

Check allowed_envs in app_compose (from `./tools/verify-compose-hash.py` if the owner opened 8090, or the ACI evidence):
```bash
curl -s "https://$HOST/v1/aci/attestation?nonce=$(openssl rand -hex 32)" | jq -j .attestation.evidence.app_compose | jq .allowed_envs
```

---

## Quick Assessment

Run this to get a quick Stage assessment:

```bash
#!/bin/bash
# devproof-check.sh

echo "=== DevProof Stage 1 Quick Check ==="

# 1. KMS Type (check app-compose.json from Section 1, not docker-compose.yml)
echo -n "KMS Type: "
KMS=$(jq .kms_enabled app-compose.json 2>/dev/null)
[ "$KMS" = "true" ] && echo "✅ KMS enabled (check the key-provider event for which KMS)" || echo "❌ kms_enabled: $KMS"

# 2. Image Pinning
echo -n "Image Pinning: "
grep -q "@sha256:" docker-compose.yml && echo "✅ Digest pinned" || echo "❌ Tag only"

# 3. Configurable URLs
echo -n "Configurable URLs: "
URLS=$(grep -c '\${.*URL' docker-compose.yml 2>/dev/null || echo 0)
[ "$URLS" -eq 0 ] && echo "✅ None found" || echo "❌ $URLS found"

# 4. Allowed Envs
echo -n "Allowed Envs: "
[ "$(jq '.allowed_envs // [] | length' app-compose.json 2>/dev/null)" = "0" ] && echo "✅ None" || echo "⚠️ Present (review needed)"

# 5. Reproducibility
echo -n "Reproducibility: "
grep -q "SOURCE_DATE_EPOCH" Dockerfile 2>/dev/null && echo "✅ Flags present" || echo "❌ Missing"

echo ""
echo "For full Stage 1 verification, review each section above."
```

---

## Stage 1 → Stage 2 Requirements

Once Stage 1 is achieved, Stage 2 adds:

- [ ] Multi-TEE deployment for redundancy
- [ ] Responsive to TCB updates (security patches)
- [ ] No vendor lock-in (redundant across Intel TDX, AMD SEV, Nitro)
- [ ] Permissionless operation (anyone can run a node)
- [ ] Forward secrecy & data opt-out

See ERC-733 for full Stage 2/3 requirements.
