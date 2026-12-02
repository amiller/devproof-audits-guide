# DevProof Release Checklist

**Purpose:** Prescriptive release process ensuring transparency and attestation for every deployment.

**Key Principle:** A deployment is NOT complete until transparency logging is verified.

---

## Pre-Release

### 1. Code Preparation

- [ ] All changes committed to release branch
- [ ] Commit SHA: `____________________________________________`
- [ ] CI passes (tests, linting, security scan)
- [ ] No secrets in source code
- [ ] No configurable URLs that handle user data (hardcode them)

### 2. Docker Image Build

**Pin base images by digest, set reproducibility flags.**

```bash
export SHA=$(git rev-parse --short HEAD)
export SOURCE_DATE_EPOCH=0

docker buildx build \
  --build-arg SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH \
  --output type=registry,rewrite-timestamp=true \
  -t yourorg/app:$SHA \
  .
```

- [ ] Base image pinned: `FROM node:20-alpine@sha256:...`
- [ ] `SOURCE_DATE_EPOCH` set for reproducibility
- [ ] Image pushed to registry
- [ ] Record image digest: `sha256:____________________________________________`

### 3. Compose File Verification

- [ ] Image uses digest (not tag): `image: yourorg/app@sha256:...`
- [ ] No `${VAR}` for URLs that handle user data
- [ ] Review `allowed_envs` - no security-sensitive variables
- [ ] KMS enabled with on-chain transparency (verify `kms_enabled: true` in app-compose.json manifest + on-chain compose hash registry)

---

## Deployment

### 4. Deploy to dstack/Phala Cloud

**CRITICAL: Use Base on-chain KMS for transparency logging**

```bash
# New deployment (--kms base: on-chain KMS on Base)
phala deploy \
  --name app-prod \
  --compose docker-compose.yml \
  --instance-type tdx.medium \
  --kms base \
  --private-key $PRIVATE_KEY \
  --rpc-url https://mainnet.base.org

# OR upgrade existing
phala deploy \
  --cvm-id <CVM_ID> \
  --compose docker-compose.yml
```

- [ ] Deployment command succeeded
- [ ] Record App ID: `____________________________________________`
- [ ] Record CVM ID: `____________________________________________`

### 5. Health Check

- [ ] Service responding: `curl https://<domain>/health`
- [ ] Basic functionality verified
- [ ] No errors in first 5 minutes of logs

---

## Transparency Verification (MANDATORY)

**A deployment is NOT complete until these steps are verified.**

### 6. Trust Center

Visit: `https://trust.phala.com/app/<APP_ID>` (offline while it is redesigned, Dec 2026)

- [ ] Guest agent (8090) opened (Domains → Guest agent → Add), or the app serves its own attestation endpoint
- [ ] Status: "Completed"
- [ ] Attestation timestamp is after deployment
- [ ] Compose hash matches expected

### 7. On-Chain Verification

**This is the critical step for Stage 1 compliance.**

```bash
# Query upgrade events (compose hash history)
cast logs --address $APP_CONTRACT --from-block $DEPLOY_BLOCK "ComposeHashAdded(bytes32)" --rpc-url $BASE_RPC
# Contracts with epoch policies (DstackApp v0.6.7+) emit ComposeHashAdded only for epoch 0;
# later epochs emit only EpochPolicyChanged(bytes32,bytes32,uint256,bool), so query that too.
```

- [ ] Compose hash appears in on-chain registry
- [ ] Transaction hash: `____________________________________________`
- [ ] **If Pha KMS:** ⚠️ STOP - Pha KMS does not log publicly. Switch to on-chain (Base or Ethereum) KMS.

### 8. Document Chain of Trust

Record in DEPLOYMENTS.md:

| Item | Value |
|------|-------|
| Git Commit SHA | |
| Docker Image Digest | |
| Compose Hash | |
| App ID | |
| Trust Center URL | |
| Base TX Hash | |
| Timestamp | |

---

## Post-Release

### 9. Update Documentation

- [ ] Update DEPLOYMENTS.md with new entry
- [ ] Update DEVPROOF-REPORT.md if gaps changed
- [ ] Create GitHub Release with attestation links

### 10. Notify Stakeholders

- [ ] Post deployment notice with:
  - Commit SHA
  - Trust Center link
  - BaseScan link to compose hash event

---

## Emergency Rollback

If issues discovered:

1. **Do NOT panic-deploy** - creates unverified code
2. Identify last known-good compose hash
3. Deploy that specific version
4. Follow FULL checklist (including transparency)
5. Document the incident

---

## Quick Reference

```bash
# Check current deployment
phala cvms get <CVM_ID>

# Get attestation
phala cvms attestation <CVM_ID>

# Check 8090 metadata (only if the guest agent is opened)
curl https://<APP_ID>-8090.<cluster>.phala.network/

# Query on-chain compose hashes
cast logs --address $APP_CONTRACT --from-block $DEPLOY_BLOCK "ComposeHashAdded(bytes32)" --rpc-url https://mainnet.base.org
# Contracts with epoch policies (DstackApp v0.6.7+) emit ComposeHashAdded only for epoch 0;
# later epochs emit only EpochPolicyChanged(bytes32,bytes32,uint256,bool), so query that too.

# Check for a timelock: is the app contract's owner a TimelockController?
cast call $(cast call $APP_CONTRACT "owner()(address)" --rpc-url https://mainnet.base.org) "getMinDelay()(uint256)" --rpc-url https://mainnet.base.org
```

---

## Why This Process Matters

Without this checklist:
- Deployments happen without transparency logging
- No evidence of what code is running
- Cannot prove developer is constrained

With this checklist:
- Every deployment creates on-chain record
- Users can verify upgrade history
- Evidence exists that code matches source
- **Stage 1 DevProof achieved**
