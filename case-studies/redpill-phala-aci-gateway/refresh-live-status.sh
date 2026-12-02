#!/usr/bin/env bash
# Regenerate the live status block in SUMMARY.md from the gateway's public
# endpoints. Rewrites only the text between the auto-status markers.
# Needs git, curl, jq, tar, and pap (Private AI Proxy); set PAP to override.
# A channel whose checks fail gets a "check failed" row; the block is still written.
set -uo pipefail

DOC="$(cd "$(dirname "$0")" && pwd)/SUMMARY.md"
PAP=${PAP:-"npx --yes -p private-ai-proxy@0.12.2 pap"}
REPO=https://github.com/Dstack-TEE/private-ai-gateway
# Base KMS root from https://cloud.phala.com/reference-values
KMS_ROOT=02a335aea3df11d46ae0a373d3f26fbd1d208572ecc87e630e618dac693b7af721
# channel, app id (pinned for the custody check), then hosts: the first is verified
# and audited, the rest are compared to it
CHANNELS=(
  "stable 89c51ab856bee41efe78c40309a4deb277a02a0f tee.redpill.ai inference.phala.com api.redpill.ai"
  "rapid 6c752eebdf0bb2333e3fa1fabf3daf5c90a2f3c7 rapid.inference.phala.com venice.phala.com rapid.api.redpill.ai inference-beta.phala.com venice.inference.phala.com"
)

grep -q '<!-- BEGIN auto-status -->' "$DOC" && grep -q '<!-- END auto-status -->' "$DOC" || { echo "markers missing in $DOC" >&2; exit 1; }

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
nonce() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
status() { curl -s -o /dev/null -w '%{http_code}' --max-time 30 "$1"; }
fail() { echo "$*" >&2; return 1; }

# release tags, newest first (the releases list API can lag; tags and asset URLs don't)
git ls-remote --tags --refs "$REPO.git" 'gateway-*' 2>/dev/null | sed 's|.*refs/tags/||' | sort -rV > "$tmp/tags.txt" || true

# Prints one channel row; returns non-zero (with a reason on stderr) if a check can't run.
channel_row() {
  local name=$1 pinned_app_id=$2 primary=$3
  local pv="$tmp/$name-verify.json" rep="$tmp/$name-report.json"

  # 1. Verify live: quote, keyset binding, compose/RTMR3, custody (Base KMS root + pinned app id), channel.
  $PAP verify "https://$primary" --json --accept-subject "app-id:0x$pinned_app_id" \
    --accept-dstack-kms-root-public-key "$KMS_ROOT" > "$pv" 2>/dev/null
  jq -e '.verdict' "$pv" >/dev/null 2>&1 || fail "pap verify gave no verdict for $primary" || return 1
  local verified keyset vcompose vcommit verdict
  verified=$(jq -r '.verdict.verified' "$pv")
  keyset=$(jq -r '.verdict.workload_keyset_digest // empty' "$pv")
  vcompose=$(jq -r '[.. | strings | capture("compose-hash=(?<h>[0-9a-f]{64})").h][0] // empty' "$pv")
  vcommit=$(jq -r '[.. | strings | capture("commit=(?<c>[0-9a-f]{40})").c][0] // empty' "$pv")
  verdict=$(jq -r '.verdict | if .verified then "VERIFIED (\(.passed) pass)" else "NOT VERIFIED (\(.passed) pass, \(.failed) failed)" end' "$pv")

  # 2. Read the remaining fields from a report of the same workload (same keyset and compose).
  curl -sf --max-time 30 "https://$primary/v1/aci/attestation?nonce=$(nonce)" > "$rep" || fail "attestation fetch failed for $primary" || return 1
  ev() { jq -r --arg e "$1" '.attestation.evidence.event_log | fromjson | .[] | select(.event==$e) | .event_payload' "$rep"; }
  local compose os_hash build
  compose=$(ev compose-hash); os_hash=$(ev os-image-hash)
  build=$(jq -r '.attestation.source_provenance.build_output_sha256 // empty' "$rep")
  if [ "$(jq -r .workload_keyset_digest "$rep")" != "$keyset" ] || [ "$compose" != "$vcompose" ]; then
    fail "the report changed between verification and read for $primary (redeploy in progress?)" || return 1
  fi

  # 3. The gateway-<channel>-* release whose measurements.json pins this compose hash.
  local release="" tag
  while read -r tag; do
    curl -sfL --max-time 30 "$REPO/releases/download/$tag/measurements.json" -o "$tmp/m.json" || continue
    if [ "$(jq -r '.app.compose_hash // empty' "$tmp/m.json")" = "$compose" ]; then release=$tag; break; fi
  done < <(grep "^gateway-$name-" "$tmp/tags.txt")
  local release_cell build_cell
  if [ -n "$release" ]; then release_cell="[$release]($REPO/releases/tag/$release)"
  elif [ -s "$tmp/tags.txt" ]; then release_cell="**none found**"
  else release_cell="lookup failed"; fi
  if [ -n "$build" ]; then build_cell="\`${build:0:12}…\`"; else build_cell="not reported"; fi

  # 4. OS: is_dev is pinned by os_image_hash == sha256(sha256sum.txt), which lists metadata.json.
  local os="unresolved" sums meta
  mkdir -p "$tmp/os"
  if curl -sf --max-time 300 "https://download.dstack.org/os-images/mr_${os_hash}.tar.gz" -o "$tmp/os.tgz" \
     && tar -xzf "$tmp/os.tgz" -C "$tmp/os"; then
    sums=$(find "$tmp/os" -name sha256sum.txt | head -1); meta=$(find "$tmp/os" -name metadata.json | head -1)
    if [ -n "$sums" ] && [ -n "$meta" ] && [ "$(sha256sum "$sums" | cut -d' ' -f1)" = "$os_hash" ] \
       && grep -q "$(sha256sum "$meta" | cut -d' ' -f1)" "$sums"; then
      os="$(jq -r '"dstack \(.version), is_dev: \(.is_dev)"' "$meta")"
    fi
  fi
  rm -rf "$tmp/os" "$tmp/os.tgz"

  # 5. Upstream sessions: integrity and claim policy, reported separately.
  local sessions="audit failed"
  if $PAP sessions "https://$primary" --json > "$tmp/sessions.json" 2>/dev/null && [ -s "$tmp/sessions.json" ]; then
    sessions=$(jq -r '.sessions | "\(length) sessions: \(map(select(.integrity_ok)) | length) integrity ok, \(map(select(.accepted)) | length) accepted under the default claim policy"' "$tmp/sessions.json" 2>/dev/null) || sessions="audit failed"
    [ -n "$sessions" ] || sessions="audit failed"
  fi

  # 6. G1: the legacy endpoint for a listed model, a commercial model, and an unknown name.
  local served g1_served g1_unserved g1_fake g1
  served=$(curl -sf --max-time 30 "https://$primary/v1/models" | jq -r '[.data[].id] | sort | .[0] // empty')
  [ -n "$served" ] || fail "empty model catalog on $primary" || return 1
  g1_served=$(status "https://$primary/v1/attestation/report?model=$served&nonce=$(nonce)")
  g1_unserved=$(status "https://$primary/v1/attestation/report?model=anthropic/claude-opus-5&nonce=$(nonce)")
  g1_fake=$(status "https://$primary/v1/attestation/report?model=does/not-exist-xyz&nonce=$(nonce)")
  if [ "$g1_unserved" = 200 ] || [ "$g1_fake" = 200 ]; then g1="❌ attests unserved models"
  elif [ "$g1_served" = 200 ] && [ "$g1_unserved" = 404 ] && [ "$g1_fake" = 404 ]; then g1="✅"
  else g1="⚠️ unexpected status"; fi

  [ "$verified" = true ] || verdict="**$verdict**"
  echo "| $name | [\`${vcommit:0:8}\`]($REPO/commit/$vcommit) | \`${compose:0:12}…\` | $release_cell | $os | $build_cell | $verdict | $sessions | $g1 (listed $g1_served, unserved $g1_unserved, unknown $g1_fake) |"
  echo "$keyset" > "$tmp/$name.keyset"
}

host_row() {
  local name=$1 host=$2 keyset hr="$tmp/h.json" same tee_only models
  keyset=$(cat "$tmp/$name.keyset" 2>/dev/null || true)
  if ! curl -sf --max-time 30 "https://$host/v1/aci/attestation?nonce=$(nonce)" > "$hr"; then
    echo "| $name | \`$host\` | unreachable | | |"; return
  fi
  same=$([ -n "$keyset" ] && [ "$(jq -r .workload_keyset_digest "$hr")" = "$keyset" ] && echo yes || echo "**no**")
  tee_only=$(jq -r '(.service_capabilities // {}) as $c | if ($c | has("tee_only")) then $c.tee_only else "not reported" end' "$hr")
  models=$(curl -sf --max-time 30 "https://$host/v1/models" | jq '.data | length' 2>/dev/null || echo "?")
  echo "| $name | \`$host\` | $same | $tee_only | $models |"
}

channel_rows=""; host_rows=""
for line in "${CHANNELS[@]}"; do
  read -r name pinned_app_id primary others <<< "$line"
  if row=$(channel_row "$name" "$pinned_app_id" "$primary" 2>"$tmp/err"); then
    channel_rows+="$row"$'\n'
  else
    channel_rows+="| $name | **check failed:** $(tr '\n|' ' /' < "$tmp/err") | | | | | | | |"$'\n'
  fi
  for host in $primary $others; do host_rows+="$(host_row "$name" "$host")"$'\n'; done
done

ts=$(date -u +"%Y-%m-%d %H:%MZ")
block="<!-- BEGIN auto-status -->
<!-- regenerated by refresh-live-status.sh; do not hand-edit between these markers -->
### Live status — auto-refreshed ${ts}

Generated by \`refresh-live-status.sh\` from each channel's public endpoints, with no API key. The verifier is Phala's open-source client \`pap\` (Private AI Proxy), so treat this block as the vendor client's output. \`pap verify\` checks the quote, the keyset binding, the compose hash in RTMR3, key custody (Base KMS root from [cloud.phala.com/reference-values](https://cloud.phala.com/reference-values), the channel's app id pinned: \`0x89c51ab8…\` stable, \`0x6c752eeb…\` rapid) and the TLS channel. Source commit and compose come from that verified run; OS and build hash come from a second fetch of the same workload (same keyset and compose). \"Release\" is the published \`gateway-<channel>-*\` release whose \`measurements.json\` pins this compose hash. The build hash is as reported, not rebuilt here. Sessions report integrity and claim policy separately. G1 shows the legacy \`/v1/attestation/report\` status for a listed model, \`anthropic/claude-opus-5\`, and \`does/not-exist-xyz\`.

| Channel | Source | Compose | Release | OS (resolved) | Build output | \`pap verify\` | Sessions | G1 |
|---|---|---|---|---|---|---|---|---|
${channel_rows}
| Channel | Hostname | Same keyset | \`tee_only\` | Models |
|---|---|:-:|:-:|--:|
${host_rows}<!-- END auto-status -->"

awk -v block="$block" '
  /<!-- BEGIN auto-status -->/ { print block; skip=1; next }
  /<!-- END auto-status -->/   { skip=0; next }
  !skip
' "$DOC" > "$DOC.tmp" && mv "$DOC.tmp" "$DOC"

echo "updated $DOC"
