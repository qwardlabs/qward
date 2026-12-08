#!/usr/bin/env bash
# Runs the web app's chain flow (web/src/app/flow.anvil.test.ts) against a local anvil node.
# Usage: (cd cli && cargo build) && bash scripts/web-e2e-anvil.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RPC=http://127.0.0.1:8598
anvil --port 8598 > /dev/null 2>&1 &
APID=$!; trap 'kill $APID 2>/dev/null || true' EXIT
for i in $(seq 50); do cast chain-id --rpc-url $RPC >/dev/null 2>&1 && break; sleep 0.2; done
PK=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80   # anvil dev key #0
cd "$ROOT/contracts"
VAULT=$(forge create src/QwardVault.sol:QwardVault --rpc-url $RPC --private-key $PK --broadcast | grep "Deployed to" | awk '{print $3}')
CLI="$ROOT/cli/target/debug/qward"; [ -x "$CLI" ] || CLI="$CLI.exe"
cd "$ROOT/web"
QWARD_E2E_RPC=$RPC QWARD_E2E_VAULT=$VAULT QWARD_E2E_CLI="$CLI" npx vitest run src/app/flow.anvil.test.ts
