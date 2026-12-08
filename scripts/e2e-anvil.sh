#!/usr/bin/env bash
# End-to-end on a local anvil chain:
#   deploy -> encrypted commit -> deposit -> status -> simulate -> announce -> reveal -> close -> replay and hijack checks
#   -> watch -> Qward Account (WOTS keys, relayed) -> backup/restore -> guardian + allowance -> shares + decoy backup.
# Usage: (cd cli && cargo build) && bash scripts/e2e-anvil.sh [work-dir]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; WORK="${1:-$(mktemp -d)}"
mkdir -p "$WORK"
RPC=http://127.0.0.1:8599
anvil --port 8599 --chain-id 46630 > "$WORK/anvil.log" 2>&1 &
APID=$!; trap 'kill $APID 2>/dev/null || true' EXIT
for i in $(seq 50); do cast chain-id --rpc-url $RPC >/dev/null 2>&1 && break; sleep 0.2; done

PK=$(grep -A6 "Private Keys" "$WORK/anvil.log" | grep -oE '0x[0-9a-f]{64}' | head -1)
ME=$(cast wallet address "$PK")
BOB=0x000000000000000000000000000000000000B0b0
field() { sed -E "s/.*\"$1\":\"?([^\",}]*)\"?.*/\1/" | sed 's/\\\\/\\/g'; }
fail() { echo "FAIL: $*"; exit 1; }
expect_eq() { [ "$1" = "$2" ] || fail "$3: expected '$2', got '$1'"; }

cd "$ROOT/contracts"
VAULT=$(forge create src/QwardVault.sol:QwardVault --rpc-url $RPC --private-key "$PK" --broadcast | grep "Deployed to" | awk '{print $3}')
echo "vault=$VAULT depositor=$ME"
HG() { "$ROOT/cli/target/debug/qward" --state-dir "$WORK/state" "$@"; }
export QWARD_PASSWORD="e2e-test-password"
export QWARD_RPC_URL=$RPC

# [1] encrypted commit + deposit
OUT=$(HG --json --encrypt commit --depositor $ME --recipient $BOB --amount 1000000000000000000 --nonce 0 --chain-id 46630 --vault $VAULT)
C0=$(echo "$OUT" | field commitment); R0=$(echo "$OUT" | field record)
grep -q secret_salt "$R0" && fail "plain salt written to encrypted record"
grep -q encrypted_salt "$R0" || fail "record not encrypted"
QWARD_PASSWORD=wrong HG verify --record "$R0" >/dev/null 2>&1 && fail "wrong password accepted"
HG commit --depositor $ME --recipient 0x0000000000000000000000000000000000000000 --amount 1 --nonce 0 --chain-id 46630 --vault $VAULT >/dev/null 2>&1 && fail "zero recipient accepted"
cast send $VAULT "depositAndCommit(bytes32)" $C0 --value 3ether --rpc-url $RPC --private-key "$PK" >/dev/null
echo "[1] deposited 3 ETH, encrypted record, wrong password rejected"

# [2] status against the chain
ST=$(HG --json status --record "$R0")
expect_eq "$(echo "$ST" | field ready_to_withdraw)" "true" "status ready_to_withdraw"
expect_eq "$(echo "$ST" | field native_balance)" "3000000000000000000" "status native_balance"
HG verify --record "$R0" --expected "$(cast call $VAULT 'commitments(address)(bytes32)' $ME --rpc-url $RPC)" >/dev/null
echo "[2] status: ready_to_withdraw=true, balance 3 ETH"

# [3] withdraw 1 ETH in two steps, rotate to an (automatically encrypted) next record
ENC=$(HG --json encode-withdraw --record "$R0" --next-recipient $BOB --next-amount 2000000000000000000)
CD=$(echo "$ENC" | field calldata); AN=$(echo "$ENC" | field announce_calldata); R1=$(echo "$ENC" | field next_record)
INTENT=$(echo "$ENC" | field intent)
grep -q encrypted_salt "$R1" || fail "next record not encrypted"
SIM=$(HG --json simulate --from $ME --to $VAULT --data "$CD" 2>&1 || true)
echo "$SIM" | grep -q "Announce first" || fail "simulate sent a reveal before the announcement: $SIM"
expect_eq "$(HG --json simulate --from $ME --to $VAULT --data "$AN" | field ok)" "true" "simulate announce"
if cast send $VAULT "$CD" --rpc-url $RPC --private-key "$PK" >"$WORK/early.log" 2>&1; then fail "reveal without announcement succeeded"; fi
cast send $VAULT "$AN" --rpc-url $RPC --private-key "$PK" >/dev/null
cast rpc evm_mine --rpc-url $RPC >/dev/null
expect_eq "$(HG --json simulate --from $ME --to $VAULT --data "$CD" | field ok)" "true" "simulate reveal"
expect_eq "$(HG --json status --record "$R0" | field pending_intent)" "$INTENT" "status pending_intent"
# Key holder copies the salt but swaps in their own next commitment: must revert.
HIJACK="${CD:0:$((${#CD}-64))}$(printf 'ab%.0s' $(seq 32))"
if cast send $VAULT "$HIJACK" --rpc-url $RPC --private-key "$PK" >"$WORK/hijack.log" 2>&1; then fail "hijacked next commitment accepted"; fi
cast send $VAULT "$CD" --rpc-url $RPC --private-key "$PK" >/dev/null
expect_eq "$(cast balance $BOB --rpc-url $RPC)" "1000000000000000000" "bob after first withdrawal"
expect_eq "$(HG --json status --record "$R0" | field nonce_matches)" "false" "old record is stale"
expect_eq "$(HG --json status --record "$R1" | field ready_to_withdraw)" "true" "next record ready"
echo "[3] reveal before announce reverted, hijacked next commitment reverted, withdrew 1 ETH, next record ready"

# [4] close the account
ENC2=$(HG --json encode-withdraw --record "$R1" --close)
cast send $VAULT "$(echo "$ENC2" | field announce_calldata)" --rpc-url $RPC --private-key "$PK" >/dev/null
cast send $VAULT "$(echo "$ENC2" | field calldata)" --rpc-url $RPC --private-key "$PK" >/dev/null
expect_eq "$(cast balance $BOB --rpc-url $RPC)" "3000000000000000000" "bob after close"
expect_eq "$(cast balance $VAULT --rpc-url $RPC)" "0" "vault empty"
echo "[4] closed: bob=3 ETH, vault=0"

# [5] replay must revert
if cast send $VAULT "$CD" --rpc-url $RPC --private-key "$PK" >"$WORK/replay.log" 2>&1; then fail "replay succeeded"; fi
echo "[5] replay reverted"

# [6] watch: our own announcements are recognised; a stranger's intent is flagged
HG watch --once --vault $VAULT --depositor $ME --from-block 0 >"$WORK/watch.log" || fail "watch flagged our own announcements"
grep -q "created_by_this_cli=true" "$WORK/watch.log" || fail "watch did not list our announcement"
PK2=$(grep -A6 "Private Keys" "$WORK/anvil.log" | grep -oE '0x[0-9a-f]{64}' | sed -n 2p)
ME2=$(cast wallet address "$PK2")
cast send $VAULT "depositAndCommit(bytes32)" 0x$(printf '11%.0s' $(seq 32)) --value 1ether --rpc-url $RPC --private-key "$PK2" >/dev/null
cast send $VAULT "announceWithdrawal(bytes32)" 0x$(printf '22%.0s' $(seq 32)) --rpc-url $RPC --private-key "$PK2" >/dev/null
if HG watch --once --vault $VAULT --depositor $ME2 --from-block 0 >"$WORK/watch2.log" 2>&1; then fail "unknown announcement not flagged"; fi
grep -q "created_by_this_cli=false" "$WORK/watch2.log" || fail "watch output missing the flag"
echo "[6] watch: own announcements recognised, unknown announcement flagged"


# [7] Qward Account: hash-based one-time keys, submitted by another address
AN_OUT=$(HG --json --encrypt account new --name e2e)
SEED=$(echo "$AN_OUT" | field seed); PK0=$(echo "$AN_OUT" | field initial_pk_hash)
cd "$ROOT/contracts"
ACCT=$(forge create src/QwardAccount.sol:QwardAccount --rpc-url $RPC --private-key "$PK" --broadcast --constructor-args $SEED $PK0 | grep "Deployed to" | awk '{print $3}')
cast send $ACCT --value 2ether --rpc-url $RPC --private-key "$PK" >/dev/null
CAROL=0x000000000000000000000000000000000000CA20
S1=$(HG --json account sign --name e2e --account $ACCT --chain-id 46630 --to $CAROL --value 500000000000000000)
expect_eq "$(echo "$S1" | field nonce)" "0" "first account nonce"
HG account sign --name e2e --account $ACCT --chain-id 46630 --to $CAROL --value 1 >/dev/null 2>&1 && fail "key 0 signed a second message"
expect_eq "$(HG --json account sign --name e2e --account $ACCT --chain-id 46630 --to $CAROL --value 500000000000000000 | field repeat)" "true" "same message re-printed"
SIG1=$(echo "$S1" | field calldata)
cast send $ACCT "$SIG1" --rpc-url $RPC --private-key "$PK2" >/dev/null
expect_eq "$(cast balance $CAROL --rpc-url $RPC)" "500000000000000000" "carol after account transfer"
if cast send $ACCT "$SIG1" --rpc-url $RPC --private-key "$PK2" >/dev/null 2>&1; then fail "account signature replayed"; fi
expect_eq "$(HG --json account status --name e2e --account $ACCT | field key_matches)" "true" "account key matches"
S2=$(HG --json account sign --name e2e --account $ACCT --chain-id 46630 --to $CAROL --value 250000000000000000)
expect_eq "$(echo "$S2" | field nonce)" "1" "second account nonce"
cast send $ACCT "$(echo "$S2" | field calldata)" --rpc-url $RPC --private-key "$PK" >/dev/null
expect_eq "$(cast balance $CAROL --rpc-url $RPC)" "750000000000000000" "carol after second transfer"
expect_eq "$(cast call $ACCT 'nonce()(uint256)' --rpc-url $RPC)" "2" "account nonce on chain"
grep -q '"master"' "$WORK/state/accounts/e2e.json" && fail "plain master secret written to encrypted key file"
echo "[7] account: 2 transfers via WOTS keys, relayer submitted, key reuse refused, replay reverted"

# [8] backup and restore (records and account key) into an empty state dir
HG backup --out "$WORK/backup.json" >/dev/null
grep -q secret_salt "$WORK/backup.json" && fail "backup contains a plain salt"
QWARD_PASSWORD=wrong "$ROOT/cli/target/debug/qward" --state-dir "$WORK/restored" restore --file "$WORK/backup.json" >/dev/null 2>&1 && fail "backup opened with wrong password"
"$ROOT/cli/target/debug/qward" --state-dir "$WORK/restored" restore --file "$WORK/backup.json" >/dev/null
diff -r "$WORK/state/records" "$WORK/restored/records" >/dev/null || fail "restored records differ"
diff -r "$WORK/state/accounts" "$WORK/restored/accounts" >/dev/null || fail "restored account key differs"
"$ROOT/cli/target/debug/qward" --state-dir "$WORK/restored" verify --record "$WORK/restored/records/$(basename "$R1")" >/dev/null
echo "[8] backup/restore: records and account key identical, wrong password rejected"

# [9] Qward Account v2: guardian evacuates home, agent spends within a daily allowance
HOME_ADDR=0x0000000000000000000000000000000000000E0E
AGENT_PK=$(grep -A6 "Private Keys" "$WORK/anvil.log" | grep -oE '0x[0-9a-f]{64}' | sed -n 3p)
AGENT=$(cast wallet address "$AGENT_PK")
SET_A=$(cast calldata "setAllowance(address,address,address,uint128,uint64)" $AGENT 0x0000000000000000000000000000000000000000 $CAROL 100000000000000000 $(( $(date +%s) + 86400 )))
HG explain --to $ACCT --data "$(HG --json account sign --name e2e --account $ACCT --chain-id 46630 --to $ACCT --data $SET_A | field calldata)" | grep -q "per day" || fail "explain did not describe the allowance"
cast send $ACCT "$(HG --json account sign --name e2e --account $ACCT --chain-id 46630 --to $ACCT --data $SET_A | field calldata)" --rpc-url $RPC --private-key "$PK" >/dev/null
cast send $ACCT "spend(address,uint256)" $CAROL 60000000000000000 --rpc-url $RPC --private-key "$AGENT_PK" >/dev/null
if cast send $ACCT "spend(address,uint256)" $CAROL 60000000000000000 --rpc-url $RPC --private-key "$AGENT_PK" >/dev/null 2>&1; then fail "agent exceeded its daily limit"; fi
expect_eq "$(cast balance $CAROL --rpc-url $RPC)" "810000000000000000" "carol after agent spend"
SET_G=$(cast calldata "setGuardian(address,address)" $ME2 $HOME_ADDR)
cast send $ACCT "$(HG --json account sign --name e2e --account $ACCT --chain-id 46630 --to $ACCT --data $SET_G | field calldata)" --rpc-url $RPC --private-key "$PK" >/dev/null
if cast send $ACCT "evacuate(address)" 0x0000000000000000000000000000000000000000 --rpc-url $RPC --private-key "$AGENT_PK" >/dev/null 2>&1; then fail "non-guardian evacuated"; fi
LEFT=$(cast balance $ACCT --rpc-url $RPC)
cast send $ACCT "evacuate(address)" 0x0000000000000000000000000000000000000000 --rpc-url $RPC --private-key "$PK2" >/dev/null
expect_eq "$(cast balance $HOME_ADDR --rpc-url $RPC)" "$LEFT" "home after evacuation"
expect_eq "$(cast balance $ACCT --rpc-url $RPC)" "0" "account after evacuation"
echo "[9] account v2: agent spent within its daily limit, over-limit refused, guardian evacuated $LEFT wei home"

# [10] split backup (2 of 3 shares) and decoy backup with a duress password
HG backup --out "$WORK/shares" --shares 3 --threshold 2 >/dev/null
S=( "$WORK"/shares/*.json )
[ ${#S[@]} -eq 3 ] || fail "expected 3 share files"
"$ROOT/cli/target/debug/qward" --state-dir "$WORK/r2" restore --shares "${S[0]}" >/dev/null 2>&1 && fail "one share was enough"
"$ROOT/cli/target/debug/qward" --state-dir "$WORK/r2" restore --shares "${S[2]}" "${S[0]}" >/dev/null
diff -r "$WORK/state/records" "$WORK/r2/records" >/dev/null || fail "records from shares differ"
mkdir -p "$WORK/decoy/records"
QWARD_DURESS_PASSWORD="duress-pass" HG backup --out "$WORK/decoy-backup.json" --decoy-state-dir "$WORK/decoy" >/dev/null
QWARD_PASSWORD="duress-pass" "$ROOT/cli/target/debug/qward" --state-dir "$WORK/r3" --json restore --file "$WORK/decoy-backup.json" | grep -q '"restored":0' || fail "duress password did not open the empty decoy"
"$ROOT/cli/target/debug/qward" --state-dir "$WORK/r4" restore --file "$WORK/decoy-backup.json" >/dev/null
diff -r "$WORK/state/records" "$WORK/r4/records" >/dev/null || fail "real password did not restore the real records"
echo "[10] backup: 2-of-3 shares restore (1 share refused), duress password opens the decoy, real password the real data"

# [11] reveal window (audit V-2): 23 h after an announcement the CLI refuses to simulate a reveal
cast rpc evm_increaseTime 82800 --rpc-url $RPC >/dev/null && cast rpc evm_mine --rpc-url $RPC >/dev/null
expect_eq "$(HG --json status --vault $VAULT --depositor $ME2 | field reveal_window_closing)" "true" "status reveal_window_closing"
LATE=$(cast calldata "withdrawWithSecret(bytes32,address,uint256,bytes32)" 0x$(printf '11%.0s' $(seq 32)) $BOB 1 0x$(printf '44%.0s' $(seq 32)))
if HG simulate --from $ME2 --to $VAULT --data $LATE >"$WORK/late.log" 2>&1; then fail "late reveal was simulated"; fi
grep -q "about to end" "$WORK/late.log" || fail "late reveal refusal message missing"
echo "[11] reveal window: status marks it closing, simulate refuses a reveal in the last 2 hours"
echo "E2E OK"
