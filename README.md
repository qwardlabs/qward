# Qward

**Quantum readiness for every chain.** Qward scans any EVM, Bitcoin or Solana address for public keys that are already on-chain, and moves funds (and AI agents) into vaults that answer only to a one-time hash-based signature.

| Part | What it does | Status |
|---|---|---|
| `engine/` | Multi-chain exposure scanner: 7 EVM chains, Bitcoin, Solana. Zero dependencies, runs in the browser and in Node | Working, read-only |
| `web/scan/` | Scanner page (`/scan/`), shareable results, "Share on X" | Working |
| `contracts/` | `QwardAccount` (Winternitz-only smart account, agent allowances, guardian) and `QwardVault` (two-factor withdrawals) for any EVM chain | Tested |
| `solana/qward-vault/` | Solana program: SOL released only by the same Winternitz signature as `QwardAccount` | Host-tested, **not deployed** |
| `cli/` | Rust CLI `qward`: records, WOTS keys and signing, calldata | Tested |
| Bitcoin | Bitcoin Script cannot verify a post-quantum signature today. The engine scores exposure and gives a mitigation plan | Scan + mitigate only |

> No quantum computer can break secp256k1 or Ed25519 today. Qward is future-proofing, not an emergency.
> Status: MVP. Nothing here has had an external audit. Use testnets or amounts you are prepared to lose.

### License

Qward is open source under the MIT license and includes MIT-licensed code from other authors; the full copyright and permission notices are in [LICENSE](LICENSE). Qward is not affiliated with Robinhood.

## Scanner engine

```bash
node engine/src/cli.ts 0xYourAddress           # every EVM chain in engine/src/chains.ts
node engine/src/cli.ts bc1q…                   # Bitcoin (mempool.space API)
node engine/src/cli.ts <solana address> --json # Solana mainnet RPC
cd engine && npm test                          # offline unit tests
```

What it checks:

| Chain | Checks |
|---|---|
| EVM | EOA nonce (key exposed after the first send), EIP-7702 delegation, EIP-1967 / ZeppelinOS / EIP-1167 proxies, `owner()` and proxy admin (EOA or contract), Safe owners and threshold, `ecrecover` (bytecode heuristic), EIP-2612 `permit`, EIP-712, Qward PQ accounts |
| Bitcoin | Address type (P2PKH, P2SH, P2WPKH, P2WSH, P2TR), spent outputs (key revealed), coins left behind a revealed key, Taproot key-in-output |
| Solana | Wallet vs PDA (Ed25519 on-curve check), programs and their upgrade authority, SOL and SPL balances |

Score: 0 (nothing exposed) to 100, worst chain wins; grades A–F. Public RPCs are used by default: put your own endpoints in `engine/src/chains.ts` for production.

## Solana vault

```bash
cd solana/qward-vault && cargo test --release     # host tests, incl. the cross-chain key vector
cargo build-sbf                                    # needs the Solana toolchain (not installed here)
```

Design and instruction layout: [solana/qward-vault/src/lib.rs](solana/qward-vault/src/lib.rs). The Winternitz signature (2,144 bytes) does not fit one Solana transaction, so it is uploaded to a buffer account in chunks, then `Withdraw` verifies it, rotates the key and pays out. Keys come from the same derivation as the CLI, so one master secret can drive accounts on EVM chains and Solana. **Use a different master (or account) per chain**: a Winternitz key must never sign two different messages.

## Two-factor vault

A non-custodial vault for EVM chains where each withdrawal needs **two independent factors**:

1. A transaction signed by the depositor's own account (`msg.sender`).
2. The preimage of the depositor's active `keccak256` commitment: a 32-byte secret salt that stays on the depositor's machine until the moment of withdrawal.

Every withdrawal reveals one salt, increments a per-user nonce and rotates to a new commitment. A leaked account key alone cannot move funds, and a leaked salt alone is useless.

Only hash primitives are used (`keccak256`). There is no server component: salts are generated and stored locally by the Rust CLI.


## Layout

```
engine/      multi-chain quantum exposure scanner (TypeScript, no deps)
solana/      Solana Winternitz vault program (Rust)
contracts/   Foundry project: QwardVault.sol, QwardAccount.sol (experimental), tests, deploy scripts
cli/         Rust CLI `qward`: salt generation, commitment hashing, calldata encoding, WOTS signing
scripts/     e2e-anvil.sh: full flow against a local anvil node
docs/        design notes (qward-account.md)
web/         landing page, /scan/ scanner, /app/ vault dashboard
```

## How it works

Commitment preimage, identical in Solidity and Rust (`abi.encodePacked`):

```
native: keccak256(salt ‖ depositor ‖ recipient ‖ amount ‖ nonce ‖ vault ‖ chainId)          188 bytes
erc20:  keccak256(salt ‖ depositor ‖ recipient ‖ amount ‖ nonce ‖ vault ‖ chainId ‖ token)  208 bytes
```

- **depositor** binds the salt to one account: copying a revealed salt from the mempool into another account's transaction fails.
- **recipient, amount, token** are fixed when the commitment is created, so the withdrawal cannot be redirected.
- **nonce, vault, chainId** prevent replay across withdrawals, deployments and chains.

A withdrawal takes two transactions. First you announce it, then you reveal the salt in a later block:

```
intent: keccak256(abi.encode(salt, recipient, amount, token, nextCommitment, nonce))     token = 0x0 for native
```

The announcement fixes the next commitment before the salt is public. Without it, someone who holds your private key could copy the salt from your pending reveal and resend it with their own next commitment, taking over the remaining balance. A pending announcement cannot be replaced for 24 hours (`INTENT_TTL`).

Contract rules:

| Function | Rule |
|---|---|
| `depositAndCommit(c)` / `depositErc20AndCommit(t, a, c)` / `setCommitment(c)` | Only while the caller has **no** active commitment. An existing commitment can never be overwritten without the preimage. |
| `deposit(expected)` / `depositErc20(t, a, expected)` | Top-up. Reverts unless the active commitment equals `expected`, so a top-up never lands under a commitment you did not make. |
| `announceWithdrawal(intent)` | Step 1 of a withdrawal. Requires an active commitment; cannot replace a pending announcement younger than 24 hours. |
| `withdrawWithSecret(salt, recipient, amount, next)` | Step 2. Checks the preimage, then that it matches an announcement from an earlier block, bumps nonce, rotates to `next`, then transfers. |
| `withdrawErc20WithSecret(token, salt, recipient, amount, next)` | Same for ERC-20. |
| `next = 0x00…00` | Closes the account. Rejected while any balance remains. |

Plain ETH transfers to the vault revert. ERC-20 deposits credit the amount actually received (fee-on-transfer safe). All state-changing functions are guarded against reentrancy and follow checks-effects-interactions.

## Build and test

Requirements: [Foundry](https://book.getfoundry.sh/getting-started/installation) and [Rust](https://www.rust-lang.org/tools/install) (stable).

```bash
# Contracts (forge-std is a git submodule)
git submodule update --init --recursive
cd contracts
forge test        # unit, fuzz and invariant tests

# CLI
cd ../cli
cargo test
cargo build --release        # binary: cli/target/release/qward

# Full flow on a local anvil node
cd ..
bash scripts/e2e-anvil.sh
```

The Rust tests and the Foundry tests `test_crossLanguageVector` / `test_crossLanguageIntentVector` check the same fixed vectors (commitment, intent, selectors and calldata, cross-checked with `cast keccak` / `cast calldata`), so the two implementations cannot drift apart without a test failing.

## Using the CLI

```bash
qward init                       # creates ./.qward/ (contains a .gitignore with *)

# 1. Commit to your first withdrawal (nonce 0 for a new account)
qward commit \
  --depositor 0xYOU --recipient 0xRECIPIENT --amount 1000000000000000000 \
  --nonce 0 --chain-id <CHAIN_ID> --vault 0xVAULT
# -> prints the commitment and the record path; the salt is not printed unless --show-salt

# 2. Deposit and register the commitment
cast send 0xVAULT "depositAndCommit(bytes32)" <COMMITMENT> --value 3ether \
  --rpc-url $ROBINHOOD_RPC_URL --account <keystore>

# 3. Optionally check the record against the on-chain value
qward verify --record .qward/records/<file>.json \
  --expected $(cast call 0xVAULT "commitments(address)(bytes32)" 0xYOU --rpc-url $ROBINHOOD_RPC_URL)

# 4. Withdraw, creating the record for the next withdrawal (nonce + 1) in one step
qward encode-withdraw --record .qward/records/<file>.json \
  --next-recipient 0xRECIPIENT --next-amount 2000000000000000000
# -> prints two calldatas: send the announcement, wait until it is mined, then the reveal
cast send 0xVAULT <ANNOUNCE_CALLDATA> --rpc-url $ROBINHOOD_RPC_URL --account <keystore>
cast send 0xVAULT <CALLDATA> --rpc-url $ROBINHOOD_RPC_URL --account <keystore>

# Top up later (pass the commitment you expect to be active):
cast send 0xVAULT "deposit(bytes32)" <ACTIVE_COMMITMENT> --value 1ether \
  --rpc-url $ROBINHOOD_RPC_URL --account <keystore>

# Last withdrawal (empties the balance):
qward encode-withdraw --record <next-record.json> --close
```

### Checking state on-chain

```bash
export QWARD_RPC_URL=$ROBINHOOD_RPC_URL
qward status --record .qward/records/<file>.json
# or: qward status --vault 0xVAULT --depositor 0xYOU [--token 0xTOKEN]
```

Shows the on-chain commitment, nonce, balances and any pending announcement. With `--record` it also reports whether that record is ready to use (chain id, commitment and nonce match, balance covers the amount). It only makes read calls (`eth_chainId`, `eth_getCode`, `eth_call`) and never needs the salt or password.

### Dry-running a transaction

```bash
qward simulate --from 0xYOU --to 0xVAULT --data <announce_calldata or calldata>
```

Runs the call with `eth_call` against the latest block and prints either a gas estimate or the reason it would revert, in plain words (for example `NoAnnouncement: no announcement yet: send step 1 (announceWithdrawal) first`). Nothing is signed or sent. Right after an announcement, simulate the reveal once the next block exists. For a reveal, `simulate` refuses to send anything to the RPC until the announcement is on chain, and refuses again when less than 2 hours of its 24-hour window remain (chain time). `status --json` reports `reveal_deadline` and `reveal_window_closing`, and `status --record` warns when the record's recipient is a contract.

### Watching your vault account

```bash
qward watch --record .qward/records/<file>.json            # follow new blocks
qward watch --vault 0xVAULT --depositor 0xYOU --from-block N --once   # scan history once
```

Lists deposits, announcements, withdrawals and commitment changes for one depositor (`eth_getLogs`, read-only). Every intent produced by `encode-withdraw` is appended to `.qward/intents.jsonl`; an announcement whose intent is not in that file is marked `created_by_this_cli=false`. If you did not send it, someone else may hold your key. They still cannot withdraw without the salt, but a pending announcement blocks a new one for 24 hours. With `--once` the command exits non-zero when it finds such an announcement, so it can run from cron. Announcements made in the web app are not in that file: pass their intents with `--known-intent 0x…` (repeatable; `qward status` shows a pending one).

### Backup and restore

```bash
qward backup --out qward-backup.json
qward --state-dir .qward restore --file qward-backup.json [--dry-run]
```

`backup` packs every record and account key into one file encrypted with a password (Argon2id + XChaCha20-Poly1305). Records that were already encrypted stay encrypted inside it, under their own password. `restore` checks the bundle, writes missing files and never overwrites an existing one. Keep the backup offline; losing both the state dir and the backup means losing access to the deposit.

**Split backup (Shamir).** `--shares 3 --threshold 2` writes three share files instead of one backup; any two rebuild it, one alone reveals nothing. Keep them in different places.

```bash
qward backup --out shares/ --shares 3 --threshold 2
qward restore --shares shares/a.json shares/c.json
```

**Decoy and duress password.** `--decoy-state-dir <dir>` stores a second, harmless set of records under a separate duress password (`QWARD_DURESS_PASSWORD` or a prompt). Opening the backup with the duress password restores the decoy; the real password restores the real data. Every v2 backup has two equal-size slots, so a backup without a decoy looks the same as one with a decoy.

### Reading a transaction before you sign it

```bash
qward explain --to 0xVAULT_OR_ACCOUNT --data 0x… [--value wei]
```

Describes vault calls, Qward Account calls (including the call inside `execute`) and ERC-20 transfers and approvals in plain words, and lists warnings such as "this reveals the secret salt" or "unlimited approval". Unknown calls are reported as unknown. Works offline. The web app shows the same kind of description before each wallet prompt.

### Encrypting records

Add `--encrypt` to `commit` (or to `encode-withdraw`) to store the salt encrypted with a password: Argon2id (64 MiB, 3 passes) derives the key, XChaCha20-Poly1305 encrypts the salt, and the ciphertext is bound to the record's commitment. Public fields (vault, nonce, commitment…) stay readable so `status` works without the password.

The password is read from `QWARD_PASSWORD` if set, otherwise prompted. A next record created from an encrypted one is encrypted with the same password automatically. There is no password recovery: a forgotten password is the same as a lost record.

### Other options

`--token <addr>` on `commit` / `--next-token` on `encode-withdraw` for ERC-20, `--next-commitment 0x…` to use a commitment created elsewhere, `--json` for machine-readable output, `--state-dir` to keep records somewhere else (e.g. an encrypted volume).

The CLI never signs or sends transactions. It only prints calldata, so you can sign with `cast`, a hardware wallet or any other signer.

## Qward Account (experimental)

A contract wallet controlled only by one-time hash-based signatures (Winternitz, keccak256). It has no ECDSA key, so it does not depend on elliptic-curve cryptography, which large quantum computers are expected to break. Design, costs and limits: [docs/qward-account.md](docs/qward-account.md).

```bash
qward --encrypt account new --name main          # prints seed and initial pk hash
cd contracts && SEED=0x… PK_HASH=0x… forge script script/DeployAccount.s.sol --rpc-url robinhood --broadcast --account deployer
cast send 0xACCOUNT --value 1ether …               # fund it

qward account sign --name main --account 0xACCOUNT --chain-id <id> --rpc-url $RPC \
  --to 0xRECIPIENT --value 100000000000000000 [--data 0x…]
cast send 0xACCOUNT <calldata> --rpc-url $RPC --account any-funded-eoa
qward account status --name main --account 0xACCOUNT --rpc-url $RPC
```

- **Each key signs exactly one message.** The CLI records the message before printing the signature, and refuses a second, different message for the same key. The account rotates to the next key on every execution.
- **Anyone can submit the calldata** (your own EOA or a relayer). Nothing that was signed can be changed by the submitter.
- **A failed inner call still uses up the key**, so a signed message can always be included.
- **Back up the key file** with `qward backup`. After restoring an older backup, sign with `--rpc-url` so the CLI starts from the on-chain nonce.
- **It costs more gas than an ECDSA transfer:** about 260k gas plus 2.2 KB of calldata per execution.
- **It can be a vault depositor.** Then both factors of a vault withdrawal are hash-based.

**Guardian and allowances (account v2).** Both are set through `execute`, i.e. with a one-time signature, as a call from the account to itself:

```bash
# guardian 0xG may only move everything to your cold address 0xHOME
qward account sign --name main --account 0xACCOUNT --chain-id <id> --rpc-url $RPC \
  --to 0xACCOUNT --data $(cast calldata "setGuardian(address,address)" 0xG 0xHOME)

# an agent may spend up to 0.1 ETH per day, only to 0xSHOP, for 30 days
qward account sign … --to 0xACCOUNT --data $(cast calldata \
  "setAllowance(address,address,address,uint128,uint64)" 0xAGENT 0x0000000000000000000000000000000000000000 0xSHOP 100000000000000000 $(( $(date +%s) + 30*86400 )))
```

- The guardian can call `evacuate(token)` and nothing else: it sends the whole ETH or token balance to `home`. A watcher (`qward watch`, a script, a person) holding the guardian key can therefore react to danger without being able to steal.
- A spender calls `spend(to, amount)`; the contract enforces the daily limit (UTC days), the expiry and the optional fixed recipient. `perDay = 0` revokes.
- Accounts deployed before v2 do not have these functions; deploy a new account to use them.

## Deployments

| Network | Contract | Address | Source |
|---|---|---|---|
| Robinhood Chain mainnet (4663) | QwardVault | [`0xC7FcF9965eed6E36b9E3E70C33C976e381d41B37`](https://robinhoodchain.blockscout.com/address/0xC7FcF9965eed6E36b9E3E70C33C976e381d41B37) | Sourcify exact match |

Qward Labs has not deployed `QwardVault` under its own name yet. Until it does, the app points at this earlier deployment of the same vault logic (no owner, no admin functions; tx `0xb95dfb701f59658cb55b7488618033bb2bc93fbaab165703d81ab1f5f446f518`). To switch, deploy with `script/Deploy.s.sol`, then set the new address in `web/src/config.ts` and in this table.

```bash
qward status --vault 0xC7FcF9965eed6E36b9E3E70C33C976e381d41B37 --depositor 0xYOU --rpc-url https://rpc.mainnet.chain.robinhood.com
```

Anyone can check that a deployed vault runs this logic by comparing its code with a local build (after the rename only the trailing metadata hash differs from the earlier deployment):

```bash
cast keccak $(cast code 0xC7FcF9965eed6E36b9E3E70C33C976e381d41B37 --rpc-url https://rpc.mainnet.chain.robinhood.com)
cd contracts && cast keccak $(forge inspect src/QwardVault.sol:QwardVault deployedBytecode)
```

Qward Accounts are personal: each user deploys their own (see above).

## Releases

Pushing a version tag (`v*`) builds the CLI for Linux, macOS and Windows and publishes the binaries with a `SHA256SUMS` file (`.github/workflows/release.yml`). Verify a download before running it:

```bash
sha256sum -c SHA256SUMS --ignore-missing                                   # the file is intact
gh attestation verify qward-linux-x86_64 --repo qwardlabs/qward     # it was built by this repository's CI from the tagged commit
```

The attestation is signed by GitHub (Sigstore) and names the workflow and commit that produced the binary, so a file uploaded by hand would fail the check. Building from source is always possible and is the recommended path until an external audit is done.

## Deploying to Robinhood Chain

Take the RPC URL and chain ID from the official Robinhood Chain documentation, then:

```bash
cd contracts
export ROBINHOOD_RPC_URL=<rpc url>
cast wallet import deployer --interactive        # stores the key in an encrypted keystore
forge script script/Deploy.s.sol --rpc-url robinhood --broadcast --account deployer
```

Verify the source on the chain's block explorer and use the deployed address as `--vault`.

## Security review

No part of Qward has had an external audit. The contracts have unit, fuzz and invariant tests; the scanner engine and the Solana program are newer and less tested. Get an external audit before holding real value.

## Operational notes

- **Back up `.qward/records/`.** Losing the record for your active commitment means losing access to the funds: there is no admin, no recovery and no way to reset a commitment without its preimage.
- Records are JSON files, with the salt in plain text unless `--encrypt` is used. On Unix they are created with mode `0600`; on Windows they inherit the folder's permissions, so keep the state directory in a private location.
- Run `qward status --record <file>` before sending a withdrawal; `ready_to_withdraw: yes` means the transaction will pass the preimage check.
- A salt is revealed when its withdrawal transaction is broadcast. That is expected: it is bound to your address and is single-use. Do not share an active salt before that.
- The commitment fixes recipient and amount ahead of time. If plans change, withdraw the committed amount and set the next commitment to what you need.
- Before creating the next record, check the current nonce: `cast call 0xVAULT "nonces(address)(uint256)" 0xYOU`.
- Check the announcement before you send it. A wrong one blocks a new announcement for 24 hours; after that it can be replaced.
- If your private key leaks, the announcement stops the attacker from swapping the next commitment, but they can still block you: they can replace your reveal transaction (same nonce, higher fee) or post a junk announcement, and repeat that every 24 hours, so the freeze can last indefinitely. They cannot withdraw without the salt. If they keep replacing your reveal for the full 24 hours, the salt is public and they can announce their own withdrawal, so move the funds as soon as you can.
- **Reveal well inside the 24-hour window.** The window is counted from the announcement. A reveal that lands late or reverts makes the salt public; once the window ends, a holder of your wallet key could announce their own withdrawal. The web app refuses a reveal in the last 2 hours and `qward status` prints the deadline. If you are close to it, wait for the window to end and announce again.
- **One commitment covers all your balances in the vault.** It fixes one asset, recipient and amount. If that exact withdrawal can never succeed (a recipient contract that rejects ETH, a token that blacklists the recipient or the vault, a token whose balance shrinks), every balance behind it stays locked. Commit to an ordinary wallet address you control, prefer ETH or well-behaved tokens, and simulate the reveal (`qward simulate`, or the web app does it for you) before relying on it.
- Tokens or ETH sent to the vault outside `deposit` cannot be recovered. The vault does not reject a zero recipient on chain; the CLI and the web app do.
- The CLI refuses the zero address as recipient or token. Records with Argon2 parameters above 512 MiB, 10 passes or 4 lanes are rejected when read.
- Rebasing tokens and tokens whose `balanceOf` changes on its own are not supported: balances are recorded at deposit time.

## License

MIT

## Web app

[qwardlabs.com/app](https://qwardlabs.com/app/) is a static page (no backend) that talks to Robinhood Chain mainnet through the public RPC and your browser wallet.

- **Status:** commitment, nonce, balance and pending announcement for any address; a record file can be checked against the chain with its public fields only.
- **Activity:** the vault's events (deposits, announcements, withdrawals, commitment changes) drawn as a graph, with value locked and per-group counts.
- **Deposit:** the salt is generated in the browser (`crypto.getRandomValues`), the record is downloaded before anything is sent, and the deposit button stays disabled until you confirm you saved it. Optional password encryption uses the CLI's scheme (Argon2id 64 MiB + XChaCha20-Poly1305, bound to the commitment), so records move freely between the app and `qward`.
- **Withdraw:** load the record (and password), choose the next record or close, then announce and reveal. Every transaction is simulated first and reverts are explained in plain words. If the page is closed after the announcement, loading the current and the next record resumes at step 2.
- **Wallets:** browser wallets via EIP-6963, and phone wallets via WalletConnect (QR code). With WalletConnect the wallet only receives `eth_sendTransaction` requests; reads go to the public RPC and telemetry is turned off. The wallet must have Robinhood Chain (4663) added.
- Native ETH only in the app; ERC-20 and Qward Account stay in the CLI.

Hashing, records and encryption live in `web/src/app/core.ts` and are tested against the Rust CLI's vectors and a CLI-encrypted record (`npm test`). `scripts/web-e2e-anvil.sh` runs the app's chain logic against the real contract on anvil, including a record made in the browser being opened by the CLI.

## Desktop app

`desktop/` packages the same web app in a native window with [Tauri](https://tauri.app) (Windows, macOS, Linux). It loads the bundled files, not the website, and signs through a phone wallet over WalletConnect, because browser extensions do not exist in a desktop window.

- The Rust shell (`desktop/src-tauri/src/lib.rs`) adds two commands only: `save_text` (native "Save as" for a record, never overwrites a file, 0600 on Unix) and `open_url` (opens https links in the system browser). It holds no keys and sends no transactions.
- The window's Content-Security-Policy allows only the Robinhood Chain RPC and the WalletConnect relay.
- Downloads: the installers in [Releases](https://github.com/qwardlabs/qward/releases) (`.exe`/`.msi`, `.dmg`, `.AppImage`/`.deb`), with SHA256SUMS and build attestations. They are not code-signed: Windows SmartScreen asks once (More info, Run anyway); on macOS open it with right-click, Open, or run `xattr -dr com.apple.quarantine /Applications/Qward.app`.

Build it yourself:

```bash
cd web && npm ci && VITE_WC_PROJECT_ID=<your WalletConnect Cloud project id> npm run build
cd ../desktop && node ../web/node_modules/@tauri-apps/cli/tauri.js build
```

Linux needs `libwebkit2gtk-4.1-dev`; Windows uses the WebView2 runtime that ships with Windows 10/11.

## Website (local)

The landing page and the app live in `web/` (Vite + TypeScript, no tracking). The token address and buy link come from `/token.json`, written by the admin panel; `web/src/config.ts` is the fallback when that file is absent.

```bash
cd web
npm install
npm run dev        # http://127.0.0.1:5173 (app at /app/)
npm test           # unit tests against CLI vectors
npm run build      # static output in web/dist
```

## Admin panel

`/admin/` sets the token address and buy link shown on the site, and has a buyback panel. It is not part of the desktop app.

- **Server:** `deploy/admin/server.mjs` (Node 22, no dependencies), run by systemd as `qward-admin` on 127.0.0.1:8797 behind nginx (`/api/admin/`). It writes `/var/lib/qward-admin/token.json`, which nginx serves at `/token.json`.
- **Login:** one access password, stored only as a scrypt hash in `/etc/qward-admin/secret.json` (make one with `node deploy/admin/hash-password.mjs <password-file> secret.json`). Sessions are HttpOnly, SameSite=Strict cookies for 2 hours. An IP is locked for 15 minutes after 5 wrong passwords, and all logins after 30 wrong passwords in an hour. POST requests must come from the site's own origin.
- **CA check:** the server only accepts a token whose `launchFactory()` is the launchpad factory (`0x7ed598bc…ec7e`) and whose `curve()` points back at it.
- **Buyback:** runs in the browser with your own wallet. It calls `buy(quoteIn, minTokensOut, recipient)` on the token's launchpad bonding curve, after an `eth_call` quote, with the connected wallet as recipient and a slippage floor. Once the token has graduated to Uniswap v4 the panel points to launchpad instead.
- **Tests:** `node --test deploy/admin/server.test.mjs` (reads mainnet, writes nothing on chain).
