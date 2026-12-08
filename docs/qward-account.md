# Qward Account: design notes

Status: **experimental**. It has not had an external audit. Unit, fuzz and end-to-end tests pass; use testnets or small amounts.

## Goal

A contract wallet whose only authorisation is a hash-based one-time signature. There is no ECDSA key that a
future quantum computer, a leaked seed phrase or a compromised signer could use to move funds. Security
rests only on keccak256 (preimage and second-preimage resistance). Grover's algorithm reduces the
strength of a 256-bit hash to roughly 128 bits against a quantum attacker, which is still out of reach.
No lattice cryptography is used.

## Scheme: Winternitz OTS, w = 16

| Item | Value |
|---|---|
| Chains | 67 (64 message digits + 3 checksum digits) |
| Chain length | 15 steps |
| Hash | `step(x, i, j) = keccak256(abi.encode(seed, x, i * 256 + j))` |
| Public key | `pkHash = keccak256(end_0 ‖ … ‖ end_66)` |
| Signature | 67 × 32 bytes = 2,144 bytes |
| Message | `keccak256(abi.encode(TYPEHASH, chainid, account, nonce, to, value, keccak256(data), gasLimit, nextPkHash))` with `TYPEHASH = keccak256("QwardAccount.execute.v2")` |

- **Digits** are the 64 nibbles of the message hash, high nibble first. The checksum `Σ(15 − d)` (at most 960)
  is appended as 3 nibbles. Raising any message digit lowers the checksum, so a signature for one message
  cannot be walked forward into a signature for another.
- **The per-account seed** and the `(chain, position)` index in every hash keep chains of different accounts
  and positions from being attacked together.
- **Keys are derived from one 32-byte master secret**:
  `secret(k, i) = keccak256(abi.encode(keccak256("qward-wots-sk"), master, k, i))`,
  `seed = keccak256("qward-wots-seed" ‖ master)`.
  The CLI stores only the master (optionally encrypted with Argon2id + XChaCha20-Poly1305), plus a list of
  the messages it signed.

## Contract behaviour (`contracts/src/QwardAccount.sol`)

- `constructor(seed, pkHash_0)`. The deployer pays gas and gets no rights.
- `execute(to, value, data, nextPkHash, signature)`. **Anyone may submit it.**
  1. It rejects `nextPkHash = 0`, so the account can never be bricked.
  2. It verifies the signature against the current `pkHash` and nonce.
  3. It sets `pkHash = nextPkHash` and `nonce += 1` before the call, so re-entry needs the next key.
  4. It makes the call. **A failed inner call does not revert.** The key is consumed and `Executed(success = false)` is emitted.
- **Why a failed call does not revert.** A broadcast signature reveals part of the key. If the transaction could revert, the owner would have to sign a different message with the same key, and two signatures under one Winternitz key allow forgeries. Not reverting means every validly signed message can always be included, and the key rotates.
- `receive()` accepts native currency. Tokens and other contracts, the vault included, are used through `execute`.

## Signing rules (`qward account sign`)

- **A key signs at most one message.**
  - The CLI writes `(index, messageHash)` to the key file, atomically, before the signature is computed.
  - It refuses a different message for an index that has already signed.
  - Asking for the same message again prints the same signature.
- **With `--rpc-url`, the CLI checks the chain first.** It reads the on-chain nonce and `pkHash`, and confirms they come from this key file before signing.
- **Restoring an old backup can drop signatures made after it.** Sign with `--rpc-url` after a restore.

## Costs

| Item | Cost |
|---|---|
| `execute` (simple transfer, measured in Foundry) | about 260k gas for execution, plus about 35k for the 2.2 KB of calldata |
| Deployment | about 470k gas |

An ECDSA transfer costs about 21k gas. The extra cost is the price of not depending on ECDSA.

## Relation to the vault

A Qward Account can be a vault depositor (`test_worksAsVaultDepositor`). Then:

- Both factors of a withdrawal, the account signature and the salt, are hash-based.
- The leaked-key scenarios in the README no longer apply, because there is no EOA key to leak.

## Limits and open points

- **Not externally audited.** The hash-chain construction follows standard WOTS; upstream findings and fixes are in [upstream/audit-2026-12.md](upstream/audit-2026-12.md).
- **The transaction carrying a signature is still paid for by some EOA**, the relayer. If that EOA is compromised, the attacker cannot change what was signed. They can only refuse to submit it, and anyone else can submit it instead.
- **No ERC-4337 support yet.** Robinhood Chain support for an EntryPoint has not been checked. `execute` works with any submitter.
- **No batching, expiry or relayer fee in v1.**
- **Lost master secret or key file means lost funds.** There is no recovery path by design. Use `qward backup`.

## v2: guardian and allowances

Both are changed only by the account calling itself through `execute`, so every change needs a one-time signature.

- **Guardian.** `setGuardian(guardian, home)` sets an address that may call `evacuate(token)`. That call sends the whole ETH (`token = 0`) or token balance to `home` and does nothing else. The guardian cannot pick a destination, change settings or call `execute`. `home` cannot be the account itself, and guardian and home are set or cleared together.
- **Allowances.** `setAllowance(spender, token, recipient, perDay, expiresAt)` lets `spender` call `spend(to, amount)` for up to `perDay` per UTC day, until `expiresAt`, and only to `recipient` if that is non-zero. `perDay = 0` revokes. Spending updates the counter before the transfer, and `spend` and `evacuate` share a reentrancy lock.
- **Why it matters.** A watcher holding the guardian key can react to an unknown announcement or a suspicious transaction without being able to take funds. An agent can pay small amounts without access to the one-time keys.
- **Tests.** Self-call only, guardian limits, settings validation, daily limit and reset, expiry, fixed recipient, revoke, token allowance, reentrancy, and a fuzz test that the total never exceeds the daily limit (`contracts/test/QwardAccount.t.sol`). The end-to-end script exercises an agent spend, an over-limit refusal and a guardian evacuation (`scripts/e2e-anvil.sh`, step 9).
