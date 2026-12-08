//! Winternitz one-time signatures (w = 16, n = 32), hash-only (keccak256).
//! Byte-for-byte the same scheme as `QwardAccount.sol` and `cli/src/wots.rs`:
//!
//! ```text
//! step(x, i, j)  = keccak256(seed || x || u256(i * 256 + j))
//! chain i        : x_0 = secret, x_{j+1} = step(x_j, i, j), public end x_15
//! pk_hash        = keccak256(x_15 of chains 0..66)
//! digits(m)      = 64 nibbles of m (high first) + 3 nibbles of checksum sum(15 - d)
//! signature      = x_{d_i} of every chain
//! ```

use solana_program::keccak::hashv;

pub const CHAINS: usize = 67;
pub const SIG_LEN: usize = CHAINS * 32;
pub type Bytes32 = [u8; 32];

pub fn keccak(parts: &[&[u8]]) -> Bytes32 {
    hashv(parts).to_bytes()
}

fn u256(v: u64) -> Bytes32 {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

pub fn step(seed: &Bytes32, x: &Bytes32, i: usize, j: usize) -> Bytes32 {
    keccak(&[seed, x, &u256((i * 256 + j) as u64)])
}

pub fn walk(seed: &Bytes32, mut x: Bytes32, i: usize, from: usize, to: usize) -> Bytes32 {
    for j in from..to {
        x = step(seed, &x, i, j);
    }
    x
}

pub fn digits(m: &Bytes32) -> [usize; CHAINS] {
    let mut d = [0usize; CHAINS];
    let mut sum = 0usize;
    for (n, byte) in m.iter().enumerate() {
        d[2 * n] = (byte >> 4) as usize;
        d[2 * n + 1] = (byte & 0x0f) as usize;
        sum += 30 - d[2 * n] - d[2 * n + 1];
    }
    d[64] = (sum >> 8) & 0xf;
    d[65] = (sum >> 4) & 0xf;
    d[66] = sum & 0xf;
    d
}

/// Public-key hash implied by `sig` for message `m`. Equals the stored key hash only for a valid signature.
pub fn recover_pk_hash(seed: &Bytes32, m: &Bytes32, sig: &[u8]) -> Bytes32 {
    assert_eq!(sig.len(), SIG_LEN);
    let d = digits(m);
    let mut ends = [0u8; SIG_LEN];
    for i in 0..CHAINS {
        let mut x = [0u8; 32];
        x.copy_from_slice(&sig[i * 32..(i + 1) * 32]);
        ends[i * 32..(i + 1) * 32].copy_from_slice(&walk(seed, x, i, d[i], 15));
    }
    keccak(&[&ends])
}

/// Off-chain signer, same key derivation as the Qward CLI (`cli/src/wots.rs`).
#[cfg(not(target_os = "solana"))]
pub mod signer {
    use super::*;

    pub fn seed_of(master: &Bytes32) -> Bytes32 {
        keccak(&[b"qward-wots-seed", master])
    }

    fn secret(master: &Bytes32, k: u64, i: usize) -> Bytes32 {
        keccak(&[
            &keccak(&[b"qward-wots-sk"]),
            master,
            &u256(k),
            &u256(i as u64),
        ])
    }

    pub fn pk_hash(master: &Bytes32, k: u64) -> Bytes32 {
        let seed = seed_of(master);
        let mut ends = [0u8; SIG_LEN];
        for i in 0..CHAINS {
            ends[i * 32..(i + 1) * 32].copy_from_slice(&walk(
                &seed,
                secret(master, k, i),
                i,
                0,
                15,
            ));
        }
        keccak(&[&ends])
    }

    pub fn sign(master: &Bytes32, k: u64, m: &Bytes32) -> Vec<u8> {
        let seed = seed_of(master);
        let d = digits(m);
        let mut sig = Vec::with_capacity(SIG_LEN);
        for i in 0..CHAINS {
            sig.extend_from_slice(&walk(&seed, secret(master, k, i), i, 0, d[i]));
        }
        sig
    }
}
