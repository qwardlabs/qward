//! Winternitz one-time signatures (w = 16) for `QwardAccount.sol`. Hash-only: keccak256.
//!
//! ```text
//! seed            = keccak256("qward-wots-seed" || master)                 (public)
//! secret(k, i)    = keccak256(abi.encode(keccak256("qward-wots-sk"), master, k, i))
//! step(x, i, j)   = keccak256(abi.encode(seed, x, i * 256 + j))
//! pk_hash(k)      = keccak256(x_15 of chains 0..66)
//! digits(m)       = 64 nibbles of m (high first) + 3 nibbles of sum(15 - d)
//! signature       = x_{d_i} of every chain
//! ```
//!
//! Key k signs nonce k only. Signing two different messages with one key lets others forge, so the
//! CLI records every message it signs and refuses a second, different one for the same key.

use crate::*;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

pub const CHAINS: usize = 67;
pub const EXECUTE_SIG: &str = "execute(address,uint256,bytes,uint256,bytes32,bytes32[67])";
/// Default gas for the inner call when the caller does not choose one.
pub const DEFAULT_GAS_LIMIT: u64 = 200_000;
/// Largest gas limit the CLI signs. A message whose gas can never fit in a block could never execute, leaving
/// its key published but unspent (review R-2).
pub const MAX_GAS_LIMIT: u64 = 10_000_000;
pub type Signature = [Bytes32; CHAINS];

fn u256(v: u64) -> Bytes32 {
    u64_to_u256(v)
}

pub fn seed_of(master: &Bytes32) -> Bytes32 {
    let mut b = b"qward-wots-seed".to_vec();
    b.extend_from_slice(master);
    keccak256(&b)
}

fn secret(master: &Bytes32, k: u64, i: usize) -> Bytes32 {
    let mut b = keccak256(b"qward-wots-sk").to_vec();
    b.extend_from_slice(master);
    b.extend_from_slice(&u256(k));
    b.extend_from_slice(&u256(i as u64));
    keccak256(&b)
}

fn step(seed: &Bytes32, x: &Bytes32, i: usize, j: usize) -> Bytes32 {
    let mut b = [0u8; 96];
    b[..32].copy_from_slice(seed);
    b[32..64].copy_from_slice(x);
    b[64..].copy_from_slice(&u256((i * 256 + j) as u64));
    keccak256(&b)
}

fn walk(seed: &Bytes32, mut x: Bytes32, i: usize, from: usize, to: usize) -> Bytes32 {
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

pub fn pk_hash(master: &Bytes32, k: u64) -> Bytes32 {
    let seed = seed_of(master);
    let mut ends = Vec::with_capacity(32 * CHAINS);
    for i in 0..CHAINS {
        ends.extend_from_slice(&walk(&seed, secret(master, k, i), i, 0, 15));
    }
    keccak256(&ends)
}

pub fn sign(master: &Bytes32, k: u64, m: &Bytes32) -> Signature {
    let seed = seed_of(master);
    let d = digits(m);
    let mut sig = [[0u8; 32]; CHAINS];
    for i in 0..CHAINS {
        sig[i] = walk(&seed, secret(master, k, i), i, 0, d[i]);
    }
    sig
}

/// What the contract computes: equals `pk_hash` only for a valid signature.
pub fn recover_pk_hash(seed: &Bytes32, m: &Bytes32, sig: &Signature) -> Bytes32 {
    let d = digits(m);
    let mut ends = Vec::with_capacity(32 * CHAINS);
    for i in 0..CHAINS {
        ends.extend_from_slice(&walk(seed, sig[i], i, d[i], 15));
    }
    keccak256(&ends)
}

/// One execution of the account.
#[derive(Debug, Clone)]
pub struct Call {
    pub chain_id: u64,
    pub account: Address,
    pub nonce: u64,
    pub to: Address,
    pub value: Bytes32,
    pub data: Vec<u8>,
    /// Gas the inner call gets; part of the signed message (account v2).
    pub gas_limit: u64,
    pub next_pk_hash: Bytes32,
}

fn word_addr(a: &Address) -> Bytes32 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

impl Call {
    /// `QwardAccount.messageHash`.
    pub fn message_hash(&self) -> Bytes32 {
        let mut b = Vec::with_capacity(32 * 9);
        b.extend_from_slice(&keccak256(b"QwardAccount.execute.v2"));
        b.extend_from_slice(&u256(self.chain_id));
        b.extend_from_slice(&word_addr(&self.account));
        b.extend_from_slice(&u256(self.nonce));
        b.extend_from_slice(&word_addr(&self.to));
        b.extend_from_slice(&self.value);
        b.extend_from_slice(&keccak256(&self.data));
        b.extend_from_slice(&u256(self.gas_limit));
        b.extend_from_slice(&self.next_pk_hash);
        keccak256(&b)
    }

    /// Calldata of `execute(to, value, data, nextPkHash, signature)`.
    pub fn encode_execute(&self, sig: &Signature) -> Vec<u8> {
        let head_words = 5 + CHAINS;
        let mut out = selector(EXECUTE_SIG).to_vec();
        out.extend_from_slice(&word_addr(&self.to));
        out.extend_from_slice(&self.value);
        out.extend_from_slice(&u256((32 * head_words) as u64));
        out.extend_from_slice(&u256(self.gas_limit));
        out.extend_from_slice(&self.next_pk_hash);
        for s in sig {
            out.extend_from_slice(s);
        }
        out.extend_from_slice(&u256(self.data.len() as u64));
        out.extend_from_slice(&self.data);
        let pad = (32 - self.data.len() % 32) % 32;
        out.resize(out.len() + pad, 0);
        out
    }
}

/// Local key file of one account (`<state-dir>/accounts/<name>.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountKey {
    pub version: u32,
    /// Public seed, the first constructor argument.
    pub seed: String,
    /// pk_hash(0), the second constructor argument.
    pub initial_pk_hash: String,
    /// Plain master secret. Empty when stored encrypted.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub master: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_master: Option<EncryptedSalt>,
    /// Every message signed so far, by key index. A key is never used for a second message.
    #[serde(default)]
    pub signed: Vec<SignedEntry>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedEntry {
    pub index: u64,
    pub message: String,
}

impl AccountKey {
    pub fn new(master: &Bytes32, created_at: u64) -> Self {
        AccountKey {
            version: 1,
            seed: hex0x(&seed_of(master)),
            initial_pk_hash: hex0x(&pk_hash(master, 0)),
            master: hex0x(master),
            encrypted_master: None,
            signed: vec![],
            created_at,
        }
    }

    pub fn is_encrypted(&self) -> bool {
        self.master.is_empty() && self.encrypted_master.is_some()
    }

    /// Ciphertext is bound to the seed, so it cannot be moved to another key file.
    pub fn encrypt(&mut self, password: &str) -> Result<()> {
        let m = self.master()?;
        self.encrypted_master = Some(seal(&m, password, self.seed.as_bytes())?);
        self.master.clear();
        Ok(())
    }

    pub fn decrypt(&mut self, password: &str) -> Result<()> {
        let Some(enc) = &self.encrypted_master else {
            bail!("key file is not encrypted");
        };
        let m: Bytes32 = open(enc, password, self.seed.as_bytes())?
            .try_into()
            .map_err(|_| anyhow::anyhow!("decrypted master has wrong length"))?;
        if hex0x(&seed_of(&m)) != self.seed.to_lowercase() {
            bail!("decrypted master does not match the seed");
        }
        self.master = hex0x(&m);
        Ok(())
    }

    pub fn master(&self) -> Result<Bytes32> {
        if self.master.is_empty() {
            bail!("master secret is encrypted; decrypt it first");
        }
        parse_bytes32(&self.master)
    }

    /// Next key index that has never signed anything.
    pub fn next_index(&self) -> u64 {
        self.signed.iter().map(|e| e.index + 1).max().unwrap_or(0)
    }

    /// Records `message` for key `index`. Fails if that key already signed a different message.
    /// Returns false if the same message was signed before (safe to print again).
    pub fn reserve(&mut self, index: u64, message: &Bytes32) -> Result<bool> {
        let m = hex0x(message);
        if let Some(e) = self.signed.iter().find(|e| e.index == index) {
            if e.message.eq_ignore_ascii_case(&m) {
                return Ok(false);
            }
            bail!(
                "key {index} already signed another message ({}). Signing a second one would let others forge signatures",
                e.message
            );
        }
        if index < self.next_index() {
            bail!("key {index} is older than keys already used; the account cannot accept it");
        }
        self.signed.push(SignedEntry { index, message: m });
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: Bytes32 = [0x11; 32];

    #[test]
    fn wots_vector() {
        // seed: cast keccak "0x$(printf qward-wots-seed | xxd -p)1111…11"
        assert_eq!(
            hex0x(&seed_of(&MASTER)),
            "0xd1b7870b40d9b22b2f4f5108f350f9834b345e21161c17dabd2792cb00776386"
        );
        // Same value asserted in contracts/test/QwardAccount.t.sol (test_crossLanguageWotsVector).
        assert_eq!(hex0x(&pk_hash(&MASTER, 0)), PK0);
    }

    const PK0: &str = "0x57311c5188d052c65ebbbb83d30e0c8beb76e68000ac753726c3979129aaef3d";

    #[test]
    fn message_vector_v2() {
        // Same value asserted in contracts/test/QwardAccount.t.sol (test_crossLanguageMessageVector);
        // computed independently: cast keccak $(cast abi-encode "f(bytes32,uint256,address,uint256,address,uint256,bytes32,uint256,bytes32)" ...)
        let mut account = [0u8; 20];
        account[19] = 0xc3;
        let mut to = [0u8; 20];
        to[19] = 0xb2;
        let call = Call {
            chain_id: 46630,
            account,
            nonce: 5,
            to,
            value: parse_u256("1000000000000000000").unwrap(),
            data: vec![1, 2, 3],
            gas_limit: 200_000,
            next_pk_hash: [0x22; 32],
        };
        assert_eq!(
            hex0x(&call.message_hash()),
            "0x7015b07698eef26679652b08398242deda77aaa42be10ab57a9c8cdb9ec25e9f"
        );
    }

    #[test]
    fn sign_and_recover() {
        let m = keccak256(b"hello");
        let sig = sign(&MASTER, 3, &m);
        let seed = seed_of(&MASTER);
        assert_eq!(recover_pk_hash(&seed, &m, &sig), pk_hash(&MASTER, 3));
        assert_ne!(
            recover_pk_hash(&seed, &keccak256(b"other"), &sig),
            pk_hash(&MASTER, 3)
        );
        let mut bad = sig;
        bad[10][0] ^= 1;
        assert_ne!(recover_pk_hash(&seed, &m, &bad), pk_hash(&MASTER, 3));
    }

    #[test]
    fn checksum_of_zero_message() {
        let d = digits(&[0u8; 32]);
        assert_eq!(&d[64..], &[3, 12, 0]);
    }

    #[test]
    fn execute_calldata_layout() {
        let call = Call {
            chain_id: 1,
            account: [0xaa; 20],
            nonce: 0,
            to: [0xbb; 20],
            value: u64_to_u256(5),
            data: vec![1, 2, 3],
            gas_limit: 200_000,
            next_pk_hash: [0x22; 32],
        };
        let cd = call.encode_execute(&[[0x33; 32]; CHAINS]);
        assert_eq!(cd.len(), 4 + 32 * (5 + CHAINS) + 32 + 32);
        assert_eq!(&cd[..4], &selector(EXECUTE_SIG));
        assert_eq!(cd[4 + 32 * 3 - 1], (32 * 72 % 256) as u8);
    }

    #[test]
    fn key_reuse_refused() {
        let mut k = AccountKey::new(&MASTER, 0);
        assert!(k.reserve(0, &[1; 32]).unwrap());
        assert!(!k.reserve(0, &[1; 32]).unwrap());
        assert!(k.reserve(0, &[2; 32]).is_err());
        assert_eq!(k.next_index(), 1);
        assert!(k.reserve(1, &[2; 32]).unwrap());
    }

    #[test]
    fn encrypted_key_roundtrip() {
        let mut k = AccountKey::new(&MASTER, 0);
        let plain = k.clone();
        k.encrypt("pw").unwrap();
        let json = serde_json::to_string(&k).unwrap();
        assert!(!json.contains(&hex0x(&MASTER)[2..]));
        let mut back: AccountKey = serde_json::from_str(&json).unwrap();
        assert!(back.clone().decrypt("wrong").is_err());
        back.decrypt("pw").unwrap();
        back.encrypted_master = None;
        assert_eq!(back, plain);
    }
}
