//! Core primitives shared by the `qward` binary: parsing, commitment hashing and ABI encoding.
//!
//! The commitment formula must match `QwardVault.sol` byte for byte:
//!
//! ```text
//! native: keccak256(abi.encodePacked(salt, depositor, recipient, amount, nonce, vault, chainId))
//! erc20:  keccak256(abi.encodePacked(salt, depositor, recipient, amount, nonce, vault, chainId, token))
//! ```
//!
//! `bytes32` and `uint256` are packed as 32 bytes, `address` as 20 bytes.
//!
//! A withdrawal is announced first with
//!
//! ```text
//! intent: keccak256(abi.encode(salt, recipient, amount, token_or_zero, nextCommitment, nonce))
//! ```
//!
//! and revealed in a later block.

pub mod explain;
pub mod shamir;
pub mod wots;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

pub type Bytes32 = [u8; 32];
pub type Address = [u8; 20];

pub const RECORD_VERSION: u32 = 1;

pub fn keccak256(data: &[u8]) -> Bytes32 {
    Keccak256::digest(data).into()
}

/// 4-byte function selector, e.g. `selector("withdrawWithSecret(bytes32,address,uint256,bytes32)")`.
pub fn selector(signature: &str) -> [u8; 4] {
    let h = keccak256(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

pub const WITHDRAW_SIG: &str = "withdrawWithSecret(bytes32,address,uint256,bytes32)";
pub const WITHDRAW_ERC20_SIG: &str =
    "withdrawErc20WithSecret(address,bytes32,address,uint256,bytes32)";
pub const ANNOUNCE_SIG: &str = "announceWithdrawal(bytes32)";

// ---------------------------------------------------------------------------
// Randomness
// ---------------------------------------------------------------------------

/// 32 bytes from the operating system CSPRNG.
pub fn random_salt() -> Result<Bytes32> {
    let mut salt = [0u8; 32];
    getrandom::getrandom(&mut salt).map_err(|e| anyhow!("OS random generator failed: {e}"))?;
    if salt == [0u8; 32] {
        bail!("OS random generator returned all zero bytes");
    }
    Ok(salt)
}

// ---------------------------------------------------------------------------
// Parsing / formatting
// ---------------------------------------------------------------------------

fn strip_0x(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

pub fn parse_address(s: &str) -> Result<Address> {
    let raw =
        hex::decode(strip_0x(s.trim())).with_context(|| format!("invalid address hex: {s}"))?;
    raw.try_into()
        .map_err(|_| anyhow!("address must be 20 bytes: {s}"))
}

pub fn parse_bytes32(s: &str) -> Result<Bytes32> {
    let raw =
        hex::decode(strip_0x(s.trim())).with_context(|| format!("invalid bytes32 hex: {s}"))?;
    raw.try_into()
        .map_err(|_| anyhow!("value must be 32 bytes: {s}"))
}

/// Parses a uint256 from decimal (`1000000000000000000`) or hex (`0xde0b6b3a7640000`) into big-endian bytes.
pub fn parse_u256(s: &str) -> Result<Bytes32> {
    let s = s.trim().replace('_', "");
    if s.is_empty() {
        bail!("empty number");
    }
    if s.starts_with("0x") || s.starts_with("0X") {
        let mut h = strip_0x(&s).to_string();
        if h.is_empty() || h.len() > 64 {
            bail!("hex uint256 must have 1..=64 digits: {s}");
        }
        if h.len() % 2 == 1 {
            h.insert(0, '0');
        }
        let raw = hex::decode(&h).with_context(|| format!("invalid hex number: {s}"))?;
        let mut out = [0u8; 32];
        out[32 - raw.len()..].copy_from_slice(&raw);
        return Ok(out);
    }
    let mut out = [0u8; 32];
    for ch in s.chars() {
        let digit = ch
            .to_digit(10)
            .ok_or_else(|| anyhow!("invalid decimal number: {s}"))?;
        // out = out * 10 + digit
        let mut carry = digit;
        for byte in out.iter_mut().rev() {
            let v = (*byte as u32) * 10 + carry;
            *byte = (v & 0xff) as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            bail!("number does not fit in uint256: {s}");
        }
    }
    Ok(out)
}

/// Big-endian uint256 bytes back to a decimal string.
pub fn u256_to_decimal(v: &Bytes32) -> String {
    let mut n = *v;
    if n == [0u8; 32] {
        return "0".into();
    }
    let mut digits = Vec::new();
    while n != [0u8; 32] {
        let mut rem = 0u32;
        for byte in n.iter_mut() {
            let cur = (rem << 8) | *byte as u32;
            *byte = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(char::from(b'0' + rem as u8));
    }
    digits.iter().rev().collect()
}

pub fn u64_to_u256(v: u64) -> Bytes32 {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

pub fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

// ---------------------------------------------------------------------------
// Commitment
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitmentParams {
    pub depositor: Address,
    pub recipient: Address,
    pub amount: Bytes32,
    pub nonce: u64,
    pub vault: Address,
    pub chain_id: u64,
    /// `None` for the native asset, `Some(token)` for ERC-20 withdrawals.
    pub token: Option<Address>,
}

impl CommitmentParams {
    /// Exact `abi.encodePacked` preimage used by the contract.
    pub fn preimage(&self, salt: &Bytes32) -> Vec<u8> {
        let mut buf = Vec::with_capacity(208);
        buf.extend_from_slice(salt);
        buf.extend_from_slice(&self.depositor);
        buf.extend_from_slice(&self.recipient);
        buf.extend_from_slice(&self.amount);
        buf.extend_from_slice(&u64_to_u256(self.nonce));
        buf.extend_from_slice(&self.vault);
        buf.extend_from_slice(&u64_to_u256(self.chain_id));
        if let Some(token) = &self.token {
            buf.extend_from_slice(token);
        }
        buf
    }

    pub fn commitment(&self, salt: &Bytes32) -> Bytes32 {
        keccak256(&self.preimage(salt))
    }
}

// ---------------------------------------------------------------------------
// ABI encoding (all arguments are static 32-byte words)
// ---------------------------------------------------------------------------

fn word_address(a: &Address) -> Bytes32 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

/// Announcement hash the vault checks the reveal against (`computeIntent` in the contract).
pub fn intent(params: &CommitmentParams, salt: &Bytes32, next_commitment: &Bytes32) -> Bytes32 {
    let mut buf = Vec::with_capacity(192);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(&word_address(&params.recipient));
    buf.extend_from_slice(&params.amount);
    buf.extend_from_slice(&word_address(&params.token.unwrap_or([0u8; 20])));
    buf.extend_from_slice(next_commitment);
    buf.extend_from_slice(&u64_to_u256(params.nonce));
    keccak256(&buf)
}

/// Calldata for `announceWithdrawal(intent)`, step 1 of a withdrawal.
pub fn encode_announce(intent: &Bytes32) -> Vec<u8> {
    let mut out = selector(ANNOUNCE_SIG).to_vec();
    out.extend_from_slice(intent);
    out
}

/// Calldata for `withdrawWithSecret` or `withdrawErc20WithSecret`, depending on `params.token`.
pub fn encode_withdraw(
    params: &CommitmentParams,
    salt: &Bytes32,
    next_commitment: &Bytes32,
) -> Vec<u8> {
    let mut words: Vec<Bytes32> = Vec::with_capacity(5);
    let sel = match &params.token {
        Some(token) => {
            words.push(word_address(token));
            selector(WITHDRAW_ERC20_SIG)
        }
        None => selector(WITHDRAW_SIG),
    };
    words.push(*salt);
    words.push(word_address(&params.recipient));
    words.push(params.amount);
    words.push(*next_commitment);

    let mut out = Vec::with_capacity(4 + 32 * words.len());
    out.extend_from_slice(&sel);
    for w in &words {
        out.extend_from_slice(w);
    }
    out
}

// ---------------------------------------------------------------------------
// Local record (JSON on disk)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Record {
    pub version: u32,
    pub chain_id: u64,
    pub vault: String,
    pub depositor: String,
    pub recipient: String,
    /// `null` for native asset.
    pub token: Option<String>,
    /// Decimal wei / base units.
    pub amount: String,
    pub nonce: u64,
    /// Plain salt. Empty when the record is stored encrypted (see `encrypted_salt`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret_salt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_salt: Option<EncryptedSalt>,
    pub commitment: String,
    pub created_at: u64,
}

impl Record {
    pub fn new(params: &CommitmentParams, salt: &Bytes32, created_at: u64) -> Self {
        Record {
            version: RECORD_VERSION,
            chain_id: params.chain_id,
            vault: hex0x(&params.vault),
            depositor: hex0x(&params.depositor),
            recipient: hex0x(&params.recipient),
            token: params.token.as_ref().map(|t| hex0x(t)),
            amount: u256_to_decimal(&params.amount),
            nonce: params.nonce,
            secret_salt: hex0x(salt),
            encrypted_salt: None,
            commitment: hex0x(&params.commitment(salt)),
            created_at,
        }
    }

    pub fn is_encrypted(&self) -> bool {
        self.secret_salt.is_empty() && self.encrypted_salt.is_some()
    }

    /// Replaces the plain salt with an encrypted copy bound to this record's commitment.
    pub fn encrypt(&mut self, password: &str) -> Result<()> {
        let salt = self.salt()?;
        self.encrypted_salt = Some(encrypt_salt(&salt, password, self.commitment.as_bytes())?);
        self.secret_salt.clear();
        Ok(())
    }

    /// Decrypts the salt in memory and checks that it reproduces the stored commitment.
    pub fn decrypt(&mut self, password: &str) -> Result<()> {
        let enc = self
            .encrypted_salt
            .as_ref()
            .ok_or_else(|| anyhow!("record is not encrypted"))?;
        let salt = decrypt_salt(enc, password, self.commitment.as_bytes())?;
        self.secret_salt = hex0x(&salt);
        self.encrypted_salt = None;
        Ok(())
    }

    pub fn params(&self) -> Result<CommitmentParams> {
        Ok(CommitmentParams {
            depositor: parse_address(&self.depositor)?,
            recipient: parse_address(&self.recipient)?,
            amount: parse_u256(&self.amount)?,
            nonce: self.nonce,
            vault: parse_address(&self.vault)?,
            chain_id: self.chain_id,
            token: self.token.as_deref().map(parse_address).transpose()?,
        })
    }

    pub fn salt(&self) -> Result<Bytes32> {
        if self.secret_salt.is_empty() {
            bail!("record salt is encrypted; decrypt it first");
        }
        parse_bytes32(&self.secret_salt)
    }

    /// Recomputes the commitment from the stored salt and fields.
    pub fn recompute(&self) -> Result<Bytes32> {
        Ok(self.params()?.commitment(&self.salt()?))
    }
}

// ---------------------------------------------------------------------------
// Salt encryption at rest: Argon2id (password -> key) + XChaCha20-Poly1305
// ---------------------------------------------------------------------------

/// Argon2id parameters: 64 MiB memory, 3 passes, 1 lane.
pub const KDF_M_COST_KIB: u32 = 64 * 1024;
pub const KDF_T_COST: u32 = 3;
pub const KDF_P_COST: u32 = 1;
/// Upper bounds accepted when reading a record.
pub const KDF_MAX_M_COST_KIB: u32 = 512 * 1024;
pub const KDF_MAX_T_COST: u32 = 10;
pub const KDF_MAX_P_COST: u32 = 4;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedSalt {
    pub kdf: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub kdf_salt: String,
    pub cipher: String,
    pub nonce: String,
    pub ciphertext: String,
}

fn derive_key(password: &str, kdf_salt: &[u8], m: u32, t: u32, p: u32) -> Result<[u8; 32]> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(m, t, p, Some(32)).map_err(|e| anyhow!("argon2 params: {e}"))?;
    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), kdf_salt, &mut key)
        .map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(key)
}

/// `aad` binds the ciphertext to its record (the commitment string), so it cannot be swapped between records.
pub fn encrypt_salt(salt: &Bytes32, password: &str, aad: &[u8]) -> Result<EncryptedSalt> {
    seal(salt, password, aad)
}

pub fn decrypt_salt(enc: &EncryptedSalt, password: &str, aad: &[u8]) -> Result<Bytes32> {
    open(enc, password, aad)?
        .try_into()
        .map_err(|_| anyhow!("decrypted salt has wrong length"))
}

/// Encrypts arbitrary bytes with Argon2id + XChaCha20-Poly1305 (salts and backups).
pub fn seal(msg: &[u8], password: &str, aad: &[u8]) -> Result<EncryptedSalt> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    if password.is_empty() {
        bail!("password must not be empty");
    }
    let mut kdf_salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut kdf_salt).map_err(|e| anyhow!("rng: {e}"))?;
    getrandom::getrandom(&mut nonce).map_err(|e| anyhow!("rng: {e}"))?;
    let key = derive_key(password, &kdf_salt, KDF_M_COST_KIB, KDF_T_COST, KDF_P_COST)?;
    let ct = XChaCha20Poly1305::new((&key).into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg, aad })
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok(EncryptedSalt {
        kdf: "argon2id".into(),
        m_cost_kib: KDF_M_COST_KIB,
        t_cost: KDF_T_COST,
        p_cost: KDF_P_COST,
        kdf_salt: hex0x(&kdf_salt),
        cipher: "xchacha20poly1305".into(),
        nonce: hex0x(&nonce),
        ciphertext: hex0x(&ct),
    })
}

/// Decrypts what `seal` produced. KDF parameters from the file are capped.
pub fn open(enc: &EncryptedSalt, password: &str, aad: &[u8]) -> Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    if enc.kdf != "argon2id" || enc.cipher != "xchacha20poly1305" {
        bail!("unsupported encryption scheme {}/{}", enc.kdf, enc.cipher);
    }
    // Parameters come from the file: cap them so a tampered record cannot demand huge memory or time.
    if enc.m_cost_kib > KDF_MAX_M_COST_KIB
        || enc.t_cost > KDF_MAX_T_COST
        || enc.p_cost > KDF_MAX_P_COST
    {
        bail!(
            "record asks for Argon2 m={} KiB t={} p={}, above the allowed maximum",
            enc.m_cost_kib,
            enc.t_cost,
            enc.p_cost
        );
    }
    let kdf_salt = hex::decode(strip_0x(&enc.kdf_salt))?;
    if !(8..=64).contains(&kdf_salt.len()) {
        bail!("bad kdf salt length");
    }
    let nonce = hex::decode(strip_0x(&enc.nonce))?;
    if nonce.len() != 24 {
        bail!("bad nonce length");
    }
    let ct = hex::decode(strip_0x(&enc.ciphertext))?;
    let key = derive_key(password, &kdf_salt, enc.m_cost_kib, enc.t_cost, enc.p_cost)?;
    XChaCha20Poly1305::new((&key).into())
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad })
        .map_err(|_| anyhow!("wrong password or corrupted data"))
}

// ---------------------------------------------------------------------------
// Backup bundle: every record of a state dir, encrypted as one blob
// ---------------------------------------------------------------------------

pub const BACKUP_FORMAT: &str = "qward-backup";
/// v2: two equal-size slots (real + decoy or random filler), padded, counts hidden.
pub const BACKUP_VERSION: u32 = 2;
const BACKUP_AAD: &[u8] = b"qward-backup-v1";
const BACKUP_AAD_V2: &[u8] = b"qward-backup-v2";
const BACKUP_PAD: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Backup {
    pub format: String,
    pub version: u32,
    pub created_at: u64,
    /// v1 only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_count: Option<usize>,
    /// v1 only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_count: Option<usize>,
    /// v1 only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<EncryptedSalt>,
    /// v2: always two slots in random order. One opens with the password; the other is either a decoy
    /// opened by the duress password or random bytes of the same size. They cannot be told apart.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payloads: Vec<EncryptedSalt>,
}

/// 4-byte length prefix, then the data, then zeros up to a multiple of BACKUP_PAD (at least `min`).
fn pad_to(data: &[u8], min: usize) -> Vec<u8> {
    let need = (4 + data.len()).max(min);
    let total = need.div_ceil(BACKUP_PAD) * BACKUP_PAD;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out.resize(total, 0);
    out
}

fn unpad(p: &[u8]) -> Result<&[u8]> {
    let n = u32::from_be_bytes(
        p.get(..4)
            .ok_or_else(|| anyhow!("backup slot too short"))?
            .try_into()?,
    ) as usize;
    p.get(4..4 + n)
        .ok_or_else(|| anyhow!("backup slot length is invalid"))
}

/// A slot that looks like `seal` output of `len` plaintext bytes but holds only random bytes.
fn filler_slot(len: usize) -> Result<EncryptedSalt> {
    let mut kdf_salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    let mut ct = vec![0u8; len + 16];
    for b in [&mut kdf_salt[..], &mut nonce[..], &mut ct[..]] {
        getrandom::getrandom(b).map_err(|e| anyhow!("rng: {e}"))?;
    }
    Ok(EncryptedSalt {
        kdf: "argon2id".into(),
        m_cost_kib: KDF_M_COST_KIB,
        t_cost: KDF_T_COST,
        p_cost: KDF_P_COST,
        kdf_salt: hex0x(&kdf_salt),
        cipher: "xchacha20poly1305".into(),
        nonce: hex0x(&nonce),
        ciphertext: hex0x(&ct),
    })
}

/// One share of a backup file (Shamir over GF(256), see `shamir.rs`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareFile {
    pub format: String,
    pub version: u32,
    /// Random id shared by all shares of one split, so shares of different backups are not mixed.
    pub set: String,
    pub index: u8,
    pub threshold: u8,
    pub total: u8,
    /// keccak256 of the rebuilt backup file, checked after combining.
    pub checksum: String,
    pub data: String,
}

pub const SHARE_FORMAT: &str = "qward-share";

/// Splits a serialised backup file into `total` share files, any `threshold` of which rebuild it.
pub fn split_backup(backup_json: &[u8], threshold: u8, total: u8) -> Result<Vec<ShareFile>> {
    let mut set = [0u8; 8];
    getrandom::getrandom(&mut set).map_err(|e| anyhow!("rng: {e}"))?;
    let checksum = hex0x(&keccak256(backup_json));
    Ok(shamir::split(backup_json, threshold, total)?
        .into_iter()
        .map(|(index, data)| ShareFile {
            format: SHARE_FORMAT.into(),
            version: 1,
            set: hex::encode(set),
            index,
            threshold,
            total,
            checksum: checksum.clone(),
            data: hex0x(&data),
        })
        .collect())
}

/// Rebuilds the backup file from share files and checks it against the recorded checksum.
pub fn combine_backup(shares: &[ShareFile]) -> Result<Vec<u8>> {
    let first = shares.first().ok_or_else(|| anyhow!("no shares given"))?;
    for s in shares {
        if s.format != SHARE_FORMAT || s.version != 1 {
            bail!("not a qward share file");
        }
        if s.set != first.set || s.checksum != first.checksum || s.threshold != first.threshold {
            bail!("shares belong to different backups");
        }
    }
    if shares.len() < first.threshold as usize {
        bail!(
            "{} share(s) given, this backup needs {}",
            shares.len(),
            first.threshold
        );
    }
    let raw: Vec<(u8, Vec<u8>)> = shares
        .iter()
        .map(|s| Ok((s.index, hex::decode(strip_0x(&s.data))?)))
        .collect::<Result<_>>()?;
    let out = shamir::combine(&raw)?;
    if hex0x(&keccak256(&out)) != first.checksum {
        bail!("rebuilt backup does not match its checksum (corrupted share?)");
    }
    Ok(out)
}

/// Decrypted content of a backup.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupContents {
    pub records: Vec<Record>,
    /// (file stem, key file) of every Qward Account key.
    #[serde(default)]
    pub accounts: Vec<(String, wots::AccountKey)>,
}

impl Backup {
    /// Files go in exactly as stored on disk: an encrypted salt or master stays encrypted inside the bundle.
    pub fn create(contents: &BackupContents, password: &str, created_at: u64) -> Result<Self> {
        Self::create_with_decoy(contents, password, None, created_at)
    }

    /// `decoy`: (contents, duress password). The duress password opens the decoy instead of the real
    /// contents. Without a decoy the second slot is random filler of the same size.
    pub fn create_with_decoy(
        contents: &BackupContents,
        password: &str,
        decoy: Option<(&BackupContents, &str)>,
        created_at: u64,
    ) -> Result<Self> {
        let real = serde_json::to_vec(contents)?;
        let fake = decoy.map(|(c, _)| serde_json::to_vec(c)).transpose()?;
        if let Some((_, duress)) = decoy {
            if duress == password {
                bail!("the duress password must differ from the backup password");
            }
        }
        // Both slots get the same size from a fixed ladder (64 KiB, 256 KiB, 1 MiB, ...), so a small decoy in a
        // slot sized for a large real backup is no different from an ordinary backup (audit F4).
        let need = 4 + real.len().max(fake.as_ref().map_or(0, Vec::len));
        let mut min = 64 * 1024;
        while min < need {
            min *= 4;
        }
        let real_slot = seal(&pad_to(&real, min), password, BACKUP_AAD_V2)?;
        let other = match (&fake, decoy) {
            (Some(f), Some((_, duress))) => seal(&pad_to(f, min), duress, BACKUP_AAD_V2)?,
            _ => filler_slot(pad_to(&real, min).len())?,
        };
        let mut flip = [0u8; 1];
        getrandom::getrandom(&mut flip).map_err(|e| anyhow!("rng: {e}"))?;
        let payloads = if flip[0] & 1 == 0 {
            vec![real_slot, other]
        } else {
            vec![other, real_slot]
        };
        Ok(Backup {
            format: BACKUP_FORMAT.into(),
            version: BACKUP_VERSION,
            created_at,
            record_count: None,
            account_count: None,
            payload: None,
            payloads,
        })
    }

    /// Decrypts with `password` (the real or the duress one) and checks the content
    /// (versions, names, and commitments where the salt is in plain form).
    pub fn open(&self, password: &str) -> Result<BackupContents> {
        if self.format != BACKUP_FORMAT {
            bail!("not a qward backup");
        }
        let c: BackupContents = match self.version {
            1 => {
                let slot = self
                    .payload
                    .as_ref()
                    .ok_or_else(|| anyhow!("backup has no payload"))?;
                let c: BackupContents = serde_json::from_slice(&open(slot, password, BACKUP_AAD)?)
                    .context("backup payload is not valid")?;
                if Some(c.records.len()) != self.record_count
                    || Some(c.accounts.len()) != self.account_count
                {
                    bail!("backup content does not match its header");
                }
                c
            }
            2 => {
                if self.payloads.len() != 2 {
                    bail!("backup must have two slots");
                }
                let plain = self
                    .payloads
                    .iter()
                    .find_map(|s| open(s, password, BACKUP_AAD_V2).ok())
                    .ok_or_else(|| anyhow!("wrong password or corrupted data"))?;
                serde_json::from_slice(unpad(&plain)?).context("backup payload is not valid")?
            }
            v => bail!("unsupported backup version {v}"),
        };
        for r in &c.records {
            if r.version != RECORD_VERSION {
                bail!("unsupported record version {} in backup", r.version);
            }
            // Public fields are checked for every record, encrypted or not: they build file names (audit F5).
            for (name, v) in [
                ("depositor", &r.depositor),
                ("vault", &r.vault),
                ("recipient", &r.recipient),
            ] {
                parse_address(v)
                    .with_context(|| format!("record field {name} in backup is not an address"))?;
            }
            if let Some(t) = &r.token {
                parse_address(t).context("record token in backup is not an address")?;
            }
            parse_bytes32(&r.commitment)
                .context("record commitment in backup is not 32 bytes of hex")?;
            parse_u256(&r.amount).context("record amount in backup is not a number")?;
            if !r.is_encrypted() && hex0x(&r.recompute()?) != r.commitment.to_lowercase() {
                bail!("record {} in backup does not match its salt", r.commitment);
            }
        }
        for (name, k) in &c.accounts {
            if !valid_name(name) {
                bail!("invalid account name {name:?} in backup");
            }
            if k.version != 1 {
                bail!("unsupported account key version {}", k.version);
            }
        }
        Ok(c)
    }
}

/// Account names become file names: letters, digits, `-` and `_` only.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// File name of a record inside `<state-dir>/records`.
pub fn record_file_name(r: &Record) -> String {
    format!(
        "{}-n{}-{}.json",
        &r.depositor[2..10],
        r.nonce,
        &r.commitment[2..14]
    )
}

// ---------------------------------------------------------------------------
// Vault events (eth_getLogs) and revert decoding
// ---------------------------------------------------------------------------

pub mod events {
    use super::*;

    pub const WITHDRAWAL_ANNOUNCED: &str = "WithdrawalAnnounced(address,bytes32,uint256)";
    pub const WITHDRAWN: &str = "Withdrawn(address,address,address,uint256,uint256)";
    pub const COMMITMENT_UPDATED: &str = "CommitmentUpdated(address,bytes32,bytes32,uint256)";
    pub const DEPOSITED: &str = "Deposited(address,address,uint256)";
    pub const ALL: [&str; 4] = [
        WITHDRAWAL_ANNOUNCED,
        WITHDRAWN,
        COMMITMENT_UPDATED,
        DEPOSITED,
    ];

    pub fn topic(sig: &str) -> Bytes32 {
        keccak256(sig.as_bytes())
    }

    pub fn address_topic(a: &Address) -> Bytes32 {
        word_address(a)
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum VaultEvent {
        Announced {
            intent: Bytes32,
            nonce: String,
        },
        Withdrawn {
            recipient: Address,
            asset: Address,
            amount: String,
            nonce: String,
        },
        CommitmentUpdated {
            previous: Bytes32,
            next: Bytes32,
            nonce: String,
        },
        Deposited {
            asset: Address,
            amount: String,
        },
    }

    fn addr(w: &Bytes32) -> Address {
        w[12..].try_into().unwrap()
    }

    /// Decodes one vault log. `None` for logs of other events.
    pub fn decode(topics: &[Bytes32], data: &[u8]) -> Result<Option<VaultEvent>> {
        let Some(t0) = topics.first() else {
            return Ok(None);
        };
        let word = |i: usize| -> Result<Bytes32> {
            data.get(32 * i..32 * (i + 1))
                .map(|c| c.try_into().unwrap())
                .ok_or_else(|| anyhow!("log data too short"))
        };
        let need = |n: usize| -> Result<()> {
            if topics.len() < n {
                bail!("log has {} topics, expected {n}", topics.len());
            }
            Ok(())
        };
        let ev = if *t0 == topic(WITHDRAWAL_ANNOUNCED) {
            need(3)?;
            VaultEvent::Announced {
                intent: topics[2],
                nonce: u256_to_decimal(&word(0)?),
            }
        } else if *t0 == topic(WITHDRAWN) {
            need(4)?;
            VaultEvent::Withdrawn {
                recipient: addr(&topics[2]),
                asset: addr(&topics[3]),
                amount: u256_to_decimal(&word(0)?),
                nonce: u256_to_decimal(&word(1)?),
            }
        } else if *t0 == topic(COMMITMENT_UPDATED) {
            need(4)?;
            VaultEvent::CommitmentUpdated {
                previous: topics[2],
                next: topics[3],
                nonce: u256_to_decimal(&word(0)?),
            }
        } else if *t0 == topic(DEPOSITED) {
            need(3)?;
            VaultEvent::Deposited {
                asset: addr(&topics[2]),
                amount: u256_to_decimal(&word(0)?),
            }
        } else {
            return Ok(None);
        };
        Ok(Some(ev))
    }
}

/// (signature, plain-language reason) for every custom error of the vault.
pub const VAULT_ERRORS: [(&str, &str); 16] = [
    ("ZeroAmount()", "amount is zero"),
    ("ZeroAddress()", "token address is zero"),
    ("ZeroCommitment()", "the new commitment is zero"),
    (
        "CommitmentAlreadySet()",
        "a commitment is already active; it changes only through a withdrawal",
    ),
    ("NoCommitment()", "this address has no active commitment"),
    (
        "InvalidPreimage()",
        "salt and fields do not match the active commitment (wrong record, nonce or sender?)",
    ),
    (
        "InsufficientBalance(uint256,uint256)",
        "vault balance is lower than the amount",
    ),
    (
        "CommitmentRequiredWhileFunded()",
        "closing (next = 0) is only allowed when the withdrawal empties every balance",
    ),
    ("Reentrancy()", "reentrant call"),
    ("TransferFailed()", "the transfer to the recipient failed"),
    (
        "CommitmentMismatch()",
        "the active commitment differs from the expected one",
    ),
    ("ZeroIntent()", "intent is zero"),
    (
        "NoAnnouncement()",
        "no announcement yet: send step 1 (announceWithdrawal) first",
    ),
    (
        "AnnouncementPending(uint256)",
        "another announcement is pending and cannot be replaced yet",
    ),
    (
        "AnnouncedThisBlock()",
        "the announcement is in the latest block; retry after the next block",
    ),
    (
        "IntentMismatch()",
        "the pending announcement does not match this withdrawal",
    ),
];

/// Readable message for revert data: vault errors, `Error(string)` and `Panic(uint256)`.
pub fn decode_revert(data: &[u8]) -> String {
    if data.len() < 4 {
        return "reverted without a reason".into();
    }
    let sel = &data[..4];
    let args = &data[4..];
    let word = |i: usize| -> Option<Bytes32> {
        args.get(32 * i..32 * (i + 1))
            .map(|c| c.try_into().unwrap())
    };
    for (sig, why) in VAULT_ERRORS {
        if sel == selector(sig) {
            let name = &sig[..sig.find('(').unwrap()];
            let extra = match (name, word(0), word(1)) {
                ("InsufficientBalance", Some(a), Some(r)) => format!(
                    " (available {}, requested {})",
                    u256_to_decimal(&a),
                    u256_to_decimal(&r)
                ),
                ("AnnouncementPending", Some(t), _) => {
                    format!(" (replaceable at unix {})", u256_to_decimal(&t))
                }
                _ => String::new(),
            };
            return format!("{name}: {why}{extra}");
        }
    }
    if sel == selector("Error(string)") {
        if let Some(len) = word(1) {
            let n = u256_to_decimal(&len).parse::<usize>().unwrap_or(usize::MAX);
            if let Some(b) = args.get(64..64usize.saturating_add(n)) {
                let text: String = String::from_utf8_lossy(b)
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(500)
                    .collect();
                return format!("Error: {text}");
            }
        }
    }
    if sel == selector("Panic(uint256)") {
        if let Some(c) = word(0) {
            return format!("Panic(0x{:02x})", c[31]);
        }
    }
    format!("unknown error {}", hex0x(data))
}

// ---------------------------------------------------------------------------
// Read-only vault queries (eth_call encoding / decoding; transport lives in main.rs)
// ---------------------------------------------------------------------------

pub mod query {
    use super::*;

    pub fn commitments(depositor: &Address) -> Vec<u8> {
        call("commitments(address)", &[word_address(depositor)])
    }
    pub fn nonces(depositor: &Address) -> Vec<u8> {
        call("nonces(address)", &[word_address(depositor)])
    }
    pub fn balances(depositor: &Address, asset: &Address) -> Vec<u8> {
        call(
            "balances(address,address)",
            &[word_address(depositor), word_address(asset)],
        )
    }
    pub fn active_asset_count(depositor: &Address) -> Vec<u8> {
        call("activeAssetCount(address)", &[word_address(depositor)])
    }
    /// `intents(address)` returns (bytes32 hash, uint64 blockNumber, uint64 timestamp).
    pub fn intents(depositor: &Address) -> Vec<u8> {
        call("intents(address)", &[word_address(depositor)])
    }

    fn call(sig: &str, args: &[Bytes32]) -> Vec<u8> {
        let mut out = selector(sig).to_vec();
        for a in args {
            out.extend_from_slice(a);
        }
        out
    }

    /// Decodes a single 32-byte return word from a `0x…` hex string.
    pub fn decode_word(hex_ret: &str) -> Result<Bytes32> {
        Ok(decode_words(hex_ret, 1)?[0])
    }

    /// Decodes exactly `n` 32-byte return words.
    pub fn decode_words(hex_ret: &str, n: usize) -> Result<Vec<Bytes32>> {
        let raw = hex::decode(strip_0x(hex_ret.trim())).context("eth_call returned invalid hex")?;
        if raw.len() != 32 * n {
            bail!(
                "eth_call returned {} bytes, expected {} (wrong vault address or old vault version?)",
                raw.len(),
                32 * n
            );
        }
        Ok(raw.chunks(32).map(|c| c.try_into().unwrap()).collect())
    }

    pub fn parse_quantity(hex_q: &str) -> Result<u64> {
        u64::from_str_radix(strip_0x(hex_q), 16)
            .with_context(|| format!("invalid quantity {hex_q}"))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Same vector as `test_crossLanguageVector` in contracts/test/QwardVault.t.sol,
    /// independently computed with `cast keccak`.
    fn vector(token: Option<Address>) -> (CommitmentParams, Bytes32) {
        let mut tok = [0u8; 20];
        tok[19] = 0xd4;
        let addr = |b: u8| {
            let mut a = [0u8; 20];
            a[19] = b;
            a
        };
        (
            CommitmentParams {
                depositor: addr(0xa1),
                recipient: addr(0xb2),
                amount: parse_u256("1000000000000000000").unwrap(),
                nonce: 7,
                vault: addr(0xc3),
                chain_id: 46630,
                token: token.map(|_| tok),
            },
            [0x11u8; 32],
        )
    }

    #[test]
    fn solidity_vector_native() {
        let (p, salt) = vector(None);
        assert_eq!(p.preimage(&salt).len(), 188);
        assert_eq!(
            hex0x(&p.commitment(&salt)),
            "0x6441d08c9090ede54f679c4c992757104af0310fd89de742e28ce6acf52aeead"
        );
    }

    #[test]
    fn solidity_vector_erc20() {
        let (p, salt) = vector(Some([0; 20]));
        assert_eq!(p.preimage(&salt).len(), 208);
        assert_eq!(
            hex0x(&p.commitment(&salt)),
            "0xec693746f036133d0728a6903cac5e7dd8bad9e1876995b7c1a0febd48ce7f09"
        );
    }

    #[test]
    fn selectors_match_cast_sig() {
        assert_eq!(hex::encode(selector(WITHDRAW_SIG)), "961af102");
        assert_eq!(hex::encode(selector(WITHDRAW_ERC20_SIG)), "76c122d0");
    }

    #[test]
    fn calldata_matches_cast_calldata() {
        // cast calldata "withdrawWithSecret(bytes32,address,uint256,bytes32)" 0x11..11 0x..b2 1e18 0x22..22
        let (p, salt) = vector(None);
        let cd = encode_withdraw(&p, &salt, &[0x22u8; 32]);
        assert_eq!(
            hex0x(&cd),
            "0x961af102\
             1111111111111111111111111111111111111111111111111111111111111111\
             00000000000000000000000000000000000000000000000000000000000000b2\
             0000000000000000000000000000000000000000000000000de0b6b3a7640000\
             2222222222222222222222222222222222222222222222222222222222222222"
        );
    }

    #[test]
    fn intent_vector() {
        // Same value as test_crossLanguageIntentVector, from
        // cast keccak $(cast abi-encode "f(bytes32,address,uint256,address,bytes32,uint256)" 0x11..11 0x..b2 1e18 0x..d4 0x22..22 7)
        let mut d4 = [0u8; 20];
        d4[19] = 0xd4;
        let (p, salt) = vector(Some(d4));
        assert_eq!(
            hex0x(&intent(&p, &salt, &[0x22u8; 32])),
            "0xa8417bb7aa23bc466a754aea261a21a21ad352ac433e4025789ad2e39c762149"
        );
        // cast sig "announceWithdrawal(bytes32)"
        assert_eq!(hex::encode(&encode_announce(&[0u8; 32])[..4]), "f6e4a721");
    }

    #[test]
    fn tampered_kdf_params_rejected() {
        let mut enc = encrypt_salt(&[7u8; 32], "pw", b"aad").unwrap();
        enc.m_cost_kib = 4 * 1024 * 1024;
        assert!(decrypt_salt(&enc, "pw", b"aad").is_err());
    }

    #[test]
    fn erc20_calldata_layout() {
        let (p, salt) = vector(Some([0; 20]));
        let cd = encode_withdraw(&p, &salt, &[0x22u8; 32]);
        assert_eq!(cd.len(), 4 + 5 * 32);
        assert_eq!(&cd[..4], &selector(WITHDRAW_ERC20_SIG));
        assert_eq!(cd[4 + 31], 0xd4); // token word first
        assert_eq!(&cd[36..68], &salt);
    }

    #[test]
    fn u256_parsing_roundtrip() {
        for s in [
            "0",
            "1",
            "255",
            "256",
            "1000000000000000000",
            "115792089237316195423570985008687907853269984665640564039457584007913129639935",
        ] {
            assert_eq!(u256_to_decimal(&parse_u256(s).unwrap()), s);
        }
        assert_eq!(
            parse_u256("0xde0b6b3a7640000").unwrap(),
            parse_u256("1000000000000000000").unwrap()
        );
        assert_eq!(parse_u256("1_000").unwrap(), parse_u256("1000").unwrap());
        assert!(parse_u256(
            "115792089237316195423570985008687907853269984665640564039457584007913129639936"
        )
        .is_err());
        assert!(parse_u256("12a").is_err());
        assert!(parse_u256("-1").is_err());
    }

    #[test]
    fn address_parsing() {
        assert!(parse_address("0x00000000000000000000000000000000000000a1").is_ok());
        assert!(parse_address("0xA1").is_err());
        assert!(parse_address("0xzz000000000000000000000000000000000000a1").is_err());
    }

    #[test]
    fn record_roundtrip_and_verify() {
        let (p, salt) = vector(Some([0; 20]));
        let rec = Record::new(&p, &salt, 0);
        let json = serde_json::to_string(&rec).unwrap();
        let back: Record = serde_json::from_str(&json).unwrap();
        assert_eq!(back, rec);
        assert_eq!(hex0x(&back.recompute().unwrap()), rec.commitment);

        let mut tampered = back.clone();
        tampered.amount = "2".into();
        assert_ne!(hex0x(&tampered.recompute().unwrap()), rec.commitment);
    }

    #[test]
    fn encrypted_record_roundtrip() {
        let (p, salt) = vector(None);
        let plain = Record::new(&p, &salt, 0);
        let mut rec = plain.clone();
        rec.encrypt("correct horse").unwrap();
        assert!(rec.is_encrypted());
        assert!(rec.secret_salt.is_empty());
        assert!(rec.salt().is_err());

        // Survives a JSON round trip and never serializes the plain salt.
        let json = serde_json::to_string(&rec).unwrap();
        assert!(!json.contains("1111111111111111"));
        assert!(!json.contains("secret_salt"));
        let mut back: Record = serde_json::from_str(&json).unwrap();

        assert!(back.clone().decrypt("wrong").is_err());
        back.decrypt("correct horse").unwrap();
        assert_eq!(back, plain);
    }

    #[test]
    fn ciphertext_bound_to_its_record() {
        let salt = [0x11u8; 32];
        let enc = encrypt_salt(&salt, "pw", b"record-a").unwrap();
        assert_eq!(decrypt_salt(&enc, "pw", b"record-a").unwrap(), salt);
        assert!(decrypt_salt(&enc, "pw", b"record-b").is_err());
        assert!(encrypt_salt(&salt, "", b"x").is_err());
    }

    #[test]
    fn query_calldata_matches_cast() {
        let mut a1 = [0u8; 20];
        a1[19] = 0xa1;
        let mut d4 = [0u8; 20];
        d4[19] = 0xd4;
        assert_eq!(hex::encode(&query::commitments(&a1)[..4]), "e8fcf723");
        assert_eq!(hex::encode(&query::nonces(&a1)[..4]), "7ecebe00");
        assert_eq!(
            hex::encode(&query::active_asset_count(&a1)[..4]),
            "29e36623"
        );
        assert_eq!(hex0x(&query::balances(&a1, &d4)), "0xc23f001f00000000000000000000000000000000000000000000000000000000000000a100000000000000000000000000000000000000000000000000000000000000d4");
        assert!(query::decode_word("0x01").is_err());
        // cast sig "intents(address)"
        assert_eq!(hex::encode(&query::intents(&a1)[..4]), "45790572");
        assert_eq!(
            query::decode_words(&format!("0x{}", "00".repeat(96)), 3)
                .unwrap()
                .len(),
            3
        );
        assert_eq!(query::parse_quantity("0xb626").unwrap(), 46630);
    }

    #[test]
    fn event_topics_match_cast_keccak() {
        // cast keccak "<event signature>"
        let expect = [
            (
                events::WITHDRAWAL_ANNOUNCED,
                "0xf128a29065bdbf91c72009666f8fcd259cf208157e7285d64140013e632a0339",
            ),
            (
                events::WITHDRAWN,
                "0x144f5f62c08d623a6f383205dc8d5ef825b693748e2977846e18121b6780413a",
            ),
            (
                events::COMMITMENT_UPDATED,
                "0x8cef94656dd6545ed712196c52d64156775bb27d14b6e3f20ef5f2a4c6ad8499",
            ),
            (
                events::DEPOSITED,
                "0x8752a472e571a816aea92eec8dae9baf628e840f4929fbcc2d155e6233ff68a7",
            ),
        ];
        for (sig, t) in expect {
            assert_eq!(hex0x(&events::topic(sig)), t, "{sig}");
        }
    }

    #[test]
    fn event_decoding() {
        let mut dep = [0u8; 20];
        dep[19] = 0xd1;
        let topics = [
            events::topic(events::WITHDRAWAL_ANNOUNCED),
            events::address_topic(&dep),
            [0x33u8; 32],
        ];
        let data = u64_to_u256(7);
        assert_eq!(
            events::decode(&topics, &data).unwrap(),
            Some(events::VaultEvent::Announced {
                intent: [0x33u8; 32],
                nonce: "7".into()
            })
        );
        assert!(events::decode(&topics, &[]).is_err());
        assert_eq!(events::decode(&[[9u8; 32]], &data).unwrap(), None);
    }

    #[test]
    fn revert_decoding() {
        // cast sig "InvalidPreimage()" / "AnnouncementPending(uint256)"
        assert!(decode_revert(&hex::decode("1968a902").unwrap()).starts_with("InvalidPreimage"));
        let mut pending = hex::decode("287e9dce").unwrap();
        pending.extend_from_slice(&u64_to_u256(1700000000));
        assert_eq!(
            decode_revert(&pending),
            "AnnouncementPending: another announcement is pending and cannot be replaced yet (replaceable at unix 1700000000)"
        );
        // cast calldata "Error(string)" "boom"
        let err = hex::decode("08c379a000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000004626f6f6d00000000000000000000000000000000000000000000000000000000").unwrap();
        assert_eq!(decode_revert(&err), "Error: boom");
        assert_eq!(decode_revert(&[]), "reverted without a reason");
        assert!(decode_revert(&[1, 2, 3, 4]).starts_with("unknown error"));
    }

    #[test]
    fn backup_roundtrip() {
        let (p, salt) = vector(None);
        let plain = Record::new(&p, &salt, 0);
        let mut enc = plain.clone();
        enc.encrypt("record pw").unwrap();
        let contents = BackupContents {
            records: vec![plain, enc],
            accounts: vec![("main".into(), wots::AccountKey::new(&[0x44; 32], 0))],
        };
        let b = Backup::create(&contents, "backup pw", 1).unwrap();
        let json = serde_json::to_string(&b).unwrap();
        assert!(!json.contains("1111111111111111"));
        assert!(!json.contains("4444444444444444"));
        let back: Backup = serde_json::from_str(&json).unwrap();
        assert!(back.open("wrong").is_err());
        assert_eq!(back.open("backup pw").unwrap(), contents);

        // Two equal-size slots; one is random filler without a decoy.
        assert_eq!(back.payloads.len(), 2);
        assert_eq!(
            back.payloads[0].ciphertext.len(),
            back.payloads[1].ciphertext.len()
        );
        let mut cut = back.clone();
        for p in cut.payloads.iter_mut() {
            let flipped = u8::from_str_radix(&p.ciphertext[10..12], 16).unwrap() ^ 0x01;
            p.ciphertext
                .replace_range(10..12, &format!("{flipped:02x}"));
        }
        assert!(cut.open("backup pw").is_err());

        let bad = BackupContents {
            records: vec![],
            accounts: vec![("../x".into(), wots::AccountKey::new(&[0x44; 32], 0))],
        };
        let b = Backup::create(&bad, "pw", 1).unwrap();
        assert!(b.open("pw").is_err());
    }

    #[test]
    fn backup_decoy_and_duress() {
        let (p, salt) = vector(None);
        let real = BackupContents {
            records: vec![Record::new(&p, &salt, 0)],
            accounts: vec![],
        };
        let decoy = BackupContents::default();
        let b =
            Backup::create_with_decoy(&real, "real pw", Some((&decoy, "duress pw")), 1).unwrap();
        assert_eq!(b.open("real pw").unwrap(), real);
        assert_eq!(b.open("duress pw").unwrap(), decoy);
        assert!(b.open("other").is_err());
        // Same slot sizes as a backup without a decoy of the same contents: presence of a decoy is not visible.
        let plain = Backup::create(&real, "real pw", 1).unwrap();
        assert_eq!(
            b.payloads[0].ciphertext.len(),
            plain.payloads[0].ciphertext.len()
        );
        assert!(Backup::create_with_decoy(&real, "same", Some((&decoy, "same")), 1).is_err());
    }

    #[test]
    fn backup_rejects_bad_public_fields_of_encrypted_records() {
        let (p, salt) = vector(None);
        let mut r = Record::new(&p, &salt, 0);
        r.encrypt("rec pw").unwrap();
        let mut evil = r.clone();
        evil.depositor = "0x../../ab".into(); // would become part of a file name
        let b = Backup::create(
            &BackupContents {
                records: vec![evil],
                accounts: vec![],
            },
            "pw",
            1,
        )
        .unwrap();
        assert!(b.open("pw").is_err());
        let mut short = r.clone();
        short.commitment = "0x1234".into();
        let b = Backup::create(
            &BackupContents {
                records: vec![short],
                accounts: vec![],
            },
            "pw",
            1,
        )
        .unwrap();
        assert!(b.open("pw").is_err());
        let ok = Backup::create(
            &BackupContents {
                records: vec![r],
                accounts: vec![],
            },
            "pw",
            1,
        )
        .unwrap();
        assert!(ok.open("pw").is_ok());
        // Slot size comes from a fixed ladder: 64 KiB plaintext for small backups.
        assert_eq!(
            strip_0x(&ok.payloads[0].ciphertext).len() / 2,
            64 * 1024 + 16
        );
    }

    #[test]
    fn backup_v1_still_opens() {
        let (p, salt) = vector(None);
        let c = BackupContents {
            records: vec![Record::new(&p, &salt, 0)],
            accounts: vec![],
        };
        let v1 = Backup {
            format: BACKUP_FORMAT.into(),
            version: 1,
            created_at: 1,
            record_count: Some(1),
            account_count: Some(0),
            payload: Some(seal(&serde_json::to_vec(&c).unwrap(), "pw", BACKUP_AAD).unwrap()),
            payloads: vec![],
        };
        let json = serde_json::to_string(&v1).unwrap();
        let back: Backup = serde_json::from_str(&json).unwrap();
        assert_eq!(back.open("pw").unwrap(), c);
    }

    #[test]
    fn backup_shares_roundtrip() {
        let data = br#"{"format":"qward-backup","version":2}"#.to_vec();
        let shares = split_backup(&data, 2, 3).unwrap();
        assert_eq!(shares.len(), 3);
        assert_eq!(
            combine_backup(&[shares[2].clone(), shares[0].clone()]).unwrap(),
            data
        );
        assert!(combine_backup(&[shares[1].clone()]).is_err());
        let mut bad = shares[1].clone();
        let flipped = u8::from_str_radix(&bad.data[2..4], 16).unwrap() ^ 0x01;
        bad.data.replace_range(2..4, &format!("{flipped:02x}"));
        assert!(combine_backup(&[shares[0].clone(), bad]).is_err());
        let other = split_backup(&data, 2, 3).unwrap();
        assert!(combine_backup(&[shares[0].clone(), other[1].clone()]).is_err());
    }

    #[test]
    fn random_salts_differ() {
        assert_ne!(random_salt().unwrap(), random_salt().unwrap());
    }
}
