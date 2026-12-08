//! Qward Solana vault: SOL that only a one-time Winternitz (keccak256) signature can release.
//! No Ed25519 key controls the funds. Same signature scheme as `QwardAccount.sol` on EVM chains.
//!
//! Accounts are created by the client with `SystemProgram.createAccount(owner = this program)` and
//! initialised in the SAME transaction (so nobody can initialise them first). The keypair used to create
//! an account has no power afterwards: only this program can change a program-owned account.
//!
//! A Winternitz signature is 2,144 bytes, larger than one Solana transaction (1,232 bytes), so it is
//! uploaded into a buffer account in chunks and checked by `Withdraw`. Tampering cannot help an attacker:
//! only the buffer's writer can write, and a wrong signature only fails verification.
//!
//! Instructions (first byte = tag, integers little-endian):
//!   0 InitVault   [seed: 32][pk_hash: 32]                 accounts: vault (w)
//!   1 InitBuffer                                           accounts: buffer (w), vault, writer (s)
//!   2 WriteSig    [offset: u16][bytes…]                    accounts: buffer (w), writer (s)
//!   3 Withdraw    [amount: u64][next_pk_hash: 32]          accounts: vault (w), buffer (w), recipient (w), writer (w)
//!
//! Signed message:
//!   keccak256(TYPEHASH || program_id || vault || u256(nonce) || recipient || u256(amount) || next_pk_hash)
//!   TYPEHASH = keccak256("QwardSolVault.withdraw.v1")
//!
//! Deposits are plain SOL transfers to the vault address.

pub mod wots;

use solana_program::{
    account_info::AccountInfo, entrypoint::ProgramResult, msg, program_error::ProgramError,
    pubkey::Pubkey,
};
use wots::{keccak, Bytes32, SIG_LEN};

pub const VAULT_MAGIC: &[u8; 8] = b"QWDVLT01";
pub const BUF_MAGIC: &[u8; 8] = b"QWDSIG01";
/// magic 8 | seed 32 | pk_hash 32 | nonce 8
pub const VAULT_LEN: usize = 8 + 32 + 32 + 8;
/// magic 8 | vault 32 | writer 32 | signature 2144
pub const BUF_LEN: usize = 8 + 32 + 32 + SIG_LEN;
pub const TYPEHASH_STR: &[u8] = b"QwardSolVault.withdraw.v1";

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum VaultError {
    WrongOwner = 1,
    BadLength,
    AlreadyInitialized,
    NotInitialized,
    ZeroKey,
    SameKey,
    InvalidSignature,
    NotSigner,
    NotWritable,
    WrongBuffer,
    WrongWriter,
    OutOfBounds,
    InsufficientFunds,
    NotRentExempt,
    BadInstruction,
    BadRecipient,
}

impl From<VaultError> for ProgramError {
    fn from(e: VaultError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

fn u256(v: u64) -> Bytes32 {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

/// The 32-byte hash the owner signs for one withdrawal.
pub fn message_hash(
    program_id: &Pubkey,
    vault: &Pubkey,
    nonce: u64,
    recipient: &Pubkey,
    amount: u64,
    next_pk_hash: &Bytes32,
) -> Bytes32 {
    keccak(&[
        &keccak(&[TYPEHASH_STR]),
        program_id.as_ref(),
        vault.as_ref(),
        &u256(nonce),
        recipient.as_ref(),
        &u256(amount),
        next_pk_hash,
    ])
}

fn rent_min(len: usize) -> Result<u64, ProgramError> {
    #[cfg(target_os = "solana")]
    {
        use solana_program::sysvar::Sysvar;
        Ok(solana_program::rent::Rent::get()?.minimum_balance(len))
    }
    #[cfg(not(target_os = "solana"))]
    {
        Ok(solana_program::rent::Rent::default().minimum_balance(len))
    }
}

fn owned(program_id: &Pubkey, a: &AccountInfo) -> ProgramResult {
    if a.owner != program_id {
        return Err(VaultError::WrongOwner.into());
    }
    Ok(())
}

fn writable(a: &AccountInfo) -> ProgramResult {
    if !a.is_writable {
        return Err(VaultError::NotWritable.into());
    }
    Ok(())
}

fn arr32(b: &[u8]) -> Bytes32 {
    let mut o = [0u8; 32];
    o.copy_from_slice(&b[..32]);
    o
}

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let (&tag, rest) = data.split_first().ok_or(VaultError::BadInstruction)?;
    match tag {
        0 => init_vault(program_id, accounts, rest),
        1 => init_buffer(program_id, accounts),
        2 => write_sig(program_id, accounts, rest),
        3 => withdraw(program_id, accounts, rest),
        _ => Err(VaultError::BadInstruction.into()),
    }
}

fn init_vault(program_id: &Pubkey, accounts: &[AccountInfo], args: &[u8]) -> ProgramResult {
    let vault = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    owned(program_id, vault)?;
    writable(vault)?;
    if args.len() != 64 {
        return Err(VaultError::BadInstruction.into());
    }
    let seed = arr32(&args[..32]);
    let pk = arr32(&args[32..]);
    if pk == [0u8; 32] {
        return Err(VaultError::ZeroKey.into());
    }
    if vault.lamports() < rent_min(VAULT_LEN)? {
        return Err(VaultError::NotRentExempt.into());
    }
    let mut d = vault.try_borrow_mut_data()?;
    if d.len() != VAULT_LEN {
        return Err(VaultError::BadLength.into());
    }
    if d[..8] != [0u8; 8] {
        return Err(VaultError::AlreadyInitialized.into());
    }
    d[..8].copy_from_slice(VAULT_MAGIC);
    d[8..40].copy_from_slice(&seed);
    d[40..72].copy_from_slice(&pk);
    d[72..80].copy_from_slice(&0u64.to_le_bytes());
    msg!("qward: vault initialised");
    Ok(())
}

fn init_buffer(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let [buffer, vault, writer, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    owned(program_id, buffer)?;
    owned(program_id, vault)?;
    writable(buffer)?;
    if !writer.is_signer {
        return Err(VaultError::NotSigner.into());
    }
    if vault.try_borrow_data()?.get(..8) != Some(VAULT_MAGIC.as_slice()) {
        return Err(VaultError::NotInitialized.into());
    }
    if buffer.lamports() < rent_min(BUF_LEN)? {
        return Err(VaultError::NotRentExempt.into());
    }
    let mut d = buffer.try_borrow_mut_data()?;
    if d.len() != BUF_LEN {
        return Err(VaultError::BadLength.into());
    }
    if d[..8] != [0u8; 8] {
        return Err(VaultError::AlreadyInitialized.into());
    }
    d[..8].copy_from_slice(BUF_MAGIC);
    d[8..40].copy_from_slice(vault.key.as_ref());
    d[40..72].copy_from_slice(writer.key.as_ref());
    Ok(())
}

fn write_sig(program_id: &Pubkey, accounts: &[AccountInfo], args: &[u8]) -> ProgramResult {
    let [buffer, writer, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    owned(program_id, buffer)?;
    writable(buffer)?;
    if !writer.is_signer {
        return Err(VaultError::NotSigner.into());
    }
    if args.len() < 2 {
        return Err(VaultError::BadInstruction.into());
    }
    let offset = u16::from_le_bytes([args[0], args[1]]) as usize;
    let chunk = &args[2..];
    if offset + chunk.len() > SIG_LEN {
        return Err(VaultError::OutOfBounds.into());
    }
    let mut d = buffer.try_borrow_mut_data()?;
    if d.len() != BUF_LEN || &d[..8] != BUF_MAGIC {
        return Err(VaultError::NotInitialized.into());
    }
    if d[40..72] != *writer.key.as_ref() {
        return Err(VaultError::WrongWriter.into());
    }
    d[72 + offset..72 + offset + chunk.len()].copy_from_slice(chunk);
    Ok(())
}

fn withdraw(program_id: &Pubkey, accounts: &[AccountInfo], args: &[u8]) -> ProgramResult {
    let [vault, buffer, recipient, writer, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    owned(program_id, vault)?;
    owned(program_id, buffer)?;
    for a in [vault, buffer, recipient, writer] {
        writable(a)?;
    }
    if recipient.key == vault.key || recipient.key == buffer.key {
        return Err(VaultError::BadRecipient.into());
    }
    if args.len() != 40 {
        return Err(VaultError::BadInstruction.into());
    }
    let amount = u64::from_le_bytes(args[..8].try_into().unwrap());
    let next = arr32(&args[8..40]);
    if next == [0u8; 32] {
        return Err(VaultError::ZeroKey.into());
    }

    {
        let b = buffer.try_borrow_data()?;
        if b.len() != BUF_LEN || &b[..8] != BUF_MAGIC {
            return Err(VaultError::NotInitialized.into());
        }
        if b[8..40] != *vault.key.as_ref() {
            return Err(VaultError::WrongBuffer.into());
        }
        if b[40..72] != *writer.key.as_ref() {
            return Err(VaultError::WrongWriter.into());
        }
        let mut v = vault.try_borrow_mut_data()?;
        if v.len() != VAULT_LEN || &v[..8] != VAULT_MAGIC {
            return Err(VaultError::NotInitialized.into());
        }
        let seed = arr32(&v[8..40]);
        let pk = arr32(&v[40..72]);
        let nonce = u64::from_le_bytes(v[72..80].try_into().unwrap());
        if next == pk {
            return Err(VaultError::SameKey.into());
        }
        let m = message_hash(program_id, vault.key, nonce, recipient.key, amount, &next);
        if wots::recover_pk_hash(&seed, &m, &b[72..72 + SIG_LEN]) != pk {
            return Err(VaultError::InvalidSignature.into());
        }
        let keep = rent_min(VAULT_LEN)?;
        if vault.lamports().saturating_sub(keep) < amount {
            return Err(VaultError::InsufficientFunds.into());
        }
        // Effects: rotate the key and bump the nonce before moving lamports.
        v[40..72].copy_from_slice(&next);
        v[72..80].copy_from_slice(&(nonce + 1).to_le_bytes());
    }

    **vault.try_borrow_mut_lamports()? -= amount;
    **recipient.try_borrow_mut_lamports()? += amount;

    // Close the buffer: its rent goes back to the writer, data is wiped.
    let rent_back = buffer.lamports();
    **buffer.try_borrow_mut_lamports()? = 0;
    **writer.try_borrow_mut_lamports()? += rent_back;
    buffer.try_borrow_mut_data()?.fill(0);
    msg!("qward: withdrawal executed, key rotated");
    Ok(())
}
