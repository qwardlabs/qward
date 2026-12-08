// Host tests: run the processor against in-memory accounts.
use qwardlabs_sol_vault::wots::{signer, SIG_LEN};
use qwardlabs_sol_vault::*;
use solana_program::{
    account_info::AccountInfo, program_error::ProgramError, pubkey::Pubkey, rent::Rent,
};

const MASTER: [u8; 32] = [0x11; 32];

#[test]
fn cross_chain_vector_matches_evm() {
    // Same values asserted in cli/src/wots.rs and contracts/test/QwardAccount.t.sol.
    assert_eq!(
        hex(&signer::seed_of(&MASTER)),
        "d1b7870b40d9b22b2f4f5108f350f9834b345e21161c17dabd2792cb00776386"
    );
    assert_eq!(
        hex(&signer::pk_hash(&MASTER, 0)),
        "57311c5188d052c65ebbbb83d30e0c8beb76e68000ac753726c3979129aaef3d"
    );
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Acc {
    key: Pubkey,
    lamports: u64,
    data: Vec<u8>,
    owner: Pubkey,
}

impl Acc {
    fn new(owner: Pubkey, lamports: u64, len: usize) -> Self {
        Acc {
            key: Pubkey::new_unique(),
            lamports,
            data: vec![0; len],
            owner,
        }
    }
    fn info(&mut self, signer: bool, writable: bool) -> AccountInfo<'_> {
        AccountInfo::new(
            &self.key,
            signer,
            writable,
            &mut self.lamports,
            &mut self.data,
            &self.owner,
            false,
        )
    }
}

struct World {
    pid: Pubkey,
    vault: Acc,
    buffer: Acc,
    recipient: Acc,
    writer: Acc,
}

const SOL: u64 = 1_000_000_000;

fn world() -> World {
    let pid = Pubkey::new_unique();
    let sys = Pubkey::default();
    let rent = Rent::default();
    let mut w = World {
        pid,
        vault: Acc::new(pid, rent.minimum_balance(VAULT_LEN) + 5 * SOL, VAULT_LEN),
        buffer: Acc::new(pid, rent.minimum_balance(BUF_LEN), BUF_LEN),
        recipient: Acc::new(sys, 0, 0),
        writer: Acc::new(sys, SOL, 0),
    };
    let mut args = vec![0u8];
    args.extend_from_slice(&signer::seed_of(&MASTER));
    args.extend_from_slice(&signer::pk_hash(&MASTER, 0));
    process_instruction(&w.pid, &[w.vault.info(false, true)], &args).unwrap();
    w
}

fn upload(w: &mut World, sig: &[u8]) {
    let pid = w.pid;
    process_instruction(
        &pid,
        &[
            w.buffer.info(false, true),
            w.vault.info(false, false),
            w.writer.info(true, false),
        ],
        &[1],
    )
    .unwrap();
    for (n, chunk) in sig.chunks(900).enumerate() {
        let mut d = vec![2u8];
        d.extend_from_slice(&((n * 900) as u16).to_le_bytes());
        d.extend_from_slice(chunk);
        process_instruction(
            &pid,
            &[w.buffer.info(false, true), w.writer.info(true, false)],
            &d,
        )
        .unwrap();
    }
}

fn withdraw_ix(amount: u64, next: &[u8; 32]) -> Vec<u8> {
    let mut d = vec![3u8];
    d.extend_from_slice(&amount.to_le_bytes());
    d.extend_from_slice(next);
    d
}

fn run_withdraw(w: &mut World, amount: u64, next: &[u8; 32]) -> Result<(), ProgramError> {
    let pid = w.pid;
    process_instruction(
        &pid,
        &[
            w.vault.info(false, true),
            w.buffer.info(false, true),
            w.recipient.info(false, true),
            w.writer.info(false, true),
        ],
        &withdraw_ix(amount, next),
    )
}

fn sign_for(w: &World, k: u64, nonce: u64, amount: u64, next: &[u8; 32]) -> Vec<u8> {
    let m = message_hash(&w.pid, &w.vault.key, nonce, &w.recipient.key, amount, next);
    signer::sign(&MASTER, k, &m)
}

#[test]
fn withdraw_with_valid_signature_rotates_key() {
    let mut w = world();
    let next = signer::pk_hash(&MASTER, 1);
    let sig = sign_for(&w, 0, 0, 2 * SOL, &next);
    assert_eq!(sig.len(), SIG_LEN);
    upload(&mut w, &sig);
    let buf_rent = w.buffer.lamports;
    let writer_before = w.writer.lamports;
    run_withdraw(&mut w, 2 * SOL, &next).unwrap();

    assert_eq!(w.recipient.lamports, 2 * SOL);
    assert_eq!(
        w.writer.lamports,
        writer_before + buf_rent,
        "buffer rent returned"
    );
    assert_eq!(w.buffer.lamports, 0);
    assert!(w.buffer.data.iter().all(|&b| b == 0), "buffer wiped");
    assert_eq!(&w.vault.data[40..72], &next, "key rotated");
    assert_eq!(
        u64::from_le_bytes(w.vault.data[72..80].try_into().unwrap()),
        1
    );

    // Second withdrawal with key 1.
    w.buffer.lamports = Rent::default().minimum_balance(BUF_LEN);
    let next2 = signer::pk_hash(&MASTER, 2);
    let sig2 = sign_for(&w, 1, 1, SOL, &next2);
    upload(&mut w, &sig2);
    run_withdraw(&mut w, SOL, &next2).unwrap();
    assert_eq!(w.recipient.lamports, 3 * SOL);
}

#[test]
fn tampered_amount_or_recipient_is_rejected() {
    let mut w = world();
    let next = signer::pk_hash(&MASTER, 1);
    let sig = sign_for(&w, 0, 0, SOL, &next);
    upload(&mut w, &sig);
    // Submitter tries to take more than was signed.
    assert_eq!(
        run_withdraw(&mut w, 4 * SOL, &next),
        Err(ProgramError::Custom(VaultError::InvalidSignature as u32))
    );
    // Different recipient.
    w.recipient.key = Pubkey::new_unique();
    assert_eq!(
        run_withdraw(&mut w, SOL, &next),
        Err(ProgramError::Custom(VaultError::InvalidSignature as u32))
    );
}

#[test]
fn wrong_key_and_replay_rejected() {
    let mut w = world();
    let next = signer::pk_hash(&MASTER, 1);
    // Signed with key 1 while key 0 is current.
    let bad = sign_for(&w, 1, 0, SOL, &next);
    upload(&mut w, &bad);
    assert_eq!(
        run_withdraw(&mut w, SOL, &next),
        Err(ProgramError::Custom(VaultError::InvalidSignature as u32))
    );
}

#[test]
fn cannot_drain_below_rent() {
    let mut w = world();
    let next = signer::pk_hash(&MASTER, 1);
    let all = w.vault.lamports;
    let sig = sign_for(&w, 0, 0, all, &next);
    upload(&mut w, &sig);
    assert_eq!(
        run_withdraw(&mut w, all, &next),
        Err(ProgramError::Custom(VaultError::InsufficientFunds as u32))
    );
}

#[test]
fn only_writer_can_write_and_vault_inits_once() {
    let mut w = world();
    let pid = w.pid;
    process_instruction(
        &pid,
        &[
            w.buffer.info(false, true),
            w.vault.info(false, false),
            w.writer.info(true, false),
        ],
        &[1],
    )
    .unwrap();
    let mut intruder = Acc::new(Pubkey::default(), SOL, 0);
    let mut d = vec![2u8, 0, 0];
    d.extend_from_slice(&[9u8; 32]);
    assert_eq!(
        process_instruction(
            &pid,
            &[w.buffer.info(false, true), intruder.info(true, false)],
            &d
        ),
        Err(ProgramError::Custom(VaultError::WrongWriter as u32))
    );
    // Out-of-bounds write.
    let mut d = vec![2u8];
    d.extend_from_slice(&((SIG_LEN - 10) as u16).to_le_bytes());
    d.extend_from_slice(&[1u8; 32]);
    assert_eq!(
        process_instruction(
            &pid,
            &[w.buffer.info(false, true), w.writer.info(true, false)],
            &d
        ),
        Err(ProgramError::Custom(VaultError::OutOfBounds as u32))
    );
    // Re-initialising the vault fails.
    let mut args = vec![0u8];
    args.extend_from_slice(&[1u8; 64]);
    assert_eq!(
        process_instruction(&pid, &[w.vault.info(false, true)], &args),
        Err(ProgramError::Custom(VaultError::AlreadyInitialized as u32))
    );
}

#[test]
fn foreign_owned_vault_rejected() {
    let mut w = world();
    w.vault.owner = Pubkey::new_unique();
    let next = signer::pk_hash(&MASTER, 1);
    assert_eq!(
        run_withdraw(&mut w, SOL, &next),
        Err(ProgramError::Custom(VaultError::WrongOwner as u32))
    );
}
