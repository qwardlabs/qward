use std::cell::RefCell;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use qward::*;
use serde_json::{json, Value};

const DEFAULT_STATE_DIR: &str = ".qward";
const PASSWORD_ENV: &str = "QWARD_PASSWORD";

#[derive(Parser)]
#[command(
    name = "qward",
    version,
    about = "Local-first commitment tool for QwardVault"
)]
struct Cli {
    /// Directory where salt records are stored (never uploaded anywhere).
    #[arg(long, global = true, default_value = DEFAULT_STATE_DIR)]
    state_dir: PathBuf,

    /// Print machine-readable JSON instead of text.
    #[arg(long, global = true)]
    json: bool,

    /// Encrypt the salt of newly written records with a password (Argon2id + XChaCha20-Poly1305).
    /// Password comes from $QWARD_PASSWORD or an interactive prompt.
    #[arg(long, global = true)]
    encrypt: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the local state directory.
    Init,
    /// Generate a fresh 32-byte salt and compute the commitment for one future withdrawal.
    Commit(CommitArgs),
    /// Recompute a record's commitment from its salt and compare.
    Verify {
        /// Record JSON written by `commit`.
        #[arg(long)]
        record: PathBuf,
        /// Commitment to compare against, e.g. output of `cast call <vault> "commitments(address)(bytes32)" <you>`.
        #[arg(long)]
        expected: Option<String>,
    },
    /// Output the two calldatas of a withdrawal: announceWithdrawal, then withdrawWithSecret /
    /// withdrawErc20WithSecret in a later block.
    EncodeWithdraw(EncodeArgs),
    /// Read commitment, nonce and balances from the chain (read-only RPC calls).
    Status(StatusArgs),
    /// Follow the vault's events for one depositor and flag announcements this CLI did not create.
    Watch(WatchArgs),
    /// Dry-run a transaction with eth_call (nothing is sent) and explain a revert.
    Simulate(SimulateArgs),
    /// Write every record of the state dir into one password-encrypted backup file.
    Backup(BackupArgs),
    /// Restore records from a backup file (or from share files) into the state dir. Existing files are never overwritten.
    Restore {
        /// Backup file. Use --shares instead for a split backup.
        #[arg(long, required_unless_present = "shares", conflicts_with = "shares")]
        file: Option<PathBuf>,
        /// Share files of a split backup (at least the threshold).
        #[arg(long, num_args = 1..)]
        shares: Vec<PathBuf>,
        /// Only list what would be restored.
        #[arg(long)]
        dry_run: bool,
    },
    /// Describe calldata in plain words before you sign it (vault, Qward Account, ERC-20). Offline.
    Explain {
        /// Target address of the transaction.
        #[arg(long)]
        to: String,
        /// Calldata (0x…). Empty for a plain transfer.
        #[arg(long, default_value = "0x")]
        data: String,
        /// Value in wei (decimal or 0x-hex).
        #[arg(long, default_value = "0")]
        value: String,
    },
    /// Qward Account: a contract wallet controlled by one-time hash-based (Winternitz) signatures.
    Account {
        #[command(subcommand)]
        cmd: AccountCmd,
    },
}

#[derive(Subcommand)]
enum AccountCmd {
    /// Create a new key (master secret stays in the state dir) and print the constructor arguments.
    New {
        #[arg(long, default_value = "default")]
        name: String,
    },
    /// Sign one call with the next one-time key and print the `execute` calldata.
    Sign(AccountSignArgs),
    /// Compare the on-chain account (nonce, public key) with the local key.
    Status {
        #[arg(long, default_value = "default")]
        name: String,
        /// Deployed QwardAccount address.
        #[arg(long)]
        account: String,
        #[arg(long, env = "QWARD_RPC_URL")]
        rpc_url: String,
    },
}

#[derive(Args)]
struct AccountSignArgs {
    #[arg(long, default_value = "default")]
    name: String,
    /// Deployed QwardAccount address.
    #[arg(long)]
    account: String,
    #[arg(long)]
    chain_id: u64,
    /// Call target.
    #[arg(long)]
    to: String,
    /// Native value in wei (decimal or 0x-hex).
    #[arg(long, default_value = "0")]
    value: String,
    /// Calldata for the target (e.g. from `cast calldata`). Empty for a plain transfer.
    #[arg(long, default_value = "0x")]
    data: String,
    /// Key index / account nonce. Default: the on-chain nonce with --rpc-url, else the next unused local key.
    #[arg(long)]
    nonce: Option<u64>,
    /// Gas the inner call receives. Signed into the message; a submitter must provide enough for it.
    #[arg(long, default_value_t = wots::DEFAULT_GAS_LIMIT, value_parser = clap::value_parser!(u64).range(0..=wots::MAX_GAS_LIMIT))]
    gas_limit: u64,
    /// Read nonce and public key from the chain first (recommended).
    #[arg(long, env = "QWARD_RPC_URL")]
    rpc_url: Option<String>,
}

#[derive(Args)]
struct BackupArgs {
    /// Backup file to create (never overwritten). With --shares: a directory for the share files.
    #[arg(long)]
    out: PathBuf,
    /// Split the backup into this many share files (Shamir). Any --threshold of them rebuild it.
    #[arg(long, value_parser = clap::value_parser!(u8).range(2..=16))]
    shares: Option<u8>,
    #[arg(long, default_value_t = 2, requires = "shares", value_parser = clap::value_parser!(u8).range(2..=16))]
    threshold: u8,
    /// Add a decoy: the contents of this state dir, opened by a separate duress password
    /// ($QWARD_DURESS_PASSWORD or prompt). Use an empty or harmless state dir.
    #[arg(long)]
    decoy_state_dir: Option<PathBuf>,
}

#[derive(Args)]
struct WatchArgs {
    #[arg(long, env = "QWARD_RPC_URL")]
    rpc_url: String,
    /// Take vault and depositor from this record.
    #[arg(long, conflicts_with_all = ["vault", "depositor"])]
    record: Option<PathBuf>,
    #[arg(long, required_unless_present = "record")]
    vault: Option<String>,
    #[arg(long, required_unless_present = "record")]
    depositor: Option<String>,
    /// First block to scan. Default: the current block.
    #[arg(long)]
    from_block: Option<u64>,
    /// Seconds between polls.
    #[arg(long, default_value_t = 12)]
    interval: u64,
    /// Scan up to the current block once and exit (non-zero exit if an unknown announcement is found).
    #[arg(long)]
    once: bool,
    /// Blocks per eth_getLogs request.
    #[arg(long, default_value_t = 2000)]
    chunk: u64,
    /// An intent you made elsewhere (for example in the web app); not flagged. Repeatable.
    #[arg(long = "known-intent", value_name = "BYTES32")]
    known_intent: Vec<String>,
}

#[derive(Args)]
struct SimulateArgs {
    #[arg(long, env = "QWARD_RPC_URL")]
    rpc_url: String,
    /// Sender (your EOA).
    #[arg(long)]
    from: String,
    /// Target contract (the vault).
    #[arg(long)]
    to: String,
    /// Calldata, e.g. `announce_calldata` or `calldata` from encode-withdraw.
    #[arg(long)]
    data: String,
    /// Native value in wei (decimal or 0x-hex).
    #[arg(long, default_value = "0")]
    value: String,
}

#[derive(Args)]
struct CommitArgs {
    /// Your EOA (msg.sender when withdrawing).
    #[arg(long)]
    depositor: String,
    /// Where the withdrawal will send funds.
    #[arg(long)]
    recipient: String,
    /// Exact amount (wei / token base units). Decimal or 0x-hex.
    #[arg(long)]
    amount: String,
    /// Nonce the vault will hold at withdrawal time (`nonces(depositor)`; 0 for a new account).
    #[arg(long)]
    nonce: u64,
    #[arg(long)]
    chain_id: u64,
    /// QwardVault address.
    #[arg(long)]
    vault: String,
    /// ERC-20 token address. Omit for the native asset.
    #[arg(long)]
    token: Option<String>,
    /// Also print the secret salt. Off by default to keep it out of terminal logs.
    #[arg(long)]
    show_salt: bool,
}

#[derive(Args)]
struct EncodeArgs {
    /// Record for the withdrawal being executed now.
    #[arg(long)]
    record: PathBuf,
    /// Use an existing next commitment.
    #[arg(long, conflicts_with_all = ["next_recipient", "close"])]
    next_commitment: Option<String>,
    /// Generate the next record (nonce + 1) for this recipient.
    #[arg(long, requires = "next_amount", conflicts_with = "close")]
    next_recipient: Option<String>,
    /// Amount for the generated next record.
    #[arg(long, requires = "next_recipient")]
    next_amount: Option<String>,
    /// Token for the generated next record (omit for native).
    #[arg(long, requires = "next_recipient")]
    next_token: Option<String>,
    /// Set next commitment to zero. The vault only accepts this when the withdrawal empties every balance.
    #[arg(long)]
    close: bool,
}

#[derive(Args)]
struct StatusArgs {
    /// JSON-RPC endpoint.
    #[arg(long, env = "QWARD_RPC_URL")]
    rpc_url: String,
    /// Take vault, depositor and token from this record and check it against the chain.
    #[arg(long, conflicts_with_all = ["vault", "depositor"])]
    record: Option<PathBuf>,
    #[arg(long, required_unless_present = "record")]
    vault: Option<String>,
    #[arg(long, required_unless_present = "record")]
    depositor: Option<String>,
    /// Also show the balance of this ERC-20 token.
    #[arg(long)]
    token: Option<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let pw = Password::default();
    match &cli.cmd {
        Cmd::Init => cmd_init(&cli),
        Cmd::Commit(a) => cmd_commit(&cli, &pw, a),
        Cmd::Verify { record, expected } => cmd_verify(&cli, &pw, record, expected.as_deref()),
        Cmd::EncodeWithdraw(a) => cmd_encode(&cli, &pw, a),
        Cmd::Status(a) => cmd_status(&cli, a),
        Cmd::Watch(a) => cmd_watch(&cli, a),
        Cmd::Simulate(a) => cmd_simulate(&cli, a),
        Cmd::Backup(a) => cmd_backup(&cli, &pw, a),
        Cmd::Restore {
            file,
            shares,
            dry_run,
        } => cmd_restore(&cli, &pw, file.as_deref(), shares, *dry_run),
        Cmd::Account { cmd } => cmd_account(&cli, &pw, cmd),
        Cmd::Explain { to, data, value } => cmd_explain(&cli, to, data, value),
    }
}

// ---------------------------------------------------------------------------
// Password handling (asked at most once per run)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Password(RefCell<Option<String>>);

impl Password {
    /// `confirm` asks twice when typing a new password interactively.
    fn get(&self, confirm: bool) -> Result<String> {
        if let Some(p) = self.0.borrow().as_ref() {
            return Ok(p.clone());
        }
        let p = match std::env::var(PASSWORD_ENV) {
            Ok(p) if !p.is_empty() => p,
            _ => {
                let p = rpassword::prompt_password("Record password: ")
                    .context("reading password (or set QWARD_PASSWORD)")?;
                if confirm && rpassword::prompt_password("Repeat password: ")? != p {
                    bail!("passwords do not match");
                }
                p
            }
        };
        if p.is_empty() {
            bail!("password must not be empty");
        }
        *self.0.borrow_mut() = Some(p.clone());
        Ok(p)
    }
}

// ---------------------------------------------------------------------------

fn cmd_init(cli: &Cli) -> Result<()> {
    ensure_state_dir(&cli.state_dir)?;
    if cli.json {
        println!("{}", json!({ "state_dir": cli.state_dir }));
    } else {
        println!("state directory ready: {}", cli.state_dir.display());
        println!("Back this folder up offline and keep it out of git. Use --encrypt to password-protect salts.");
    }
    Ok(())
}

fn cmd_commit(cli: &Cli, pw: &Password, a: &CommitArgs) -> Result<()> {
    let params = CommitmentParams {
        depositor: parse_address(&a.depositor)?,
        recipient: parse_nonzero(&a.recipient, "--recipient")?,
        amount: parse_u256(&a.amount)?,
        nonce: a.nonce,
        vault: parse_address(&a.vault)?,
        chain_id: a.chain_id,
        token: a
            .token
            .as_deref()
            .map(|t| parse_nonzero(t, "--token"))
            .transpose()?,
    };
    if params.amount == [0u8; 32] {
        bail!("amount must be greater than zero (the vault rejects zero withdrawals)");
    }
    let (record, path) = create_record(&cli.state_dir, &params, cli.encrypt.then_some(pw))?;

    if cli.json {
        let mut out = json!({
            "commitment": record.commitment,
            "nonce": record.nonce,
            "record": path,
            "encrypted": cli.encrypt,
        });
        if a.show_salt {
            out["secret_salt"] = json!(record.secret_salt);
        }
        println!("{out}");
    } else {
        println!("commitment : {}", record.commitment);
        println!("nonce      : {}", record.nonce);
        println!(
            "asset      : {}",
            record.token.as_deref().unwrap_or("native")
        );
        println!("record     : {}", path.display());
        println!("encrypted  : {}", if cli.encrypt { "yes" } else { "no" });
        if a.show_salt {
            println!("secret_salt: {}", record.secret_salt);
        }
        println!();
        println!("Keep the record file private. The salt becomes public only when the withdrawal transaction is sent.");
    }
    Ok(())
}

fn cmd_verify(cli: &Cli, pw: &Password, path: &Path, expected: Option<&str>) -> Result<()> {
    let rec = read_record(path, Some(pw))?;
    let computed = hex0x(&rec.recompute()?);
    let stored_ok = computed.eq_ignore_ascii_case(&rec.commitment);
    let expected_ok = match expected {
        Some(e) => Some(parse_bytes32(e)? == parse_bytes32(&computed)?),
        None => None,
    };

    if cli.json {
        println!(
            "{}",
            json!({ "computed": computed, "matches_record": stored_ok, "matches_expected": expected_ok })
        );
    } else {
        println!("computed : {computed}");
        println!(
            "record   : {}",
            if stored_ok { "match" } else { "MISMATCH" }
        );
        if let Some(ok) = expected_ok {
            println!("expected : {}", if ok { "match" } else { "MISMATCH" });
        }
    }
    if !stored_ok || expected_ok == Some(false) {
        bail!("commitment verification failed");
    }
    Ok(())
}

fn cmd_encode(cli: &Cli, pw: &Password, a: &EncodeArgs) -> Result<()> {
    let source_encrypted = read_record(&a.record, None)?.is_encrypted();
    let rec = read_record(&a.record, Some(pw))?;
    let params = rec.params()?;
    let salt = rec.salt()?;
    if hex0x(&params.commitment(&salt)) != rec.commitment.to_lowercase() {
        bail!("record is inconsistent: stored commitment does not match its salt and fields");
    }

    let mut next_record_path: Option<PathBuf> = None;
    let next: Bytes32 = if let Some(c) = &a.next_commitment {
        parse_bytes32(c)?
    } else if let Some(r) = &a.next_recipient {
        let next_params = CommitmentParams {
            depositor: params.depositor,
            recipient: parse_nonzero(r, "--next-recipient")?,
            amount: parse_u256(a.next_amount.as_deref().unwrap_or_default())?,
            nonce: params.nonce.checked_add(1).context("nonce overflow")?,
            vault: params.vault,
            chain_id: params.chain_id,
            token: a
                .next_token
                .as_deref()
                .map(|t| parse_nonzero(t, "--next-token"))
                .transpose()?,
        };
        if next_params.amount == [0u8; 32] {
            bail!("--next-amount must be greater than zero");
        }
        // An encrypted chain stays encrypted, with the same password.
        let encrypt = cli.encrypt || source_encrypted;
        let (nr, p) = create_record(&cli.state_dir, &next_params, encrypt.then_some(pw))?;
        next_record_path = Some(p);
        parse_bytes32(&nr.commitment)?
    } else if a.close {
        [0u8; 32]
    } else {
        bail!("choose one of --next-commitment, --next-recipient/--next-amount, or --close");
    };

    let intent = intent(&params, &salt, &next);
    let announce = hex0x(&encode_announce(&intent));
    let calldata = hex0x(&encode_withdraw(&params, &salt, &next));
    // Public once announced; lets `watch` tell your announcements from anyone else's.
    log_intent(&cli.state_dir, &rec, &intent)?;
    let function = if params.token.is_some() {
        WITHDRAW_ERC20_SIG
    } else {
        WITHDRAW_SIG
    };

    if cli.json {
        println!(
            "{}",
            json!({
                "to": rec.vault,
                "from": rec.depositor,
                "chain_id": rec.chain_id,
                "function": function,
                "intent": hex0x(&intent),
                "announce_calldata": announce,
                "calldata": calldata,
                "next_commitment": hex0x(&next),
                "next_record": next_record_path,
            })
        );
    } else {
        println!("step 1          : {ANNOUNCE_SIG}");
        println!("intent          : {}", hex0x(&intent));
        println!("announce        :\n{announce}");
        println!();
        println!("step 2          : {function} (in a later block)");
        println!("to (vault)      : {}", rec.vault);
        println!("from (must be)  : {}", rec.depositor);
        println!("chain id        : {}", rec.chain_id);
        println!("next commitment : {}", hex0x(&next));
        if let Some(p) = &next_record_path {
            println!("next record     : {}", p.display());
        }
        println!("calldata        :\n{calldata}");
        println!();
        println!("Send step 1, wait until it is mined, then send step 2, e.g.:");
        println!(
            "  cast send {} <announce> --rpc-url <rpc> --account <keystore>",
            rec.vault
        );
        println!(
            "  cast send {} <calldata> --rpc-url <rpc> --account <keystore>",
            rec.vault
        );
        println!(
            "A pending announcement cannot be replaced for 24 hours, so check it before sending."
        );
    }
    Ok(())
}

fn cmd_status(cli: &Cli, a: &StatusArgs) -> Result<()> {
    // Public record fields are enough here; the salt is never needed or decrypted.
    let rec = a
        .record
        .as_deref()
        .map(|p| read_record(p, None))
        .transpose()?;
    let (vault, depositor) = match &rec {
        Some(r) => (parse_address(&r.vault)?, parse_address(&r.depositor)?),
        None => (
            parse_address(a.vault.as_deref().unwrap_or_default())?,
            parse_address(a.depositor.as_deref().unwrap_or_default())?,
        ),
    };
    let token = match (&a.token, rec.as_ref().and_then(|r| r.token.clone())) {
        (Some(t), _) => Some(parse_address(t)?),
        (None, Some(t)) => Some(parse_address(&t)?),
        (None, None) => None,
    };

    let rpc = Rpc::new(&a.rpc_url);
    let chain_id = query::parse_quantity(
        rpc.request("eth_chainId", json!([]))?
            .as_str()
            .unwrap_or(""),
    )?;
    let code = rpc.request("eth_getCode", json!([hex0x(&vault), "latest"]))?;
    if code.as_str().map(|c| c.len() <= 2).unwrap_or(true) {
        bail!("no contract code at {} on chain {chain_id}", hex0x(&vault));
    }

    let commitment = rpc.call(&vault, &query::commitments(&depositor))?;
    let nonce = u256_to_decimal(&rpc.call(&vault, &query::nonces(&depositor))?);
    let native = u256_to_decimal(&rpc.call(&vault, &query::balances(&depositor, &[0u8; 20]))?);
    let active = u256_to_decimal(&rpc.call(&vault, &query::active_asset_count(&depositor))?);
    let iw = rpc.call_words(&vault, &query::intents(&depositor), 3)?;
    let pending_intent = (iw[0] != [0u8; 32]).then(|| hex0x(&iw[0]));
    let announced_at = u256_to_decimal(&iw[2]);
    let token_balance = token
        .map(|t| -> Result<String> {
            Ok(u256_to_decimal(
                &rpc.call(&vault, &query::balances(&depositor, &t))?,
            ))
        })
        .transpose()?;

    // V-1: a contract recipient that rejects the transfer would lock every balance behind this commitment.
    let recipient_is_contract = match &rec {
        Some(r) => rpc
            .request("eth_getCode", json!([r.recipient, "latest"]))?
            .as_str()
            .map(|c| c.len() > 2),
        None => None,
    };
    let chain_now = rpc.chain_time()?;
    let check = rec.as_ref().map(|r| {
        let asset_balance = if r.token.is_some() {
            token_balance.clone().unwrap_or_default()
        } else {
            native.clone()
        };
        let chain_ok = r.chain_id == chain_id;
        let commitment_ok = r.commitment.eq_ignore_ascii_case(&hex0x(&commitment));
        let nonce_ok = r.nonce.to_string() == nonce;
        let balance_ok = parse_u256(&asset_balance).ok() >= parse_u256(&r.amount).ok();
        json!({
            "chain_id_matches": chain_ok,
            "commitment_matches": commitment_ok,
            "nonce_matches": nonce_ok,
            "balance_covers_amount": balance_ok,
            "ready_to_withdraw": chain_ok && commitment_ok && nonce_ok && balance_ok,
            "recipient_is_contract": recipient_is_contract,
        })
    });

    if cli.json {
        println!(
            "{}",
            json!({
                "chain_id": chain_id,
                "vault": hex0x(&vault),
                "depositor": hex0x(&depositor),
                "commitment": hex0x(&commitment),
                "nonce": nonce,
                "native_balance": native,
                "token": token.map(|t| hex0x(&t)),
                "token_balance": token_balance,
                "active_asset_count": active,
                "pending_intent": pending_intent,
                "intent_announced_at": pending_intent.as_ref().map(|_| announced_at.clone()),
                "reveal_deadline": pending_intent.as_ref().map(|_| reveal_window(announced_at.parse().unwrap_or(0), chain_now).0),
                "reveal_window_closing": pending_intent.as_ref().map(|_| reveal_window(announced_at.parse().unwrap_or(0), chain_now).1),
                "record_check": check,
            })
        );
    } else {
        println!("chain id        : {chain_id}");
        println!("vault           : {}", hex0x(&vault));
        println!("depositor       : {}", hex0x(&depositor));
        println!("commitment      : {}", hex0x(&commitment));
        println!("nonce           : {nonce}");
        println!("native balance  : {native} wei");
        if let (Some(t), Some(b)) = (token, &token_balance) {
            println!("token balance   : {b} ({})", hex0x(&t));
        }
        println!("active assets   : {active}");
        match &pending_intent {
            Some(h) => {
                println!("pending intent  : {h} (announced at unix {announced_at})");
                // Audit V-2: a reveal that lands late or fails makes the salt public near the end of the
                // 24 h window, after which a holder of the wallet key could announce their own withdrawal.
                let (deadline, closing) =
                    reveal_window(announced_at.parse().unwrap_or(0), chain_now);
                if closing {
                    println!("reveal window   : CLOSING (deadline was unix {deadline}). Do not reveal now; wait for it to end and announce again.");
                } else {
                    println!("reveal window   : send the reveal before unix {deadline} (2 h before the 24 h window ends)");
                }
            }
            None => println!("pending intent  : none"),
        }
        if let Some(c) = &check {
            println!();
            for (k, v) in c.as_object().unwrap() {
                if k == "recipient_is_contract" {
                    continue;
                }
                println!(
                    "{k:<22}: {}",
                    if v.as_bool() == Some(true) {
                        "yes"
                    } else {
                        "NO"
                    }
                );
            }
            if recipient_is_contract == Some(true) {
                println!("! the record recipient is a contract. If it rejects the transfer, every balance behind this commitment stays locked (audit V-1).");
            }
        }
    }
    Ok(())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn watch_target(
    record: Option<&Path>,
    vault: Option<&str>,
    depositor: Option<&str>,
) -> Result<(Address, Address)> {
    match record {
        Some(p) => {
            let r = read_record(p, None)?;
            Ok((parse_address(&r.vault)?, parse_address(&r.depositor)?))
        }
        None => Ok((
            parse_address(vault.unwrap_or_default())?,
            parse_address(depositor.unwrap_or_default())?,
        )),
    }
}

fn cmd_watch(cli: &Cli, a: &WatchArgs) -> Result<()> {
    for k in &a.known_intent {
        parse_bytes32(k).context("--known-intent must be a 0x-prefixed 32-byte hex value")?;
    }
    let (vault, depositor) = watch_target(
        a.record.as_deref(),
        a.vault.as_deref(),
        a.depositor.as_deref(),
    )?;
    if a.chunk == 0 {
        bail!("--chunk must be at least 1");
    }
    let rpc = Rpc::new(&a.rpc_url);
    let head = rpc.block_number()?;
    let mut next = a.from_block.unwrap_or(head);
    let topics0: Vec<String> = events::ALL
        .iter()
        .map(|s| hex0x(&events::topic(s)))
        .collect();
    let dep_topic = hex0x(&events::address_topic(&depositor));
    if !cli.json {
        println!(
            "watching vault {} for depositor {} from block {next}{}",
            hex0x(&vault),
            hex0x(&depositor),
            if a.once { " (single scan)" } else { "" }
        );
    }

    let mut unknown = 0usize;
    loop {
        let head = rpc.block_number()?;
        while next <= head {
            let to = head.min(next.saturating_add(a.chunk - 1));
            let logs = rpc.request(
                "eth_getLogs",
                json!([{
                    "address": hex0x(&vault),
                    "fromBlock": format!("0x{next:x}"),
                    "toBlock": format!("0x{to:x}"),
                    "topics": [topics0, dep_topic],
                }]),
            )?;
            let mut known = known_intents(&cli.state_dir);
            known.extend(a.known_intent.iter().map(|k| k.to_ascii_lowercase()));
            for log in logs.as_array().map(Vec::as_slice).unwrap_or_default() {
                // Only logs of the vault itself (audit F7: do not trust the RPC's filtering).
                if log["address"]
                    .as_str()
                    .map(|s| s.eq_ignore_ascii_case(&hex0x(&vault)))
                    != Some(true)
                {
                    continue;
                }
                if report_log(cli.json, log, &known)? {
                    unknown += 1;
                }
            }
            next = to + 1;
        }
        if a.once {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(a.interval.max(1)));
    }
    if unknown > 0 {
        bail!("{unknown} announcement(s) not created by this CLI: check them with `qward status`");
    }
    Ok(())
}

/// (deadline, closing) for an announcement made at unix `announced`: reveals should land at least 2 hours
/// before the 24-hour window ends (audit V-2).
/// `now` is the chain time (latest block), which is what the contract compares against.
fn reveal_window(announced: u64, now: u64) -> (u64, bool) {
    let ends = announced + 86_400;
    (ends - 7_200, now + 7_200 >= ends)
}

/// Removes control characters (terminal escapes) from text that came from an RPC (audit F7).
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(500).collect()
}

/// Prints one vault log. Returns true for an announcement whose intent this CLI did not produce.
fn report_log(json_out: bool, log: &Value, known: &[String]) -> Result<bool> {
    let topics: Vec<Bytes32> = log["topics"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|t| parse_bytes32(t.as_str().unwrap_or("")))
        .collect::<Result<_>>()?;
    let data = hex::decode(
        log["data"]
            .as_str()
            .unwrap_or("0x")
            .trim_start_matches("0x"),
    )
    .context("log data is not hex")?;
    let Some(ev) = events::decode(&topics, &data)? else {
        return Ok(false);
    };
    let block = query::parse_quantity(log["blockNumber"].as_str().unwrap_or("0x0"))?;
    let tx = clean(log["transactionHash"].as_str().unwrap_or(""));
    let asset = |a: &Address| {
        if *a == [0u8; 20] {
            "native".to_string()
        } else {
            hex0x(a)
        }
    };
    let mut flagged = false;
    let (kind, detail) = match &ev {
        events::VaultEvent::Announced { intent, nonce } => {
            let ours = known.iter().any(|k| k.eq_ignore_ascii_case(&hex0x(intent)));
            flagged = !ours;
            (
                "announced",
                json!({ "intent": hex0x(intent), "nonce": nonce, "created_by_this_cli": ours }),
            )
        }
        events::VaultEvent::Withdrawn {
            recipient,
            asset: a,
            amount,
            nonce,
        } => (
            "withdrawn",
            json!({ "recipient": hex0x(recipient), "asset": asset(a), "amount": amount, "nonce": nonce }),
        ),
        events::VaultEvent::CommitmentUpdated {
            previous,
            next,
            nonce,
        } => (
            "commitment_updated",
            json!({ "previous": hex0x(previous), "next": hex0x(next), "nonce": nonce }),
        ),
        events::VaultEvent::Deposited { asset: a, amount } => {
            ("deposited", json!({ "asset": asset(a), "amount": amount }))
        }
    };
    if json_out {
        println!(
            "{}",
            json!({ "event": kind, "block": block, "tx": tx, "detail": detail })
        );
    } else {
        let parts: Vec<String> = detail
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                format!(
                    "{k}={}",
                    v.as_str().map(str::to_string).unwrap_or(v.to_string())
                )
            })
            .collect();
        println!("block {block:<10} {kind:<19} {}", parts.join(" "));
        if flagged {
            println!(
                "  note: this intent was not created by this CLI on this machine. If you did not send it, \
                 your key may be in someone else's hands; they still need your salt to withdraw."
            );
        }
    }
    Ok(flagged)
}

fn cmd_simulate(cli: &Cli, a: &SimulateArgs) -> Result<()> {
    let from = parse_address(&a.from)?;
    let to = parse_address(&a.to)?;
    let data = hex::decode(a.data.trim().trim_start_matches("0x")).context("--data is not hex")?;
    let value = parse_u256(&a.value)?;
    let value_q = format!("0x{}", {
        let h = hex::encode(value);
        let t = h.trim_start_matches('0');
        if t.is_empty() {
            "0".to_string()
        } else {
            t.to_string()
        }
    });
    let tx =
        json!({ "from": hex0x(&from), "to": hex0x(&to), "data": hex0x(&data), "value": value_q });
    let rpc = Rpc::new(&a.rpc_url);
    let block = rpc.block_number()?;

    // A reveal carries the secret salt. Simulating it sends the salt to the RPC, so only do that once the
    // announcement is on chain (audit F6).
    let is_reveal = data.len() >= 4
        && (data[..4] == selector(WITHDRAW_SIG) || data[..4] == selector(WITHDRAW_ERC20_SIG));
    if is_reveal {
        let w = rpc.call_words(&to, &query::intents(&from), 3)?;
        if w[0] == [0u8; 32] {
            bail!("no announcement on chain for {}: not sending the reveal (it contains the salt) to the RPC. Announce first.", hex0x(&from));
        }
        // V-2: a reveal that lands late or fails near the end of the 24 h window exposes the salt.
        let announced: u64 = u256_to_decimal(&w[2]).parse().unwrap_or(0);
        let (deadline, closing) = reveal_window(announced, rpc.chain_time()?);
        if closing {
            bail!(
                "the announcement's 24-hour window is about to end (reveal deadline was unix {deadline}). Do not reveal now; wait for it to end and announce again."
            );
        }
    }

    match rpc.request_raw("eth_call", json!([tx, "latest"]))? {
        Ok(_) => {
            let gas = rpc
                .request("eth_estimateGas", json!([tx]))
                .ok()
                .and_then(|g| g.as_str().and_then(|s| query::parse_quantity(s).ok()));
            if cli.json {
                println!(
                    "{}",
                    json!({ "ok": true, "block": block, "gas_estimate": gas })
                );
            } else {
                println!("result      : would succeed (simulated on block {block})");
                if let Some(g) = gas {
                    println!("gas estimate: {g}");
                }
                println!("Nothing was sent. Chain state can change before you send it.");
            }
            Ok(())
        }
        Err(err) => {
            let reason = match revert_data(&err) {
                Some(d) => decode_revert(&d),
                None => clean(
                    err.get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("call failed"),
                ),
            };
            if cli.json {
                println!(
                    "{}",
                    json!({ "ok": false, "block": block, "reason": reason })
                );
            } else {
                println!("result      : would revert (simulated on block {block})");
                println!("reason      : {reason}");
            }
            bail!("simulation reverted");
        }
    }
}

/// Revert data from a JSON-RPC error: `data` as a hex string, or nested as `data.data`.
fn revert_data(err: &Value) -> Option<Vec<u8>> {
    let d = err.get("data")?;
    let s = d
        .as_str()
        .or_else(|| d.get("data").and_then(Value::as_str))?;
    hex::decode(s.trim_start_matches("0x")).ok()
}

fn json_files(dir: &Path) -> Result<Vec<PathBuf>> {
    if !dir.exists() {
        return Ok(vec![]);
    }
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    Ok(paths)
}

fn cmd_explain(cli: &Cli, to: &str, data: &str, value: &str) -> Result<()> {
    let to = parse_address(to)?;
    let data = hex::decode(data.trim().trim_start_matches("0x")).context("--data is not hex")?;
    let e = qward::explain::explain(&to, &data, &parse_u256(value)?, 3);
    if cli.json {
        println!("{}", json!({ "lines": e.lines, "warnings": e.warnings }));
    } else {
        for l in &e.lines {
            println!("{l}");
        }
        for w in &e.warnings {
            println!("! {w}");
        }
    }
    Ok(())
}

fn collect_contents(state_dir: &Path) -> Result<BackupContents> {
    let records: Vec<Record> = json_files(&state_dir.join("records"))?
        .iter()
        .map(|p| read_record(p, None))
        .collect::<Result<_>>()?;
    let accounts: Vec<(String, wots::AccountKey)> = json_files(&state_dir.join("accounts"))?
        .iter()
        .map(|p| -> Result<_> {
            let name = p
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            Ok((name, read_key(p)?))
        })
        .collect::<Result<_>>()?;
    Ok(BackupContents { records, accounts })
}

fn duress_password() -> Result<String> {
    let p = match std::env::var("QWARD_DURESS_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => {
            let p = rpassword::prompt_password("Duress password (opens the decoy): ")
                .context("reading duress password (or set QWARD_DURESS_PASSWORD)")?;
            if rpassword::prompt_password("Repeat duress password: ")? != p {
                bail!("duress passwords do not match");
            }
            p
        }
    };
    if p.is_empty() {
        bail!("duress password must not be empty");
    }
    Ok(p)
}

fn cmd_backup(cli: &Cli, pw: &Password, a: &BackupArgs) -> Result<()> {
    let contents = collect_contents(&cli.state_dir)?;
    if contents.records.is_empty() && contents.accounts.is_empty() {
        bail!("nothing to back up in {}", cli.state_dir.display());
    }
    let decoy = a
        .decoy_state_dir
        .as_deref()
        .map(collect_contents)
        .transpose()?;
    let password = pw.get(true)?;
    let duress = if decoy.is_some() {
        Some(duress_password()?)
    } else {
        None
    };
    let backup = Backup::create_with_decoy(
        &contents,
        &password,
        decoy.as_ref().zip(duress.as_deref()),
        now_secs(),
    )?;
    let text = serde_json::to_string_pretty(&backup)?;

    let mut written: Vec<PathBuf> = vec![];
    match a.shares {
        None => {
            write_private(&a.out, text.as_bytes())?;
            written.push(a.out.clone());
        }
        Some(total) => {
            if a.threshold > total {
                bail!(
                    "--threshold {} is larger than --shares {total}",
                    a.threshold
                );
            }
            fs::create_dir_all(&a.out).with_context(|| format!("creating {}", a.out.display()))?;
            for s in split_backup(text.as_bytes(), a.threshold, total)? {
                let p = a.out.join(format!(
                    "qward-share-{}-{}-of-{}.json",
                    s.set, s.index, s.total
                ));
                write_private(&p, serde_json::to_string_pretty(&s)?.as_bytes())?;
                written.push(p);
            }
        }
    }
    if cli.json {
        println!(
            "{}",
            json!({ "files": written, "record_count": contents.records.len(), "account_count": contents.accounts.len(), "decoy": decoy.is_some(), "threshold": a.shares.map(|_| a.threshold) })
        );
    } else {
        for p in &written {
            println!("wrote    : {}", p.display());
        }
        println!("records  : {}", contents.records.len());
        println!("accounts : {}", contents.accounts.len());
        if decoy.is_some() {
            println!("decoy    : yes (the duress password opens it; the file does not show which slot is which)");
        }
        match a.shares {
            Some(n) => println!("Keep the {n} shares in different places. Any {} of them plus the password restore everything; fewer reveal nothing.", a.threshold),
            None => println!("Store it offline. Without it and its password, lost salts and account keys cannot be recovered."),
        }
    }
    Ok(())
}

fn cmd_restore(
    cli: &Cli,
    pw: &Password,
    file: Option<&Path>,
    shares: &[PathBuf],
    dry_run: bool,
) -> Result<()> {
    let raw = match file {
        Some(f) => fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?,
        None => {
            let parts: Vec<ShareFile> = shares
                .iter()
                .map(|p| -> Result<ShareFile> {
                    let t = fs::read_to_string(p)
                        .with_context(|| format!("reading {}", p.display()))?;
                    serde_json::from_str(&t).with_context(|| format!("parsing {}", p.display()))
                })
                .collect::<Result<_>>()?;
            String::from_utf8(combine_backup(&parts)?).context("rebuilt backup is not text")?
        }
    };
    let backup: Backup = serde_json::from_str(&raw).context("parsing the backup")?;
    let contents = backup.open(&pw.get(false)?)?;
    let rec_dir = cli.state_dir.join("records");
    let acc_dir = cli.state_dir.join("accounts");
    if !dry_run {
        ensure_state_dir(&cli.state_dir)?;
        fs::create_dir_all(&acc_dir)?;
    }

    let (mut restored, mut present, mut conflicts) = (0, 0, 0);
    let mut restored_keys = 0;
    let report = |status: &str, path: &Path| {
        if !cli.json {
            println!("{status:<32} {}", path.display());
        }
    };
    for r in &contents.records {
        let path = rec_dir.join(record_file_name(r));
        if path.exists() {
            if matches!(read_record(&path, None), Ok(existing) if existing == *r) {
                present += 1;
                report("already present", &path);
            } else {
                conflicts += 1;
                report("different file exists, skipped", &path);
            }
        } else {
            if !dry_run {
                write_private(&path, serde_json::to_string_pretty(r)?.as_bytes())?;
            }
            restored += 1;
            report(if dry_run { "would restore" } else { "restored" }, &path);
        }
    }
    for (name, k) in &contents.accounts {
        let path = acc_dir.join(format!("{name}.json"));
        if path.exists() {
            // A local key file that has signed at least as much is the newer one: keep it.
            match read_key(&path) {
                Ok(existing)
                    if existing.seed == k.seed
                        && k.signed.iter().all(|e| existing.signed.contains(e)) =>
                {
                    present += 1;
                    report("already present", &path);
                }
                _ => {
                    conflicts += 1;
                    report("different key file exists, skipped", &path);
                }
            }
        } else {
            if !dry_run {
                write_private(&path, serde_json::to_string_pretty(k)?.as_bytes())?;
            }
            restored += 1;
            restored_keys += 1;
            report(if dry_run { "would restore" } else { "restored" }, &path);
        }
    }
    if cli.json {
        println!(
            "{}",
            json!({ "restored": restored, "already_present": present, "conflicts": conflicts, "dry_run": dry_run })
        );
    } else {
        println!();
        println!("restored {restored}, already present {present}, conflicts {conflicts}");
        if restored_keys > 0 {
            println!("Account keys came from the backup: messages signed after it was made are not listed. \
                      Sign with --rpc-url so the CLI starts from the on-chain nonce.");
        }
    }
    if conflicts > 0 {
        bail!("{conflicts} file(s) not restored because a different file has the same name");
    }
    Ok(())
}

/// Appends an intent this CLI produced to `<state-dir>/intents.jsonl` (public data, no salt).
fn log_intent(state_dir: &Path, rec: &Record, intent: &Bytes32) -> Result<()> {
    ensure_state_dir(state_dir)?;
    let line = json!({
        "intent": hex0x(intent),
        "vault": rec.vault,
        "depositor": rec.depositor,
        "nonce": rec.nonce,
        "chain_id": rec.chain_id,
        "created_at": now_secs(),
    });
    let path = state_dir.join("intents.jsonl");
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    writeln!(f, "{line}")?;
    Ok(())
}

fn known_intents(state_dir: &Path) -> Vec<String> {
    fs::read_to_string(state_dir.join("intents.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| v["intent"].as_str().map(str::to_string))
        .collect()
}

// ---------------------------------------------------------------------------
// Qward Account (Winternitz one-time keys)
// ---------------------------------------------------------------------------

fn key_path(state_dir: &Path, name: &str) -> Result<PathBuf> {
    if !valid_name(name) {
        bail!("--name may contain only letters, digits, '-' and '_'");
    }
    Ok(state_dir.join("accounts").join(format!("{name}.json")))
}

fn read_key(path: &Path) -> Result<wots::AccountKey> {
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let k: wots::AccountKey =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    if k.version != 1 {
        bail!("unsupported account key version {}", k.version);
    }
    Ok(k)
}

/// Replaces the key file atomically (write a new file, then rename over the old one).
fn save_key(path: &Path, k: &wots::AccountKey) -> Result<()> {
    let tmp = path.with_extension(format!("json.tmp{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    write_private(&tmp, serde_json::to_string_pretty(k)?.as_bytes())?;
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    // Make the rename itself durable before a signature is printed (Unix; Windows renames are durable).
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Exclusive lock on a key file for the whole load -> reserve -> save -> sign sequence, so two runs can never
/// reserve the same one-time key for different messages (audit F3). Released on drop.
struct KeyLock(PathBuf);

impl KeyLock {
    fn acquire(key_file: &Path) -> Result<Self> {
        let lock = key_file.with_extension("json.lock");
        for _ in 0..100 {
            match OpenOptions::new().write(true).create_new(true).open(&lock) {
                Ok(_) => return Ok(KeyLock(lock)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    std::thread::sleep(std::time::Duration::from_millis(100))
                }
                Err(e) => return Err(e).with_context(|| format!("creating {}", lock.display())),
            }
        }
        bail!(
            "another qward process is signing with this key ({} exists). If none is running, delete that file.",
            lock.display()
        )
    }
}

impl Drop for KeyLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Key file as on disk, plus the master secret in memory.
fn load_key(path: &Path, pw: &Password) -> Result<(wots::AccountKey, Bytes32)> {
    let disk = read_key(path)?;
    let mut mem = disk.clone();
    if mem.is_encrypted() {
        mem.decrypt(&pw.get(false)?)?;
    }
    let master = mem.master()?;
    if hex0x(&wots::seed_of(&master)) != disk.seed.to_lowercase() {
        bail!("key file is inconsistent: master does not match seed");
    }
    Ok((disk, master))
}

/// (nonce, pkHash) of a deployed account.
fn account_state(rpc: &Rpc, account: &Address) -> Result<(u64, Bytes32)> {
    let n = rpc.call(account, &selector("nonce()"))?;
    if n[..24].iter().any(|b| *b != 0) {
        bail!("account nonce does not fit in 64 bits");
    }
    let nonce = u64::from_be_bytes(n[24..].try_into().unwrap());
    Ok((nonce, rpc.call(account, &selector("pkHash()"))?))
}

fn cmd_account(cli: &Cli, pw: &Password, cmd: &AccountCmd) -> Result<()> {
    match cmd {
        AccountCmd::New { name } => account_new(cli, pw, name),
        AccountCmd::Sign(a) => account_sign(cli, pw, a),
        AccountCmd::Status {
            name,
            account,
            rpc_url,
        } => account_status(cli, pw, name, account, rpc_url),
    }
}

fn account_new(cli: &Cli, pw: &Password, name: &str) -> Result<()> {
    let path = key_path(&cli.state_dir, name)?;
    ensure_state_dir(&cli.state_dir)?;
    fs::create_dir_all(path.parent().unwrap())?;
    let master = random_salt()?;
    let mut key = wots::AccountKey::new(&master, now_secs());
    if cli.encrypt {
        key.encrypt(&pw.get(true)?)?;
    }
    write_private(&path, serde_json::to_string_pretty(&key)?.as_bytes())?;

    if cli.json {
        println!(
            "{}",
            json!({ "key_file": path, "seed": key.seed, "initial_pk_hash": key.initial_pk_hash, "encrypted": cli.encrypt })
        );
    } else {
        println!("key file        : {}", path.display());
        println!("seed            : {}", key.seed);
        println!("initial pk hash : {}", key.initial_pk_hash);
        println!(
            "encrypted       : {}",
            if cli.encrypt { "yes" } else { "no" }
        );
        println!();
        println!("Deploy (any funded EOA can pay; it gets no control over the account):");
        println!(
            "  forge create src/QwardAccount.sol:QwardAccount --rpc-url <rpc> --account <keystore> --broadcast \\\n    --constructor-args {} {}",
            key.seed, key.initial_pk_hash
        );
        println!("Back up the key file (qward backup). Losing it means losing the account.");
    }
    Ok(())
}

fn account_sign(cli: &Cli, pw: &Password, a: &AccountSignArgs) -> Result<()> {
    let path = key_path(&cli.state_dir, &a.name)?;
    if !path.exists() {
        bail!(
            "no key file {}; create one with `qward account new --name {}`",
            path.display(),
            a.name
        );
    }
    let _lock = KeyLock::acquire(&path)?;
    let (mut disk, master) = load_key(&path, pw)?;
    if a.rpc_url.is_none() {
        eprintln!("note: signing without --rpc-url; the key index comes from the local file only. Use --rpc-url after restoring a backup.");
    }
    let account = parse_nonzero(&a.account, "--account")?;
    let to = parse_nonzero(&a.to, "--to")?;
    let value = parse_u256(&a.value)?;
    let data = hex::decode(a.data.trim().trim_start_matches("0x")).context("--data is not hex")?;

    let nonce = match &a.rpc_url {
        Some(url) => {
            let rpc = Rpc::new(url);
            let chain = query::parse_quantity(
                rpc.request("eth_chainId", json!([]))?
                    .as_str()
                    .unwrap_or(""),
            )?;
            if chain != a.chain_id {
                bail!("RPC is on chain {chain}, --chain-id is {}", a.chain_id);
            }
            let (on_chain, pk) = account_state(&rpc, &account)?;
            if pk != wots::pk_hash(&master, on_chain) {
                bail!("on-chain public key does not belong to key '{}' at nonce {on_chain}: wrong account or key file", a.name);
            }
            if let Some(n) = a.nonce {
                if n != on_chain {
                    bail!("--nonce {n} differs from the on-chain nonce {on_chain}");
                }
            }
            on_chain
        }
        None => a.nonce.unwrap_or_else(|| disk.next_index()),
    };

    let call = wots::Call {
        chain_id: a.chain_id,
        account,
        nonce,
        to,
        value,
        data,
        gas_limit: a.gas_limit,
        next_pk_hash: wots::pk_hash(&master, nonce.checked_add(1).context("nonce overflow")?),
    };
    let m = call.message_hash();
    // Persist the reservation before the signature exists anywhere else.
    let fresh = disk.reserve(nonce, &m)?;
    if fresh {
        save_key(&path, &disk)?;
    }
    let sig = wots::sign(&master, nonce, &m);
    if wots::recover_pk_hash(&wots::seed_of(&master), &m, &sig) != wots::pk_hash(&master, nonce) {
        bail!("internal error: signature does not verify");
    }
    let calldata = hex0x(&call.encode_execute(&sig));

    if cli.json {
        println!(
            "{}",
            json!({
                "to": hex0x(&account),
                "nonce": nonce,
                "message_hash": hex0x(&m),
                "next_pk_hash": hex0x(&call.next_pk_hash),
                "calldata": calldata,
                "repeat": !fresh,
            })
        );
    } else {
        println!("account (to)    : {}", hex0x(&account));
        println!("nonce / key     : {nonce}");
        println!("message hash    : {}", hex0x(&m));
        println!("next pk hash    : {}", hex0x(&call.next_pk_hash));
        if !fresh {
            println!("note            : same message as before for this key (printed again)");
        }
        println!("calldata        :\n{calldata}");
        println!();
        println!("Any address can submit it, e.g.:");
        println!(
            "  cast send {} <calldata> --rpc-url <rpc> --account <keystore>",
            hex0x(&account)
        );
        println!("Key {nonce} is now used for this message only. To change anything, the call must go through first.");
    }
    Ok(())
}

fn account_status(
    cli: &Cli,
    pw: &Password,
    name: &str,
    account: &str,
    rpc_url: &str,
) -> Result<()> {
    let path = key_path(&cli.state_dir, name)?;
    let (disk, master) = load_key(&path, pw)?;
    let account = parse_address(account)?;
    let rpc = Rpc::new(rpc_url);
    let code = rpc.request("eth_getCode", json!([hex0x(&account), "latest"]))?;
    if code.as_str().map(|c| c.len() <= 2).unwrap_or(true) {
        bail!("no contract code at {}", hex0x(&account));
    }
    let (nonce, pk) = account_state(&rpc, &account)?;
    let key_matches = pk == wots::pk_hash(&master, nonce);
    let balance = u256_to_decimal(&parse_u256(
        rpc.request("eth_getBalance", json!([hex0x(&account), "latest"]))?
            .as_str()
            .unwrap_or("0x0"),
    )?);
    let pending = disk.signed.iter().filter(|e| e.index >= nonce).count();

    if cli.json {
        println!(
            "{}",
            json!({
                "account": hex0x(&account),
                "nonce": nonce,
                "pk_hash": hex0x(&pk),
                "key_matches": key_matches,
                "balance": balance,
                "local_next_key": disk.next_index(),
                "signed_not_executed": pending,
            })
        );
    } else {
        println!("account          : {}", hex0x(&account));
        println!("nonce            : {nonce}");
        println!("pk hash          : {}", hex0x(&pk));
        println!(
            "key matches      : {}",
            if key_matches { "yes" } else { "NO" }
        );
        println!("balance          : {balance} wei");
        println!("local next key   : {}", disk.next_index());
        println!("signed, pending  : {pending}");
    }
    if !key_matches {
        bail!("the on-chain public key does not come from key '{name}'");
    }
    Ok(())
}
// ---------------------------------------------------------------------------

// Minimal JSON-RPC client (read-only: chain id, code, calls, logs, gas estimates)
// ---------------------------------------------------------------------------

struct Rpc<'a> {
    url: &'a str,
    agent: ureq::Agent,
}

impl<'a> Rpc<'a> {
    fn new(url: &'a str) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(20))
            .build();
        Rpc { url, agent }
    }

    fn request(&self, method: &str, params: Value) -> Result<Value> {
        self.request_raw(method, params)?
            .map_err(|err| anyhow!("RPC error in {method}: {err}"))
    }

    /// Transport errors fail; a JSON-RPC error object is returned as `Err(error)`.
    fn request_raw(
        &self,
        method: &str,
        params: Value,
    ) -> Result<std::result::Result<Value, Value>> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let resp = match self.agent.post(self.url).send_json(body) {
            Ok(r) => r,
            // Some nodes answer reverts with an HTTP error status and a JSON-RPC body.
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => bail!("RPC request {method} failed: {e}"),
        };
        let resp: Value = resp.into_json().context("RPC returned invalid JSON")?;
        if let Some(err) = resp.get("error") {
            return Ok(Err(err.clone()));
        }
        resp.get("result")
            .cloned()
            .map(Ok)
            .ok_or_else(|| anyhow!("RPC response to {method} has no result"))
    }

    /// Timestamp of the latest block.
    fn chain_time(&self) -> Result<u64> {
        let b = self.request("eth_getBlockByNumber", json!(["latest", false]))?;
        query::parse_quantity(b["timestamp"].as_str().unwrap_or(""))
    }

    fn block_number(&self) -> Result<u64> {
        query::parse_quantity(
            self.request("eth_blockNumber", json!([]))?
                .as_str()
                .unwrap_or(""),
        )
    }

    fn call(&self, to: &Address, data: &[u8]) -> Result<Bytes32> {
        Ok(self.call_words(to, data, 1)?[0])
    }

    fn call_words(&self, to: &Address, data: &[u8], n: usize) -> Result<Vec<Bytes32>> {
        let r = self.request(
            "eth_call",
            json!([{ "to": hex0x(to), "data": hex0x(data) }, "latest"]),
        )?;
        query::decode_words(r.as_str().unwrap_or(""), n)
    }
}

/// An address that must not be 0x0: funds sent there are burned.
fn parse_nonzero(s: &str, flag: &str) -> Result<Address> {
    let a = parse_address(s)?;
    if a == [0u8; 20] {
        bail!("{flag} is the zero address; funds sent there cannot be recovered");
    }
    Ok(a)
}

// ---------------------------------------------------------------------------
// Storage helpers
// ---------------------------------------------------------------------------

fn ensure_state_dir(dir: &Path) -> Result<PathBuf> {
    let records = dir.join("records");
    fs::create_dir_all(&records).with_context(|| format!("creating {}", records.display()))?;
    let gi = dir.join(".gitignore");
    if !gi.exists() {
        fs::write(&gi, "*\n").with_context(|| format!("writing {}", gi.display()))?;
    }
    restrict_dir(dir);
    Ok(records)
}

/// Unix: files are created 0600. Windows: files inherit the folder's ACL, which on most data drives lets every
/// local user read them, so the state dir gets an ACL for the current user and SYSTEM only (audit F2).
#[cfg(windows)]
fn restrict_dir(dir: &Path) {
    static DONE: std::sync::Once = std::sync::Once::new();
    DONE.call_once(|| {
        let user = std::env::var("USERNAME").unwrap_or_default();
        if user.is_empty() {
            eprintln!("warning: could not restrict access to {} (USERNAME is not set)", dir.display());
            return;
        }
        let run = |args: &[std::ffi::OsString]| {
            std::process::Command::new("icacls")
                .args(args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };
        // 1. The folder: owner and SYSTEM only, inherited by everything created inside it.
        let ok = run(&[
            dir.into(),
            "/inheritance:r".into(),
            "/grant:r".into(),
            format!("{user}:(OI)(CI)F").into(),
            "/grant:r".into(),
            "*S-1-5-18:(OI)(CI)F".into(),
            "/Q".into(),
        ])
        // 2. Whatever already exists inside: reset to inherit exactly that.
        && run(&[dir.join("*").into(), "/reset".into(), "/T".into(), "/C".into(), "/Q".into()]);
        if !ok {
            eprintln!(
                "warning: could not restrict access to {}; other local users may be able to read it",
                dir.display()
            );
        }
    });
}

#[cfg(not(windows))]
fn restrict_dir(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

/// Returns the record with its plain salt in memory; the file is encrypted if `encrypt_with` is set.
fn create_record(
    state_dir: &Path,
    params: &CommitmentParams,
    encrypt_with: Option<&Password>,
) -> Result<(Record, PathBuf)> {
    let records = ensure_state_dir(state_dir)?;
    let salt = random_salt()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let record = Record::new(params, &salt, now);

    let mut on_disk = record.clone();
    if let Some(pw) = encrypt_with {
        on_disk.encrypt(&pw.get(true)?)?;
    }

    let path = records.join(record_file_name(&record));
    write_private(&path, serde_json::to_string_pretty(&on_disk)?.as_bytes())?;
    Ok((record, path))
}

/// Creates a new file (never overwrites) readable only by the owner on Unix.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(bytes)?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    Ok(())
}

/// Reads a record. With `decrypt_with`, an encrypted salt is decrypted in memory.
fn read_record(path: &Path, decrypt_with: Option<&Password>) -> Result<Record> {
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut rec: Record =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    if rec.version != RECORD_VERSION {
        bail!("unsupported record version {}", rec.version);
    }
    if let (true, Some(pw)) = (rec.is_encrypted(), decrypt_with) {
        rec.decrypt(&pw.get(false)?)?;
    }
    Ok(rec)
}

#[cfg(test)]
mod tests {
    use super::reveal_window;

    #[test]
    fn reveal_window_edges() {
        let at = 1_000_000;
        let ends = at + 86_400;
        assert_eq!(reveal_window(at, ends - 7_201), (ends - 7_200, false));
        assert_eq!(reveal_window(at, ends - 7_200), (ends - 7_200, true));
        assert!(reveal_window(at, ends + 1).1);
    }
}
