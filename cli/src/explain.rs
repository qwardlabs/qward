//! Plain-words description of calldata before it is signed: what a transaction to the vault, a Qward Account
//! or an ERC-20 token will do. Unknown calls are reported as unknown, never guessed.

use crate::*;

pub struct Explained {
    pub lines: Vec<String>,
    /// Things worth a second look (irreversible or unusual).
    pub warnings: Vec<String>,
}

fn word(data: &[u8], i: usize) -> Option<Bytes32> {
    data.get(4 + 32 * i..4 + 32 * (i + 1))
        .map(|w| w.try_into().unwrap())
}
fn addr(w: &Bytes32) -> String {
    hex0x(&w[12..])
}
fn amount(w: &Bytes32) -> String {
    u256_to_decimal(w)
}
fn eth(w: &Bytes32) -> String {
    let wei = u256_to_decimal(w);
    let (i, f) = if wei.len() > 18 {
        wei.split_at(wei.len() - 18)
    } else {
        ("0", wei.as_str())
    };
    let f = format!("{:0>18}", f);
    let f = f.trim_end_matches('0');
    if f.is_empty() {
        format!("{i} ETH")
    } else {
        format!("{i}.{f} ETH")
    }
}
fn is_zero(w: &Bytes32) -> bool {
    w.iter().all(|b| *b == 0)
}

/// Describes a call to `to` with `data` and `value` (wei). `depth` limits recursion into `execute`.
pub fn explain(to: &Address, data: &[u8], value: &Bytes32, depth: u8) -> Explained {
    let mut e = Explained {
        lines: vec![],
        warnings: vec![],
    };
    let target = hex0x(to);
    if data.is_empty() {
        e.lines.push(format!("Send {} to {target}.", eth(value)));
        return e;
    }
    if data.len() < 4 {
        e.lines.push(format!(
            "Call {target} with {} bytes of malformed data.",
            data.len()
        ));
        e.warnings
            .push("The data is shorter than a function selector.".into());
        return e;
    }
    let sel: [u8; 4] = data[..4].try_into().unwrap();
    let is = |sig: &str| sel == selector(sig);
    let w = |i| word(data, i).unwrap_or([0u8; 32]);
    let pay = if is_zero(value) {
        String::new()
    } else {
        format!(" and send {}", eth(value))
    };

    if is("depositAndCommit(bytes32)") {
        e.lines.push(format!(
            "Vault {target}: deposit {} and set your first commitment {}.",
            eth(value),
            hex0x(&w(0))
        ));
    } else if is("deposit(bytes32)") {
        e.lines.push(format!(
            "Vault {target}: top up {} under your current commitment {}.",
            eth(value),
            hex0x(&w(0))
        ));
    } else if is("setCommitment(bytes32)") {
        e.lines.push(format!(
            "Vault {target}: set your first commitment {} (no deposit){pay}.",
            hex0x(&w(0))
        ));
    } else if is("depositErc20AndCommit(address,uint256,bytes32)") {
        e.lines.push(format!(
            "Vault {target}: deposit {} units of token {} and set your first commitment {}.",
            amount(&w(1)),
            addr(&w(0)),
            hex0x(&w(2))
        ));
    } else if is("depositErc20(address,uint256,bytes32)") {
        e.lines.push(format!(
            "Vault {target}: top up {} units of token {} under commitment {}.",
            amount(&w(1)),
            addr(&w(0)),
            hex0x(&w(2))
        ));
    } else if is(ANNOUNCE_SIG) {
        e.lines.push(format!(
            "Vault {target}: announce a withdrawal (step 1), intent {}.",
            hex0x(&w(0))
        ));
        e.warnings.push("A pending announcement cannot be replaced for 24 hours. Check it matches the withdrawal you plan.".into());
    } else if is(WITHDRAW_SIG) {
        e.lines.push(format!(
            "Vault {target}: withdraw {} to {} (step 2).",
            eth(&w(2)),
            addr(&w(1))
        ));
        e.lines.push(if is_zero(&w(3)) {
            "Then close the account (no next commitment).".into()
        } else {
            format!("Next commitment: {}.", hex0x(&w(3)))
        });
        e.warnings.push("This reveals the secret salt of the current record. Send it only after the announcement is mined.".into());
    } else if is(WITHDRAW_ERC20_SIG) {
        e.lines.push(format!(
            "Vault {target}: withdraw {} units of token {} to {} (step 2).",
            amount(&w(3)),
            addr(&w(0)),
            addr(&w(2))
        ));
        e.lines.push(if is_zero(&w(4)) {
            "Then close the account (no next commitment).".into()
        } else {
            format!("Next commitment: {}.", hex0x(&w(4)))
        });
        e.warnings.push("This reveals the secret salt of the current record. Send it only after the announcement is mined.".into());
    } else if is(wots::EXECUTE_SIG) {
        let inner_to: Address = w(0)[12..].try_into().unwrap();
        let inner_value = w(1);
        let off = u256_to_decimal(&w(2))
            .parse::<usize>()
            .unwrap_or(usize::MAX);
        let inner = data
            .get(4 + off..4 + off + 32)
            .and_then(|l| {
                u256_to_decimal(&l.try_into().unwrap())
                    .parse::<usize>()
                    .ok()
            })
            .and_then(|len| data.get(4 + off + 32..4 + off + 32 + len));
        e.lines.push(format!(
            "Qward Account {target}: run one call signed with a one-time key (gas {}, rotates to {}).",
            u256_to_decimal(&w(3)),
            hex0x(&w(4))
        ));
        match inner {
            Some(d) if depth > 0 => {
                let sub = explain(&inner_to, d, &inner_value, depth - 1);
                e.lines
                    .extend(sub.lines.into_iter().map(|l| format!("  └ {l}")));
                e.warnings.extend(sub.warnings);
            }
            _ => e
                .warnings
                .push("The inner call data could not be read.".into()),
        }
    } else if is("setGuardian(address,address)") {
        if is_zero(&w(0)) {
            e.lines
                .push(format!("Account {target}: remove the guardian."));
        } else {
            e.lines.push(format!(
                "Account {target}: guardian {} may move everything to home {} (and nothing else).",
                addr(&w(0)),
                addr(&w(1))
            ));
            e.warnings
                .push("Make sure the home address is yours and you control it offline.".into());
        }
    } else if is("evacuate(address)") {
        let what = if is_zero(&w(0)) {
            "all ETH".into()
        } else {
            format!("the whole balance of token {}", addr(&w(0)))
        };
        e.lines.push(format!(
            "Account {target}: guardian moves {what} to the home address."
        ));
    } else if is("setAllowance(address,address,address,uint128,uint64)") {
        let asset = if is_zero(&w(1)) {
            "ETH".to_string()
        } else {
            format!("token {}", addr(&w(1)))
        };
        if is_zero(&w(3)) {
            e.lines.push(format!(
                "Account {target}: revoke the allowance of {}.",
                addr(&w(0))
            ));
        } else {
            let to = if is_zero(&w(2)) {
                "any address".to_string()
            } else {
                addr(&w(2))
            };
            let per = if is_zero(&w(1)) {
                eth(&w(3))
            } else {
                format!("{} units", amount(&w(3)))
            };
            e.lines.push(format!("Account {target}: {} may send up to {per} of {asset} per day to {to}, until unix {}.", addr(&w(0)), amount(&w(4))));
            if is_zero(&w(2)) {
                e.warnings.push(
                    "The spender may send to any address. Prefer a fixed recipient where possible."
                        .into(),
                );
            }
        }
    } else if is("spend(address,uint256)") {
        e.lines.push(format!(
            "Account {target}: spend {} (in wei or token units) from your allowance to {}.",
            amount(&w(1)),
            addr(&w(0))
        ));
    } else if is("transfer(address,uint256)") {
        e.lines.push(format!(
            "Token {target}: transfer {} units to {}{pay}.",
            amount(&w(1)),
            addr(&w(0))
        ));
    } else if is("approve(address,uint256)") {
        e.lines.push(format!(
            "Token {target}: allow {} to take up to {} units{pay}.",
            addr(&w(0)),
            amount(&w(1))
        ));
        if w(1) == [0xff; 32] {
            e.warnings.push(
                "Unlimited approval: the spender can take the whole token balance at any time."
                    .into(),
            );
        }
    } else {
        e.lines.push(format!(
            "Unknown function 0x{} on {target}{pay}, {} bytes of arguments.",
            hex::encode(sel),
            data.len() - 4
        ));
        e.warnings.push(
            "Not recognised. Do not sign unless you know exactly what this call does.".into(),
        );
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(b: u8) -> Address {
        let mut x = [0u8; 20];
        x[19] = b;
        x
    }

    #[test]
    fn explains_vault_calls() {
        let (p, salt) = {
            let p = CommitmentParams {
                depositor: a(1),
                recipient: a(0xb2),
                amount: parse_u256("1000000000000000000").unwrap(),
                nonce: 0,
                vault: a(3),
                chain_id: 1,
                token: None,
            };
            (p, [0x11u8; 32])
        };
        let cd = encode_withdraw(&p, &salt, &[0u8; 32]);
        let e = explain(&a(3), &cd, &[0u8; 32], 2);
        assert!(e.lines[0].contains("withdraw 1 ETH to 0x00000000000000000000000000000000000000b2"));
        assert!(e.lines[1].contains("close the account"));
        assert!(!e.warnings.is_empty());

        let ann = encode_announce(&[0x22; 32]);
        assert!(explain(&a(3), &ann, &[0u8; 32], 2).lines[0].contains("announce a withdrawal"));
    }

    #[test]
    fn explains_execute_with_inner_call() {
        let mut inner = selector("setGuardian(address,address)").to_vec();
        let mut w = [0u8; 32];
        w[31] = 0x0a;
        inner.extend_from_slice(&w);
        w[31] = 0x0b;
        inner.extend_from_slice(&w);
        let call = wots::Call {
            chain_id: 1,
            account: a(9),
            nonce: 0,
            to: a(9),
            value: [0u8; 32],
            data: inner,
            gas_limit: 200_000,
            next_pk_hash: [0x33; 32],
        };
        let cd = call.encode_execute(&[[0u8; 32]; wots::CHAINS]);
        let e = explain(&a(9), &cd, &[0u8; 32], 2);
        assert!(e.lines[0].contains("one-time key"));
        assert!(e.lines[1].contains("guardian 0x000000000000000000000000000000000000000a"));
        assert!(e.lines[1].contains("home 0x000000000000000000000000000000000000000b"));
    }

    #[test]
    fn plain_transfer_and_unknown() {
        let one = parse_u256("1500000000000000000").unwrap();
        assert_eq!(
            explain(&a(5), &[], &one, 1).lines[0],
            "Send 1.5 ETH to 0x0000000000000000000000000000000000000005."
        );
        let e = explain(&a(5), &[0xde, 0xad, 0xbe, 0xef, 0, 1], &[0u8; 32], 1);
        assert!(e.lines[0].starts_with("Unknown function 0xdeadbeef"));
        assert!(!e.warnings.is_empty());
    }
}
