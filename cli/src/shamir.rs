//! Shamir secret sharing over GF(256) (AES field, x^8 + x^4 + x^3 + x + 1), byte by byte.
//! Any `threshold` shares rebuild the secret; fewer reveal nothing about it (information-theoretic).
//! Used to split a backup file into shares. No lattice or other new assumptions: just field arithmetic.

use anyhow::{anyhow, bail, Result};

fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn inv(a: u8) -> u8 {
    // a^254 = a^-1 in GF(256); a != 0 is guaranteed by the callers.
    let mut r = 1u8;
    let mut base = a;
    let mut e = 254u8;
    while e != 0 {
        if e & 1 != 0 {
            r = mul(r, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    r
}

/// Splits `secret` into `total` shares with x = 1..=total. Each share has the same length as the secret.
pub fn split(secret: &[u8], threshold: u8, total: u8) -> Result<Vec<(u8, Vec<u8>)>> {
    if threshold < 2 || total < threshold {
        bail!("need 2 <= threshold <= shares (got threshold {threshold}, shares {total})");
    }
    let mut coeffs = vec![0u8; secret.len() * (threshold as usize - 1)];
    getrandom::getrandom(&mut coeffs).map_err(|e| anyhow!("OS random generator failed: {e}"))?;
    let mut out: Vec<(u8, Vec<u8>)> = (1..=total)
        .map(|x| (x, Vec::with_capacity(secret.len())))
        .collect();
    for (i, &s) in secret.iter().enumerate() {
        let c = &coeffs[i * (threshold as usize - 1)..(i + 1) * (threshold as usize - 1)];
        for (x, ys) in out.iter_mut() {
            // Horner: s + c1 x + c2 x^2 + ...
            let mut y = 0u8;
            for &k in c.iter().rev() {
                y = mul(y, *x) ^ k;
            }
            y = mul(y, *x) ^ s;
            ys.push(y);
        }
    }
    Ok(out)
}

/// Rebuilds the secret from at least `threshold` distinct shares (Lagrange interpolation at x = 0).
pub fn combine(shares: &[(u8, Vec<u8>)]) -> Result<Vec<u8>> {
    if shares.len() < 2 {
        bail!("need at least two shares");
    }
    let len = shares[0].1.len();
    for (i, (x, ys)) in shares.iter().enumerate() {
        if *x == 0 {
            bail!("share index 0 is invalid");
        }
        if ys.len() != len {
            bail!("shares have different lengths");
        }
        if shares[..i].iter().any(|(y, _)| y == x) {
            bail!("share {x} was given twice");
        }
    }
    let mut out = vec![0u8; len];
    for (i, (xi, yi)) in shares.iter().enumerate() {
        // basis_i(0) = prod_{j != i} x_j / (x_j - x_i); subtraction is XOR in GF(2^8).
        let mut basis = 1u8;
        for (j, (xj, _)) in shares.iter().enumerate() {
            if i != j {
                basis = mul(basis, mul(*xj, inv(xj ^ xi)));
            }
        }
        for (o, y) in out.iter_mut().zip(yi) {
            *o ^= mul(*y, basis);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_inverse() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "a = {a}");
        }
        assert_eq!(mul(0x57, 0x83), 0xc1); // FIPS-197 example
    }

    #[test]
    fn any_threshold_subset_rebuilds() {
        let secret: Vec<u8> = (0..=255u8).chain(0..40).collect();
        let shares = split(&secret, 3, 5).unwrap();
        for a in 0..5 {
            for b in a + 1..5 {
                for c in b + 1..5 {
                    let pick = vec![shares[a].clone(), shares[b].clone(), shares[c].clone()];
                    assert_eq!(combine(&pick).unwrap(), secret);
                }
            }
        }
        // All five also work.
        assert_eq!(combine(&shares).unwrap(), secret);
    }

    #[test]
    fn fewer_than_threshold_does_not_rebuild() {
        let secret = b"qward backup bytes".to_vec();
        let shares = split(&secret, 3, 3).unwrap();
        assert_ne!(combine(&shares[..2]).unwrap(), secret);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(split(b"x", 1, 3).is_err());
        assert!(split(b"x", 4, 3).is_err());
        let s = split(b"abc", 2, 3).unwrap();
        assert!(combine(&[s[0].clone(), s[0].clone()]).is_err());
        assert!(combine(&[s[0].clone()]).is_err());
    }
}
