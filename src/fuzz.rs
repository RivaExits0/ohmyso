//! Deterministic input mutation for `ohmyso fuzz` experiments.
//!
//! Same `(seed, round)` always produces the same mutated input, so a
//! crashing round can be replayed exactly: mutate the original arg bytes
//! with the same seed/round and you get the crashing input back.

fn lcg(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state >> 33
}

/// Mutate `data` deterministically for (`seed`, `round`).
///
/// Guarantees for non-empty input: the result always differs from the
/// input (a forced flip is applied if random edits happened to be no-ops).
/// Length is preserved except every 7th round drops/appends one byte,
/// which shakes length checks loose.
pub fn mutate(data: &[u8], seed: u64, round: u64) -> Vec<u8> {
    let mut state: u64 = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ round.wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ 0x2545_F491_4F6C_DD1D;
    let _ = lcg(&mut state); // warm-up so round 0 is not degenerate

    if data.is_empty() {
        return vec![(lcg(&mut state) & 0xff) as u8];
    }
    let mut out: Vec<u8> = data.to_vec();
    // Occasional length jitter: round % 7 == 5 appends, == 6 truncates.
    match round % 7 {
        5 => out.push((lcg(&mut state) & 0xff) as u8),
        6 if out.len() > 1 => {
            out.pop();
        }
        _ => {}
    }
    let flips = 1 + (lcg(&mut state) % 4) as usize;
    for _ in 0..flips {
        let pos = (lcg(&mut state) as usize) % out.len();
        match lcg(&mut state) % 4 {
            0 => {
                let mask = (1u16 << (lcg(&mut state) % 8)) as u8;
                out[pos] ^= mask;
            }
            1 => {
                out[pos] = (lcg(&mut state) & 0xff) as u8;
            }
            2 => {
                out[pos] = 0;
            }
            _ => {
                out[pos] = 0xff;
            }
        }
    }
    if out == data {
        out[0] ^= 0xff;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn deterministic_and_always_changes() {
        for round in 0..32 {
            let m = mutate(b"hello-ohmyso", 42, round);
            assert_ne!(
                m.as_slice(),
                b"hello-ohmyso",
                "round {round} must change input"
            );
            assert_eq!(m, mutate(b"hello-ohmyso", 42, round), "deterministic");
        }
    }

    #[test]
    fn rounds_diversify() {
        let mut seen = HashSet::new();
        for round in 0..16 {
            seen.insert(mutate(b"AAAAAAAAAAAA", 7, round));
        }
        assert!(
            seen.len() >= 12,
            "16 rounds gave only {} distinct inputs",
            seen.len()
        );
    }

    #[test]
    fn length_jitter_occurs() {
        let lens: Vec<usize> = (0..14).map(|r| mutate(b"12345678", 1, r).len()).collect();
        assert!(
            lens.iter().any(|&l| l == 7),
            "truncate case missing: {lens:?}"
        );
        assert!(
            lens.iter().any(|&l| l == 9),
            "append case missing: {lens:?}"
        );
        assert!(
            lens.iter().any(|&l| l == 8),
            "same-length case missing: {lens:?}"
        );
    }

    #[test]
    fn empty_input_yields_one_byte() {
        let m = mutate(b"", 9, 0);
        assert_eq!(m.len(), 1);
        assert_eq!(m, mutate(b"", 9, 0));
    }

    #[test]
    fn seed_matters() {
        let a = mutate(b"hello-ohmyso", 1, 0);
        let b = mutate(b"hello-ohmyso", 2, 0);
        assert_ne!(a, b);
    }
}
