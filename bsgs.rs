// BSGS (Baby-Step Giant-Step) per il logaritmo discreto: risolve g^x = h (mod p),
// con p primo, usando rayon + DashMap per parallelizzare entrambe le fasi.
//
// Uso: bsgs <g> <h> <p>
//
// Complessità: O(sqrt(p)) moltiplicazioni modulari, memoria O(sqrt(p)).

use dashmap::DashMap;
use rayon::prelude::*;
use std::env;
use std::fmt;
use std::process;

/// Errore di input con messaggio già formattato, per exit code distinti.
#[derive(Debug)]
struct InputError(String);

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn mulmod(a: u128, b: u128, m: u128) -> u128 {
    // m <= u128::MAX; il prodotto di due residui < m puo' overfloware solo
    // se m > 2^64, caso non realistico per un modulo "primo" sensato.
    (a % m)
        .checked_mul(b % m)
        .map(|v| v % m)
        .expect("mulmod: overflow (modulo troppo grande?)")
}

fn powmod(mut base: u128, mut exp: u128, m: u128) -> u128 {
    if m == 1 {
        return 0;
    }
    let mut result = 1;
    base %= m;
    while exp > 0 {
        if exp & 1 == 1 {
            result = mulmod(result, base, m);
        }
        base = mulmod(base, base, m);
        exp >>= 1;
    }
    result
}

// Miller-Rabin con le 12 prime base: deterministico per n < 3.317e24.
// Oltre tale soglia il test a 12 basi fisse perde la garanzia di determinismo.
fn is_prime(n: u128) -> bool {
    if n < 2 {
        return false;
    }
    const BASES: [u128; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    for &p in &BASES {
        if n.is_multiple_of(p) {
            return n == p;
        }
    }
    let mut d = n - 1;
    let mut r = 0;
    while d & 1 == 0 {
        d >>= 1;
        r += 1;
    }
    // Test di Miller-Rabin con le 12 base.
    'witness: for &a in &BASES {
        let mut x = powmod(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        for _ in 1..r {
            x = mulmod(x, x, n);
            if x == n - 1 {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

/// Risolve g^x = h (mod p), p primo. Ritorna il più piccolo x >= 0, o None
/// se h non è nell'immagine di g (es. g non generatore e h fuori sottogruppo).
fn bsgs(g: u128, h: u128, p: u128) -> Option<u128> {
    let g = g % p;
    let h = h % p;
    // Convenzione: g^0 = 1 (anche con g = 0), quindi per h = 1 la soluzione
    // minima è sempre x = 0.
    if h == 1 {
        return Some(0);
    }
    if g == 0 {
        // 0^1 = 0 e nessun'altra potenza è definita (0^0 = 1 gestito sopra).
        return if h == 0 { Some(1) } else { None };
    }

    // m >= ceil(sqrt(p)): i range [0, m] e j range [0, m-1] coprono ogni
    // esponente x con 0 <= x <= p-2 (x = i*m - j con i = ceil(x/m)).
    // Stima via f64 (accuratezza sufficiente) e correzione verso l'alto con
    // divisione per evitare overflow di m*m.
    let mut m = (p as f64).sqrt().ceil() as u128;
    if m == 0 {
        m = 1;
    }
    while m < p.div_ceil(m) {
        m += 1;
    }

    // Baby step in parallelo: ogni chunk inserisce h*g^j nella tabella.
    // L'ordine tra chunk è nondeterministico, quindi per ogni chiave si tiene
    // il j MASSIMO: al passo gigante i0 = ceil(x0/m), avere il j più grande
    // (j0 = i0*m - x0) garantisce il candidato minimo x0 = i0*m - j0.
    let n_chunks = rayon::current_num_threads().max(1);
    // DashMap richiede shard_amount > 1.
    let shards = n_chunks.next_power_of_two().max(2);
    let table = DashMap::with_capacity_and_shard_amount(m as usize, shards);
    // ceil: garantisce n_chunks * chunk >= m, così il ciclo copre tutti i j.
    let chunk = m.div_ceil(n_chunks as u128);
    (0..n_chunks as u128)
        .map(|c| {
            let lo = c * chunk;
            let hi = ((c + 1) * chunk).min(m);
            (lo, hi)
        })
        .filter(|&(lo, hi)| lo < hi)
        .collect::<Vec<_>>()
        .into_par_iter()
        .for_each(|(lo, hi)| {
            let mut cur = mulmod(h, powmod(g, lo, p), p);
            for j in lo..hi {
                table
                    .entry(cur)
                    .and_modify(|old: &mut u128| *old = (*old).max(j))
                    .or_insert(j);
                cur = mulmod(cur, g, p);
            }
        });

    // Giant step in parallelo: ogni thread copre un chunk di i e calcola
    // g^(i*m) per catena (una sola powmod per chunk). Ogni match produce un
    // candidato; alla fine si prende il minimo globale e si verifica.
    let gm = powmod(g, m, p);
    let n_threads = rayon::current_num_threads().max(1) as u128;
    let chunk = (m + 2).div_ceil(n_threads).max(1); // ceil: copre fino a m+2
    let ranges: Vec<(u128, u128)> = (0..n_threads)
        .map(|t| {
            let lo = (t * chunk).min(m + 2);
            let hi = ((t + 1) * chunk).min(m + 2);
            (lo, hi)
        })
        .filter(|&(lo, hi)| lo < hi)
        .collect();
    let candidates: Vec<u128> = ranges
        .into_par_iter()
        .flat_map_iter(|(lo, hi)| {
            let mut giant = powmod(gm, lo, p); // gm^lo = g^(lo*m)
            let mut found = Vec::new();
            for i in lo..hi {
                if i > lo {
                    giant = mulmod(giant, gm, p);
                }
                if let Some(j) = table.get(&giant).map(|r| *r) {
                    // g^(i*m) = h*g^j  =>  h = g^(i*m - j).
                    // Se i*m < j (solo i=0) si riduce mod (p-1) via Fermat.
                    let x = match (i * m).checked_sub(j) {
                        Some(v) => v % (p - 1),
                        None => (i * m + (p - 1) - j) % (p - 1),
                    };
                    found.push(x);
                }
            }
            found
        })
        .collect();

    // Il minimo x0 esiste come candidato non ridotto i*m - j con
    // i = ceil(x0/m) <= m, j = i*m - x0 < m (coperti dalle due fasi).
    // Ogni candidato ridotto mod (p-1) è comunque una soluzione valida
    // (Fermat), quindi >= x0: il minimo dei candidati è già x0.
    let best = candidates.into_iter().min()?;
    // Controllo di sicurezza: scarta eventuali falsi positivi da overflow.
    if powmod(g, best, p) == h {
        Some(best)
    } else {
        None
    }
}

fn parse_u128(arg: &str) -> Result<u128, InputError> {
    arg.parse::<u128>()
        .map_err(|_| InputError(format!("'{}' non è un numero intero", arg)))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().map(String::as_str).unwrap_or("bsgs");
    if args.len() != 4 {
        eprintln!(
            "uso: {} <g> <h> <p>   (p primo; risolve g^x ≡ h mod p)",
            prog
        );
        process::exit(1);
    }

    let (g, h, p) = match (
        parse_u128(&args[1]),
        parse_u128(&args[2]),
        parse_u128(&args[3]),
    ) {
        (Ok(g), Ok(h), Ok(p)) => (g, h, p),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
            eprintln!("errore: {}", e);
            process::exit(2);
        }
    };

    if p < 2 {
        eprintln!("errore: p deve essere >= 2");
        process::exit(2);
    }
    if !is_prime(p) {
        eprintln!("errore: {} non è primo", p);
        process::exit(2);
    }

    match bsgs(g, h, p) {
        Some(x) => println!("x = {}  ({}^{} ≡ {} mod {})", x, g, x, h, p),
        None => println!("nessuna soluzione"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brute_force_min(g: u128, h: u128, p: u128) -> Option<u128> {
        let g = g % p;
        let h = h % p;
        let mut cur = 1 % p; // g^0
        for x in 0..p {
            if cur == h {
                return Some(x);
            }
            cur = mulmod(cur, g, p);
        }
        None
    }

    #[test]
    fn is_prime_small() {
        assert!(!is_prime(0));
        assert!(!is_prime(1));
        assert!(is_prime(2));
        assert!(is_prime(3));
        assert!(is_prime(13));
        assert!(is_prime(461));
        assert!(!is_prime(4));
        assert!(!is_prime(9));
        assert!(!is_prime(561)); // Carmichael
        assert!(!is_prime(1105)); // Carmichael
    }

    #[test]
    fn bsgs_known_cases() {
        assert_eq!(bsgs(2, 8, 13), Some(3));
        assert_eq!(bsgs(2, 3, 13), Some(4));
        assert_eq!(bsgs(2, 1, 13), Some(0));
        // g non generatore: il minimo è 1, non 3 (regressione bug max-j).
        assert_eq!(bsgs(12, 12, 13), Some(1));
        assert_eq!(bsgs(5, 4, 23), Some(4));
        assert_eq!(bsgs(4, 3, 7), None);
        assert_eq!(bsgs(0, 0, 7), Some(1));
        assert_eq!(bsgs(0, 1, 7), Some(0));
        assert_eq!(bsgs(0, 2, 7), None);
        assert_eq!(bsgs(1, 1, 7), Some(0));
        assert_eq!(bsgs(1, 2, 7), None);
    }

    #[test]
    fn bsgs_matches_bruteforce_small_primes() {
        let primes = [2u128, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47];
        for &p in &primes {
            for g in 0..p {
                for h in 0..p {
                    assert_eq!(bsgs(g, h, p), brute_force_min(g, h, p), "g={g} h={h} p={p}");
                }
            }
        }
    }

    #[test]
    fn bsgs_matches_bruteforce_pseudocasual() {
        let primes = [101u128, 257, 461, 1009, 2003];
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for &p in &primes {
            for _ in 0..40 {
                let g = u128::from(next()) % (p - 1) + 1;
                let h = u128::from(next()) % (p - 1) + 1;
                assert_eq!(bsgs(g, h, p), brute_force_min(g, h, p), "g={g} h={h} p={p}");
            }
        }
    }
}
