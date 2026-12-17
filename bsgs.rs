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

#[path = "mem.rs"]
mod mem;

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

/// Numero di baby step: il più piccolo m con m >= ceil(sqrt(p)).
///
/// Unica fonte di verità, condivisa fra `bsgs` (che dimensiona la tabella) e
/// `main` (che convalida la memoria prima di allocarla). Stima via f64
/// (accuratezza sufficiente) e correzione verso l'alto con divisione, per
/// evitare l'overflow di m*m.
fn baby_step_count(p: u128) -> u128 {
    let mut m = (p as f64).sqrt().ceil() as u128;
    if m == 0 {
        m = 1;
    }
    while m < p.div_ceil(m) {
        m += 1;
    }
    m
}

/// Risolve g^x = h (mod p), p primo. Ritorna il più piccolo x >= 0, o None
/// se h non è nell'immagine di g (es. g non generatore e h fuori sottogruppo).
fn bsgs(g: u128, h: u128, p: u128, max_m: u128) -> Result<Option<u128>, InputError> {
    let g = g % p;
    let h = h % p;
    // Convenzione: g^0 = 1 (anche con g = 0), quindi per h = 1 la soluzione
    // minima è sempre x = 0.
    if h == 1 {
        return Ok(Some(0));
    }
    if g == 0 {
        // 0^1 = 0 e nessun'altra potenza è definita (0^0 = 1 gestito sopra).
        return Ok(if h == 0 { Some(1) } else { None });
    }

    // m >= ceil(sqrt(p)): i range [0, m] e j range [0, m-1] coprono ogni
    // esponente x con 0 <= x <= p-2 (x = i*m - j con i = ceil(x/m)).
    let m = baby_step_count(p);
    // Guard di memoria immediatamente prima di costruire la tabella: dentro
    // `DashMap::with_capacity` un fallimento è un abort dell'allocatore, non
    // un panic, quindi non resterebbe modo di dire niente all'utente.
    check_m(m, max_m)?;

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
    let best = match candidates.into_iter().min() {
        Some(b) => b,
        None => return Ok(None),
    };
    // Controllo di sicurezza: scarta eventuali falsi positivi da overflow.
    if powmod(g, best, p) == h {
        Ok(Some(best))
    } else {
        Ok(None)
    }
}

fn parse_u128(arg: &str) -> Result<u128, InputError> {
    arg.parse::<u128>()
        .map_err(|_| InputError(format!("'{}' non è un numero intero", arg)))
}

/// Modulo massimo supportato: `mulmod` moltiplica due residui `< p` in `u128`,
/// quindi il prodotto sta in `u128` solo se `p <= 2^64`.
const MAX_P: u128 = u64::MAX as u128;

/// Convalida il modulo prima di qualunque aritmetica modulare.
fn check_p(p: u128) -> Result<(), InputError> {
    if p < 2 {
        return Err(InputError("p deve essere >= 2".to_string()));
    }
    if p > MAX_P {
        return Err(InputError(format!(
            "p troppo grande: il massimo supportato è 2^64-1 ({}), ricevuto {}",
            MAX_P, p
        )));
    }
    Ok(())
}

/// Byte per entry della tabella baby-step. La `DashMap<u128, u128>` porta 32
/// byte di payload più 1 control byte per bucket; con fattore di carico 87.5%
/// il caso tipico è ~38 B/entry, ma hashbrown arrotonda i bucket per shard
/// alla potenza di due superiore, quindi una capacità appena sopra una
/// potenza di due ne alloca il doppio: ~66 B/entry nel caso peggiore.
///
/// La stima deve coprire il caso peggiore, non quello medio: il tetto all'80%
/// di `mem::max_entries` non basta (0,8 x 66/48 = 1,25, cioè si autorizzerebbe
/// il 125% della RAM disponibile). 72 lascia un margine sopra i 66 B; il
/// prezzo è rifiutare tabelle che entrerebbero, recuperabili con `BSGS_MAX_M`.
const BYTES_PER_ENTRY: u128 = 72;
/// Overhead fisso stimato (stack dei thread, buffer dei candidati), in MB.
const FIXED_OVERHEAD_MB: u128 = 150;
/// Budget di tabella quando la RAM non è rilevabile: deve stare su qualunque
/// macchina, non sulla fiducia.
const FALLBACK_TABLE_MB: u128 = 512;
/// Limite di fallback quando `BSGS_MAX_M` non è impostato e la RAM disponibile
/// non è rilevabile (`mem::available_mb() == None`). Guard cieco: meglio
/// stretto che un abort dell'allocatore. Copre p fino a ~5e13.
const FALLBACK_MAX_M: u128 = FALLBACK_TABLE_MB * 1024 * 1024 / BYTES_PER_ENTRY;

/// Costo reale per entry nel caso peggiore: hashbrown arrotonda i bucket per
/// shard alla potenza di due superiore, quindi fino a 2 bucket da (32 B di
/// payload + 1 control byte) per entry. Verificato a compile time: una stima
/// sotto questa soglia farebbe autorizzare al guard tabelle che non entrano
/// in RAM, cioè l'abort dell'allocatore che il guard esiste per evitare.
const WORST_CASE_BYTES_PER_ENTRY: u128 = 2 * (32 + 1);
const _: () = assert!(BYTES_PER_ENTRY >= WORST_CASE_BYTES_PER_ENTRY);
/// Il fallback a guard cieco non deve autorizzare una tabella da gigabyte.
const _: () = assert!(FALLBACK_MAX_M * BYTES_PER_ENTRY <= 1024 * 1024 * 1024);

/// Override esplicito del limite, in numero di entry.
fn env_max_m() -> Option<u128> {
    env::var("BSGS_MAX_M").ok().and_then(|s| s.parse().ok())
}

/// Limite effettivo su `m`: `BSGS_MAX_M` se impostato, altrimenti ricavato
/// dalla RAM disponibile (80%, vedi `mem::USABLE_PERCENT`), altrimenti il
/// fallback conservativo.
fn effective_max_m() -> u128 {
    if let Some(m) = env_max_m() {
        return m;
    }
    match mem::available_mb() {
        Some(avail_mb) => {
            mem::max_entries(avail_mb, BYTES_PER_ENTRY, FIXED_OVERHEAD_MB).min(usize::MAX as u128)
        }
        None => FALLBACK_MAX_M,
    }
}

/// Dimensione stimata di una tabella da `m` entry, in forma leggibile.
fn human_table_size(m: u128) -> String {
    const KIB: u128 = 1024;
    const MIB: u128 = 1024 * KIB;
    const GIB: u128 = 1024 * MIB;
    let bytes = m.saturating_mul(BYTES_PER_ENTRY);
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else {
        format!("{} KiB", bytes.div_ceil(KIB))
    }
}

/// Convalida il numero di baby step prima che `bsgs` allochi la tabella.
///
/// Senza questo controllo un p dentro il range documentato (~2^64) porta a
/// miliardi di entry: l'allocazione fallisce dentro l'allocatore, che *aborta*
/// il processo (non un panic intercettabile), lasciando l'utente senza alcuna
/// diagnostica. `max_m` arriva dal chiamante invece di essere letto qui, così
/// la decisione resta pura e testabile senza dipendere dalla RAM su cui girano
/// i test.
fn check_m(m: u128, max_m: u128) -> Result<(), InputError> {
    if m > usize::MAX as u128 {
        return Err(InputError(format!(
            "m = {} non è indicizzabile su questa architettura \
             (usize::MAX = {}): la capacità della tabella verrebbe troncata",
            m,
            usize::MAX
        )));
    }
    if m > max_m {
        return Err(InputError(format!(
            "tabella baby-step troppo grande: servono m = {} entry (~{}), \
             limite {} entry (~{}); BSGS richiede O(sqrt(p)) memoria. \
             Alza il limite con BSGS_MAX_M=<entry> se hai davvero quella RAM",
            m,
            human_table_size(m),
            max_m,
            human_table_size(max_m)
        )));
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().map(String::as_str).unwrap_or("bsgs");
    if args.len() != 4 {
        eprintln!(
            "uso: {} <g> <h> <p>   (p primo; risolve g^x ≡ h mod p)",
            prog
        );
        eprintln!(
            "  Env: RAYON_NUM_THREADS, BSGS_MAX_M (limite entry della tabella \
             baby-step; default: auto da RAM disponibile)"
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

    // Prima di is_prime: anche Miller-Rabin passa da mulmod, che andrebbe
    // in panic per overflow con p > 2^64.
    if let Err(e) = check_p(p) {
        eprintln!("errore: {}", e);
        process::exit(2);
    }
    if !is_prime(p) {
        eprintln!("errore: {} non è primo", p);
        process::exit(2);
    }

    // Il guard di memoria vive dentro `bsgs`, adiacente all'allocazione che
    // protegge: così i casi degeneri che si risolvono senza tabella non lo
    // incontrano, e la condizione non è duplicata qui.
    match bsgs(g, h, p, effective_max_m()) {
        Ok(Some(x)) => println!("x = {}  ({}^{} ≡ {} mod {})", x, g, x, h, p),
        Ok(None) => println!("nessuna soluzione"),
        Err(e) => {
            eprintln!("errore: {}", e);
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `bsgs` con un limite di memoria non vincolante: i casi piccoli dei test
    /// non devono passare dal guard.
    fn solve(g: u128, h: u128, p: u128) -> Option<u128> {
        bsgs(g, h, p, u128::MAX).expect("limite di memoria non raggiungibile nei test")
    }

    #[test]
    fn degenerate_inputs_are_not_blocked_by_the_memory_guard() {
        let huge = 9_999_999_999_999_999_961; // m ~ 3.2e9, oltre qualunque RAM
        assert_eq!(bsgs(2, 1, huge, 1).unwrap(), Some(0));
        assert_eq!(bsgs(0, 0, huge, 1).unwrap(), Some(1));
        assert_eq!(bsgs(0, 2, huge, 1).unwrap(), None);
        // Un solve vero che supera il limite deve invece essere respinto.
        assert!(bsgs(2, 5, 1_000_003, 100).is_err());
    }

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

    /// `main` convalidava solo `p >= 2` e la primalità: un modulo appena sopra
    /// 2^64 arrivava fino a `mulmod` e faceva panic dentro Miller-Rabin invece
    /// di essere respinto come errore di input.
    #[test]
    fn rejects_modulus_above_2_64() {
        // 2^64 + 13: il primo immediatamente successivo a u64::MAX.
        assert!(check_p(18_446_744_073_709_551_629).is_err());
        // Il modulo massimo documentato resta accettato.
        assert!(check_p(MAX_P).is_ok());
    }

    /// `m` veniva calcolato solo dentro `bsgs`, quindi `main` non poteva
    /// convalidarlo prima dell'allocazione: il conteggio dei baby step deve
    /// essere un'unica funzione condivisa, e deve restare il minimo m con
    /// m >= ceil(sqrt(p)) (la copertura degli indici BSGS dipende da questo).
    #[test]
    fn baby_step_count_is_ceil_sqrt() {
        for p in [
            2u128,
            3,
            4,
            13,
            100,
            101,
            461,
            1009,
            9_999_999_999_999_999_961,
            MAX_P,
        ] {
            let m = baby_step_count(p);
            assert!(m >= 1, "p={p}: m deve essere >= 1, ricevuto {m}");
            // m^2 >= p senza moltiplicare (niente overflow): m >= ceil(p/m).
            assert!(m >= p.div_ceil(m), "p={p}: m={m} non copre ceil(sqrt(p))");
            // Minimalità: (m-1)^2 < p, cioè (m-1) < ceil(p/(m-1)).
            if m > 1 {
                assert!((m - 1) < p.div_ceil(m - 1), "p={p}: m={m} non è minimo");
            }
        }
        assert_eq!(baby_step_count(13), 4);
        assert_eq!(baby_step_count(461), 22);
    }

    #[test]
    fn rejects_modulus_below_2() {
        assert!(check_p(0).is_err());
        assert!(check_p(1).is_err());
        assert!(check_p(2).is_ok());
    }

    /// `bsgs` allocava la tabella baby-step senza alcun guard: con un p dentro
    /// il range documentato (~2^64) m arriva a miliardi di entry e l'allocatore
    /// abortisce il processo (abort, non panic: nessuna diagnostica per
    /// l'utente). Il limite è un parametro, così il test non dipende dalla RAM
    /// della macchina.
    #[test]
    fn rejects_table_larger_than_limit() {
        // Il repro del bug: p ~ 1e19 => m ~ 3.2e9 entry, oltre 100 GB.
        let m = baby_step_count(9_999_999_999_999_999_961);
        assert!(
            check_m(m, FALLBACK_MAX_M).is_err(),
            "m={m} deve essere respinto con limite {FALLBACK_MAX_M}"
        );
        // Al limite esatto, e sotto, si deve poter procedere.
        assert!(check_m(FALLBACK_MAX_M, FALLBACK_MAX_M).is_ok());
        assert!(check_m(baby_step_count(461), FALLBACK_MAX_M).is_ok());
        // Limite 0 (RAM esaurita): nessuna tabella è autorizzata.
        assert!(check_m(1, 0).is_err());
    }

    /// Il messaggio deve dire il limite, l'm richiesto e come alzarlo.
    #[test]
    fn limit_message_names_override_and_values() {
        let err = check_m(3_162_277_661, 100_000_000).unwrap_err().to_string();
        assert!(err.contains("BSGS_MAX_M"), "manca l'override: {err}");
        assert!(err.contains("3162277661"), "manca l'm richiesto: {err}");
        assert!(err.contains("100000000"), "manca il limite: {err}");
    }

    /// `m as usize` troncava silenziosamente su target a 32 bit.
    #[test]
    fn rejects_m_above_usize_max() {
        // Limite di memoria "infinito": deve scattare comunque il controllo
        // sull'indice rappresentabile.
        assert!(check_m(u128::MAX, u128::MAX).is_err());
        assert!(check_m(usize::MAX as u128, u128::MAX).is_ok());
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
        assert_eq!(solve(2, 8, 13), Some(3));
        assert_eq!(solve(2, 3, 13), Some(4));
        assert_eq!(solve(2, 1, 13), Some(0));
        // g non generatore: il minimo è 1, non 3 (regressione bug max-j).
        assert_eq!(solve(12, 12, 13), Some(1));
        assert_eq!(solve(5, 4, 23), Some(4));
        assert_eq!(solve(4, 3, 7), None);
        assert_eq!(solve(0, 0, 7), Some(1));
        assert_eq!(solve(0, 1, 7), Some(0));
        assert_eq!(solve(0, 2, 7), None);
        assert_eq!(solve(1, 1, 7), Some(0));
        assert_eq!(solve(1, 2, 7), None);
    }

    #[test]
    fn bsgs_matches_bruteforce_small_primes() {
        let primes = [2u128, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47];
        for &p in &primes {
            for g in 0..p {
                for h in 0..p {
                    assert_eq!(
                        solve(g, h, p),
                        brute_force_min(g, h, p),
                        "g={g} h={h} p={p}"
                    );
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
                assert_eq!(
                    solve(g, h, p),
                    brute_force_min(g, h, p),
                    "g={g} h={h} p={p}"
                );
            }
        }
    }
}
