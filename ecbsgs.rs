//! ecbsgs — logaritmo discreto su secp256k1 (chiavi Bitcoin) con intervallo noto.
//!
//! Dato un punto pubblico Q = x*G e un intervallo [L, U], trova x con
//! L <= x <= U usando Baby-Step Giant-Step (BSGS) in parallelo (rayon + DashMap).
//!
//! Uso:
//!   ecbsgs --derive <privkey>          deriva la chiave pubblica da una privata
//!   ecbsgs <pubkey> <L> <U>            risolve x*G = pubkey con L <= x <= U
//!
//! `pubkey` è hex compresso (33 byte, prefisso 02/03) o non compresso (65 byte,
//! 04). L, U e la privata accettano decimale o hex con prefisso 0x.
//!
//! Complessità: O(sqrt(N)) passi e memoria O(sqrt(N)), con N = U - L + 1.
//! NON adatto a chiavi reali fuori da un intervallo piccolo (o da challenge
//! pubblici come il Bitcoin puzzle): usare solo su chiavi proprie o challenge.

#[path = "mem.rs"]
mod mem;
mod secp256k1;

use dashmap::DashMap;
use rayon::prelude::*;
use secp256k1::{
    add_mixed, batch_to_affine, encode_hex, generator, parse_pubkey, pubkey_from_scalar,
    scalar_mult, Affine, Jac, U256,
};
use std::cmp::Ordering;
use std::env;
use std::process;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

/// Chiave compatta di un punto affine: coordinata x + parità di y.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct PointKey {
    x: [u64; 4],
    odd: bool,
}

impl PointKey {
    fn from_affine(a: &Affine) -> PointKey {
        PointKey {
            x: a.x.0,
            odd: a.y.is_odd(),
        }
    }
}

#[allow(dead_code)]
fn ceil_sqrt(n: u128) -> u128 {
    if n <= 1 {
        return 1;
    }
    let mut m = (n as f64).sqrt().ceil() as u128;
    if m < 2 {
        m = 2;
    }
    while m < n.div_ceil(m) {
        m += 1;
    }
    while m > 1 && (m - 1) >= n.div_ceil(m - 1) {
        m -= 1;
    }
    m
}

/// Stima dei byte per entry nella tabella hash baby-step (conservativa).
const BYTES_PER_ENTRY: u128 = 85;
/// Overhead fisso stimato (thread/buffer), in MB.
const FIXED_OVERHEAD_MB: u128 = 150;
/// Budget di memoria per la tabella baby-step quando la RAM disponibile non è
/// rilevabile, in MB. Volutamente piccolo: è l'unico caso in cui il guard
/// decide senza sapere nulla della macchina, quindi deve stare su qualunque
/// PC o container, non solo su quelli grandi.
const FALLBACK_TABLE_MB: u128 = 512;
/// Limite di fallback su `m` quando `ECBSGS_MAX_M` non è impostato e il
/// sistema operativo non sa dire quanta RAM è disponibile.
///
/// Giustificazione aritmetica: 512 MB / 85 byte per entry = 6_316_128 entry,
/// cioè ~512 MB di tabella più i 150 MB di overhead fisso, ~662 MB in tutto.
/// (Il vecchio valore era 100_000_000, cioè 8,5 GB di sola tabella autorizzati
/// alla cieca: su un PC da 8 GB il guard passava e l'allocazione della DashMap
/// mandava la macchina in OOM o in swap.)
const FALLBACK_MAX_M: u128 = FALLBACK_TABLE_MB * 1024 * 1024 / BYTES_PER_ENTRY;

fn env_max_m() -> Option<u128> {
    env::var("ECBSGS_MAX_M").ok().and_then(|s| s.parse().ok())
}

/// Decide il limite su `m` da override di ambiente e RAM disponibile.
///
/// Pura (niente env, niente syscall), così i test coprono i tre casi —
/// override, RAM rilevata, RAM ignota — senza dipendere dalla memoria della
/// macchina su cui girano.
///
/// - `env_override` (`ECBSGS_MAX_M`) vince sempre: l'utente sa cosa fa.
/// - `Some(avail_mb)`: 80% della RAM disponibile, meno l'overhead fisso,
///   diviso per `BYTES_PER_ENTRY`, con cap a `u32::MAX` (l'indice j è u32).
/// - `None`: piattaforma che non sa dire la RAM, quindi fallback conservativo.
fn decide_max_m(env_override: Option<u128>, avail_mb: Option<u128>) -> u128 {
    if let Some(m) = env_override {
        return m;
    }
    match avail_mb {
        Some(avail_mb) => {
            mem::max_entries(avail_mb, BYTES_PER_ENTRY, FIXED_OVERHEAD_MB).min(u32::MAX as u128)
        }
        None => FALLBACK_MAX_M,
    }
}

/// Vero se il limite su `m` sta per essere deciso alla cieca, cioè senza
/// override esplicito e senza sapere quanta RAM c'è. Pura, come `decide_max_m`.
fn should_warn_blind_guard(env_override: Option<u128>, avail_mb: Option<u128>) -> bool {
    env_override.is_none() && avail_mb.is_none()
}

/// Avvisa che il guard di memoria è cieco. Ritorna `true` solo la prima volta:
/// l'avviso non deve ripetersi (`effective_max_m` o le statistiche potrebbero
/// chiamarlo più volte).
fn warn_mem_undetectable() -> bool {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if WARNED.swap(true, AtomicOrdering::Relaxed) {
        return false;
    }
    eprintln!(
        "attenzione: la RAM disponibile non è rilevabile su questa piattaforma, \
         quindi il guard di memoria non sa quanto spazio ci sia davvero."
    );
    eprintln!(
        "           limite di fallback conservativo: m = {FALLBACK_MAX_M} (~{} di tabella). \
         Imposta ECBSGS_MAX_M esplicitamente se sai quanta RAM hai.",
        human_bytes(FALLBACK_MAX_M * BYTES_PER_ENTRY)
    );
    true
}

/// Limite su `m`: `ECBSGS_MAX_M` se impostato, altrimenti derivato dalla RAM
/// disponibile (max 80%), altrimenti fallback conservativo con avviso.
fn effective_max_m() -> u128 {
    let env_override = env_max_m();
    let avail_mb = mem::available_mb();
    if should_warn_blind_guard(env_override, avail_mb) {
        warn_mem_undetectable();
    }
    decide_max_m(env_override, avail_mb)
}

/// Dimensione dei sotto-blocchi per la conversione batch in affine: limita la
/// memoria temporanea per thread (indipendente dalla dimensione di m).
const SUB_BATCH: u128 = 1 << 15;

/// Velocità stimata di elaborazione punti (misurata ~15M punti/s su 20 thread).
const POINT_OPS_PER_SEC_PER_THREAD: f64 = 750_000.0;

/// Base di interpretazione per i numeri senza prefisso `0x`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Base {
    Dec,
    Hex,
}

/// Un token nudo (senza `0x`) è chiaramente esadecimale se contiene una cifra
/// `a-f`/`A-F` (nessun numero decimale può contenerla).
fn bare_looks_hex(s: &str) -> bool {
    let t = s.trim();
    if t.starts_with("0x") || t.starts_with("0X") {
        return false;
    }
    t.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F'))
}

/// Sceglie la base per i token senza prefisso:
/// - `forced` (da `--hex`/`--dec`) ha priorità;
/// - altrimenti, se almeno un token nudo contiene cifre a-f, tutti i token
///   nudi sono interpretati come esadecimale (es. `8000000000 ffffffffff`);
/// - altrimenti decimale.
fn resolve_base(tokens: &[&str], forced: Option<Base>) -> Base {
    if let Some(b) = forced {
        return b;
    }
    if tokens.iter().any(|t| bare_looks_hex(t)) {
        Base::Hex
    } else {
        Base::Dec
    }
}

/// Parsing di un numero: `0x...` è sempre esadecimale; gli altri seguono `base`.
fn parse_num(s: &str, base: Base) -> Result<U256, String> {
    let t = s.trim();
    if t.starts_with("0x") || t.starts_with("0X") {
        U256::parse_hex(t)
    } else {
        match base {
            Base::Hex => U256::parse_hex(t),
            Base::Dec => U256::parse_dec(t),
        }
    }
}

/// ceil(sqrt(n)) per un U256, con risultato in u128. Ritorna None solo se la
/// radice non è rappresentabile in u128 (N vicino a 2^256).
fn ceil_sqrt_u256(n: &U256) -> Option<u128> {
    if n.is_zero() {
        return Some(0);
    }
    if n.cmp_u(&U256::ONE) != Ordering::Greater {
        return Some(1);
    }
    // Trova hi con hi^2 >= n.
    let mut hi: u128 = 1;
    loop {
        if U256::mul_u128(hi, hi).cmp_u(n) != Ordering::Less {
            break;
        }
        if hi > u128::MAX / 2 {
            if U256::mul_u128(u128::MAX, u128::MAX).cmp_u(n) != Ordering::Less {
                hi = u128::MAX;
                break;
            }
            return None;
        }
        hi *= 2;
    }
    // Binary search del minimo m con m^2 >= n.
    let mut lo: u128 = 1;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if U256::mul_u128(mid, mid).cmp_u(n) != Ordering::Less {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Some(lo)
}

fn human_bytes(bytes: u128) -> String {
    const UNITS: [&str; 9] = ["B", "KB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else if v >= 10000.0 {
        format!("{v:.2e} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

fn human_duration(seconds: f64) -> String {
    if seconds < 1e-3 {
        format!("{:.0} µs", seconds * 1e6)
    } else if seconds < 1.0 {
        format!("{:.1} ms", seconds * 1e3)
    } else if seconds < 60.0 {
        format!("{seconds:.1} s")
    } else if seconds < 3600.0 {
        format!("{:.1} min", seconds / 60.0)
    } else if seconds < 86400.0 {
        format!("{:.1} h", seconds / 3600.0)
    } else if seconds < 86400.0 * 365.0 {
        format!("{:.1} giorni", seconds / 86400.0)
    } else {
        let years = seconds / (86400.0 * 365.0);
        if years >= 1e6 {
            format!("{years:.2e} anni")
        } else {
            format!("{years:.1} anni")
        }
    }
}

/// Intervallo di aggiornamento delle statistiche in ms (`ECBSGS_STATS_MS`,
/// default 1000; `0` disattiva le statistiche).
fn stats_interval_ms() -> u64 {
    env::var("ECBSGS_STATS_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1000)
}

fn human_count(n: u64) -> String {
    let v = n as f64;
    if n >= 1_000_000_000 {
        format!("{:.2}G", v / 1e9)
    } else if n >= 1_000_000 {
        format!("{:.2}M", v / 1e6)
    } else if n >= 1_000 {
        format!("{:.1}k", v / 1e3)
    } else {
        n.to_string()
    }
}

fn human_rate(rate: f64) -> String {
    if !rate.is_finite() || rate <= 0.0 {
        "0 pt/s".to_string()
    } else if rate >= 1e9 {
        format!("{:.2}G pt/s", rate / 1e9)
    } else if rate >= 1e6 {
        format!("{:.2}M pt/s", rate / 1e6)
    } else if rate >= 1e3 {
        format!("{:.1}k pt/s", rate / 1e3)
    } else {
        format!("{rate:.0} pt/s")
    }
}

fn usage(prog: &str) {
    eprintln!("uso:");
    eprintln!("  {prog} --derive <privkey>       deriva la pubkey da una chiave privata");
    eprintln!("  {prog} <pubkey> <L> <U>         risolve x*G = pubkey con L <= x <= U");
    eprintln!();
    eprintln!("  pubkey: hex compresso (02/03) o non compresso (04)");
    eprintln!("  L, U, privkey: decimale, esadecimale con 0x, o esadecimale nudo");
    eprintln!("  (se un numero nudo contiene cifre a-f, tutti i numeri nudi sono hex)");
    eprintln!("  --hex / --dec: forza la base per i numeri senza prefisso 0x");
    eprintln!("  Esempio: {prog} 0279be...1798 1 1000          -> x = 1");
    eprintln!("  Esempio: {prog} <pubkey> 8000000000 ffffffffff -> range hex [2^39, 2^40-1]");
    eprintln!("  Env: RAYON_NUM_THREADS, ECBSGS_MAX_M (default: auto da RAM disponibile;");
    eprintln!("       se la RAM non è rilevabile vale un fallback conservativo, con avviso),");
    eprintln!("       ECBSGS_STATS_MS (default 1000; 0 = statistiche disattivate)");
    eprintln!("  Statistiche in tempo reale su stderr: fase, %, punti, velocità, ETA, RAM");
}

/// Risolve x*G = q con L <= x <= U. Ritorna Some(x) oppure None se nessun x
/// nell'intervallo soddisfa l'equazione.
fn solve_ecdlp(q: Affine, l: U256, u: U256, range: u128, m: u128) -> Result<Option<U256>, String> {
    let g = generator();

    // Q' = Q - L*G = y*G con y = x - L in [0, range-1].
    let lg = scalar_mult(&g, &l);
    let lg_aff = lg
        .to_affine()
        .ok_or_else(|| "L*G è il punto all'infinito: L non valido".to_string())?;
    let q_prime = add_mixed(Jac::from_affine(q), lg_aff.neg());
    if q_prime.is_infinity() {
        return Ok(Some(l));
    }

    let n_threads = rayon::current_num_threads().max(1) as u128;
    let shards = ((n_threads as usize).saturating_mul(4))
        .next_power_of_two()
        .max(16);
    let cap = (m.saturating_sub(1)) as usize;
    // Valore = indice j (u32): con m <= u32::MAX basta e risparmia memoria.
    let table: DashMap<PointKey, u32> = DashMap::with_capacity_and_shard_amount(cap, shards);

    // Conteggi per le statistiche in tempo reale.
    let baby_total = (m - 1) as u64;
    let i_max = (range - 1) / m;
    let giant_count = i_max + 1;
    let giant_total = giant_count as u64;
    let total_pts = baby_total.saturating_add(giant_total);
    let stats_interval_ms = stats_interval_ms();
    let stats_enabled = stats_interval_ms > 0;
    let stats_start = Instant::now();
    let baby_done = Arc::new(AtomicU64::new(0));
    let giant_done = Arc::new(AtomicU64::new(0));
    let mut stats_handle: Option<(mpsc::Sender<()>, std::thread::JoinHandle<()>)> = None;
    if stats_enabled {
        let (tx, rx) = mpsc::channel::<()>();
        let bd = Arc::clone(&baby_done);
        let gd = Arc::clone(&giant_done);
        let st = stats_start;
        let interval = Duration::from_millis(stats_interval_ms);
        let join = std::thread::spawn(move || {
            let mut last_time = st;
            let mut last_done = 0u64;
            loop {
                match rx.recv_timeout(interval) {
                    Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        let now = Instant::now();
                        let b = bd.load(AtomicOrdering::Relaxed);
                        let g = gd.load(AtomicOrdering::Relaxed);
                        let done = b.saturating_add(g);
                        let elapsed = now.duration_since(st).as_secs_f64();
                        let dt = now.duration_since(last_time).as_secs_f64();
                        let inst = if dt > 0.0 {
                            done.saturating_sub(last_done) as f64 / dt
                        } else {
                            0.0
                        };
                        let avg = if elapsed > 0.0 {
                            done as f64 / elapsed
                        } else {
                            0.0
                        };
                        let remaining = total_pts.saturating_sub(done);
                        let eta = if avg > 0.0 {
                            remaining as f64 / avg
                        } else {
                            f64::INFINITY
                        };
                        let (phase, p_done, p_total) = if b < baby_total {
                            ("baby", b, baby_total)
                        } else {
                            ("giant", g, giant_total)
                        };
                        let phase_pct = if p_total > 0 {
                            100.0 * p_done as f64 / p_total as f64
                        } else {
                            100.0
                        };
                        let tot_pct = if total_pts > 0 {
                            100.0 * done as f64 / total_pts as f64
                        } else {
                            100.0
                        };
                        // RSS ignoto (piattaforma senza rilevamento): il campo
                        // sparisce invece di mostrare uno zero inventato.
                        let rss = mem::rss_mb()
                            .map(|mb| format!(" | RSS {}", human_bytes(mb as u128 * 1024 * 1024)))
                            .unwrap_or_default();
                        eprintln!(
                            "[stats] {phase} {phase_pct:5.1}% | {}/{} | tot {tot_pct:5.1}% | {:.2}s | vel {} | media {} | ETA {}{}",
                            human_count(p_done),
                            human_count(p_total),
                            elapsed,
                            human_rate(inst),
                            human_rate(avg),
                            human_duration(eta),
                            rss
                        );
                        last_time = now;
                        last_done = done;
                    }
                }
            }
        });
        stats_handle = Some((tx, join));
    }
    let stop_stats = |handle: &mut Option<(mpsc::Sender<()>, std::thread::JoinHandle<()>)>| {
        if let Some((tx, join)) = handle.take() {
            let _ = tx.send(());
            let _ = join.join();
        }
    };

    // Baby step: tabella di j*G per j in [1, m-1].
    let chunk = m.div_ceil(n_threads).max(1);
    let baby_ranges: Vec<(u128, u128)> = (0..n_threads)
        .map(|c| {
            let lo = (c * chunk).max(1);
            let hi = ((c + 1) * chunk).min(m);
            (lo, hi)
        })
        .filter(|(lo, hi)| lo < hi)
        .collect();

    {
        let bd = Arc::clone(&baby_done);
        baby_ranges.into_par_iter().for_each(|(lo, hi)| {
            let start = scalar_mult(&g, &U256::from_u128(lo))
                .to_affine()
                .expect("lo*G deve essere finito");
            let mut cur = Jac::from_affine(start);
            let mut j = lo;
            while j < hi {
                let end = (j + SUB_BATCH).min(hi);
                let mut pts: Vec<(u128, Jac)> = Vec::with_capacity((end - j) as usize);
                for jj in j..end {
                    pts.push((jj, cur));
                    cur = add_mixed(cur, g);
                }
                for (jj, a) in batch_to_affine(&pts) {
                    table.entry(PointKey::from_affine(&a)).or_insert(jj as u32);
                }
                bd.fetch_add((end - j) as u64, AtomicOrdering::Relaxed);
                j = end;
            }
        });
    }

    // Sanity check: m-1 baby step distinti (m << n, quindi nessuna collisione).
    if table.len() != (m - 1) as usize {
        stop_stats(&mut stats_handle);
        return Err(format!(
            "tabella baby-step inconsistente: attese {} entry, trovate {}",
            m - 1,
            table.len()
        ));
    }

    // Giant step: Q' - i*m*G per i in [0, i_max]; match con j*G => y = i*m + j.
    let mg = scalar_mult(&g, &U256::from_u128(m))
        .to_affine()
        .expect("m*G deve essere finito");
    let step = mg.neg();

    let gchunk = giant_count.div_ceil(n_threads).max(1);
    let giant_ranges: Vec<(u128, u128)> = (0..n_threads)
        .map(|c| {
            let lo = c * gchunk;
            let hi = ((c + 1) * gchunk).min(giant_count);
            (lo, hi)
        })
        .filter(|(lo, hi)| lo < hi)
        .collect();

    let found: Vec<Vec<u128>> = {
        let gd = Arc::clone(&giant_done);
        giant_ranges
            .into_par_iter()
            .map(|(lo, hi)| {
                let mut cands = Vec::new();
                let mut cur = if lo == 0 {
                    q_prime
                } else {
                    // lo <= i_max => lo*m <= range-1.
                    let s = lo * m;
                    let sg = scalar_mult(&g, &U256::from_u128(s))
                        .to_affine()
                        .expect("s*G deve essere finito");
                    add_mixed(q_prime, sg.neg())
                };
                let mut i = lo;
                while i < hi {
                    let end = (i + SUB_BATCH).min(hi);
                    let mut pts: Vec<(u128, Jac)> = Vec::with_capacity((end - i) as usize);
                    let mut inf_y: Vec<u128> = Vec::new();
                    for ii in i..end {
                        if cur.is_infinity() {
                            // y = ii*m (caso j = 0, non memorizzato nella tabella)
                            if let Some(y) = ii.checked_mul(m) {
                                if y < range {
                                    inf_y.push(y);
                                }
                            }
                        } else {
                            pts.push((ii, cur));
                        }
                        cur = add_mixed(cur, step);
                    }
                    cands.extend(inf_y);
                    for (ii, a) in batch_to_affine(&pts) {
                        if let Some(j) = table.get(&PointKey::from_affine(&a)).map(|r| *r) {
                            if let Some(y) =
                                ii.checked_mul(m).and_then(|v| v.checked_add(u128::from(j)))
                            {
                                if y < range {
                                    cands.push(y);
                                }
                            }
                        }
                    }
                    gd.fetch_add((end - i) as u64, AtomicOrdering::Relaxed);
                    i = end;
                }
                cands
            })
            .collect()
    };

    let elapsed = stats_start.elapsed().as_secs_f64();
    stop_stats(&mut stats_handle);
    if stats_enabled {
        let done =
            baby_done.load(AtomicOrdering::Relaxed) + giant_done.load(AtomicOrdering::Relaxed);
        let avg = if elapsed > 0.0 {
            done as f64 / elapsed
        } else {
            0.0
        };
        let rss = mem::rss_mb()
            .map(|mb| format!(", RSS {}", human_bytes(mb as u128 * 1024 * 1024)))
            .unwrap_or_default();
        eprintln!(
            "[stats] fine: {} punti in {}, media {}{} ({} thread)",
            human_count(done),
            human_duration(elapsed),
            human_rate(avg),
            rss,
            n_threads
        );
    }

    let y = match found.into_iter().flatten().min() {
        Some(y) => y,
        None => return Ok(None),
    };
    let x = l
        .add(&U256::from_u128(y))
        .ok_or_else(|| "overflow nel calcolo di x".to_string())?;

    // Verifica finale: x*G deve coincidere con Q e x deve stare in [L, U].
    if x.cmp_u(&l) == Ordering::Less || x.cmp_u(&u) == Ordering::Greater {
        return Err("candidato trovato fuori dall'intervallo".to_string());
    }
    let check = scalar_mult(&g, &x).to_affine();
    if check == Some(q) {
        Ok(Some(x))
    } else {
        Err("verifica fallita: x*G != Q".to_string())
    }
}
fn die(msg: &str, code: i32) -> ! {
    eprintln!("errore: {msg}");
    process::exit(code);
}

fn main() {
    let raw: Vec<String> = env::args().collect();
    let prog = raw.first().map(String::as_str).unwrap_or("ecbsgs");

    // I flag possono comparire in qualsiasi posizione.
    let mut force_hex = false;
    let mut force_dec = false;
    let mut rest: Vec<String> = Vec::new();
    for a in raw.iter().skip(1) {
        match a.as_str() {
            "--hex" => force_hex = true,
            "--dec" => force_dec = true,
            "--help" | "-h" => {
                usage(prog);
                return;
            }
            _ => rest.push(a.clone()),
        }
    }
    if force_hex && force_dec {
        die("--hex e --dec sono incompatibili", 2);
    }
    let forced = if force_hex {
        Some(Base::Hex)
    } else if force_dec {
        Some(Base::Dec)
    } else {
        None
    };

    // Modalità derivazione: ecbsgs [--hex|--dec] --derive <privkey>
    if rest.len() == 2 && rest[0] == "--derive" {
        let s = rest[1].as_str();
        let base = resolve_base(&[s], forced);
        let k = match parse_num(s, base) {
            Ok(k) => k,
            Err(e) => die(&format!("chiave privata non valida: {e}"), 2),
        };
        let q = match pubkey_from_scalar(&k) {
            Some(q) => q,
            None => die("chiave privata non valida: deve essere 1 <= k < n", 2),
        };
        println!("privkey = {}", k.to_decimal());
        println!("privkey_hex = {}", k.to_hex0x());
        println!("pubkey_compressed = {}", encode_hex(&q.to_compressed()));
        println!("pubkey_uncompressed = {}", encode_hex(&q.to_uncompressed()));
        return;
    }

    if rest.len() != 3 {
        usage(prog);
        process::exit(1);
    }

    let q = match parse_pubkey(&rest[0]) {
        Ok(q) => q,
        Err(e) => die(&format!("chiave pubblica non valida: {e}"), 2),
    };
    // Base per L e U: se un numero nudo contiene cifre a-f, tutti i nudi sono hex.
    let base = resolve_base(&[rest[1].as_str(), rest[2].as_str()], forced);
    let l = match parse_num(&rest[1], base) {
        Ok(v) => v,
        Err(e) => die(&format!("L non valido: {e}"), 2),
    };
    let u = match parse_num(&rest[2], base) {
        Ok(v) => v,
        Err(e) => die(&format!("U non valido: {e}"), 2),
    };

    let n = U256(secp256k1::N);
    if l.is_zero() {
        die(
            "L deve essere >= 1 (la chiave privata 0 dà il punto all'infinito)",
            2,
        );
    }
    if l.cmp_u(&u) == Ordering::Greater {
        die("intervallo vuoto: L > U", 2);
    }
    if u.cmp_u(&n) != Ordering::Less {
        die("U deve essere < n (ordine del gruppo secp256k1)", 2);
    }

    let range = match u.sub(&l).and_then(|d| d.add(&U256::ONE)) {
        Some(r) => r,
        None => die("intervallo non valido (overflow)", 2),
    };
    // m = ceil(sqrt(N)) in 256 bit: N può arrivare fino a ~2^256.
    let m = match ceil_sqrt_u256(&range) {
        Some(m) => m,
        None => die(
            "intervallo troppo grande: m = ceil(sqrt(N)) non è rappresentabile in u128",
            2,
        ),
    };
    let limit = effective_max_m();
    // Stima grezza (conservativa): ~85 byte/entry + overhead per thread.
    let mem_bytes = FIXED_OVERHEAD_MB
        .saturating_mul(1024 * 1024)
        .saturating_add(m.saturating_mul(BYTES_PER_ENTRY));
    let threads = rayon::current_num_threads().max(1) as u128;
    let est_secs = m.saturating_mul(2) as f64 / (POINT_OPS_PER_SEC_PER_THREAD * threads as f64);
    println!(
        "# intervallo [{}, {}], N = {}, m = {}",
        l.to_decimal(),
        u.to_decimal(),
        range.to_decimal(),
        m
    );
    match mem::available_mb() {
        Some(avail_mb) => println!(
            "# stima: memoria ~{}, tempo ~{} ({} thread), RAM libera ~{}, limite m = {}",
            human_bytes(mem_bytes),
            human_duration(est_secs),
            threads,
            human_bytes(avail_mb * 1024 * 1024),
            limit
        ),
        // RAM non rilevabile: dirlo, invece di omettere il campo e lasciar
        // credere che il limite derivi da una misura.
        None => println!(
            "# stima: memoria ~{}, tempo ~{} ({} thread), RAM libera non rilevabile, limite m = {}{}",
            human_bytes(mem_bytes),
            human_duration(est_secs),
            threads,
            limit,
            if env_max_m().is_some() {
                " (ECBSGS_MAX_M)"
            } else {
                " (fallback conservativo)"
            }
        ),
    }
    if m > limit {
        die(
            &format!(
                "m = {m} supera il limite {limit} (auto da RAM disponibile, fallback \
                 conservativo se non rilevabile, oppure ECBSGS_MAX_M): \
                 servono ~{} di RAM (BSGS richiede O(sqrt(N)) memoria)",
                human_bytes(mem_bytes)
            ),
            2,
        );
    }
    if m > u32::MAX as u128 {
        die(
            &format!(
                "m = {m} troppo grande: l'indice j nella tabella è u32 (max {})",
                u32::MAX
            ),
            2,
        );
    }
    // Se m <= u32::MAX allora N <= m^2 < 2^128: conversione sicura.
    let range_u128 = match range.to_u128() {
        Some(r) => r,
        None => die(
            "errore interno: N non rappresentabile in u128 nonostante m <= u32::MAX",
            2,
        ),
    };

    match solve_ecdlp(q, l, u, range_u128, m) {
        Ok(Some(x)) => {
            println!("x = {}  ({})", x.to_decimal(), x.to_hex0x());
        }
        Ok(None) => println!("nessuna soluzione nell'intervallo"),
        Err(e) => die(&e, 2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_of(d: u64) -> Affine {
        pubkey_from_scalar(&U256::from_u64(d)).unwrap()
    }

    #[test]
    fn small_range_solution() {
        // x = 12345, intervallo [1000, 20000]
        let q = key_of(12345);
        let l = U256::from_u64(1000);
        let u = U256::from_u64(20000);
        let range = u.sub(&l).unwrap().add_u64(1).unwrap().to_u128().unwrap();
        let m = ceil_sqrt(range);
        let got = solve_ecdlp(q, l, u, range, m).unwrap().unwrap();
        assert_eq!(got, U256::from_u64(12345));
    }

    #[test]
    fn range_edges() {
        let q = key_of(100);
        // x all'estremo inferiore
        let l = U256::from_u64(100);
        let u = U256::from_u64(1000);
        let range = u.sub(&l).unwrap().add_u64(1).unwrap().to_u128().unwrap();
        let got = solve_ecdlp(q, l, u, range, ceil_sqrt(range))
            .unwrap()
            .unwrap();
        assert_eq!(got, U256::from_u64(100));
        // x all'estremo superiore
        let q2 = key_of(1000);
        let got = solve_ecdlp(q2, l, u, range, ceil_sqrt(range))
            .unwrap()
            .unwrap();
        assert_eq!(got, U256::from_u64(1000));
        // nessuna soluzione
        let q3 = key_of(1001);
        let got = solve_ecdlp(q3, l, u, range, ceil_sqrt(range)).unwrap();
        assert!(got.is_none());
    }

    #[test]
    fn range_single_point() {
        let l = U256::from_u64(777);
        let u = l;
        let range = 1u128;
        let got = solve_ecdlp(key_of(777), l, u, range, 1).unwrap().unwrap();
        assert_eq!(got, l);
        // Q diverso dal punto: nessuna soluzione
        let got = solve_ecdlp(key_of(778), l, l, range, 1).unwrap();
        assert!(got.is_none());
    }

    #[test]
    fn range_puzzle_style() {
        // x = 123456789 in [2^26, 2^27 - 1]
        let x = 123_456_789u64;
        let q = key_of(x);
        let l = U256::from_u64(1 << 26);
        let u = U256::from_u64((1 << 27) - 1);
        let range = u.sub(&l).unwrap().add_u64(1).unwrap().to_u128().unwrap();
        let got = solve_ecdlp(q, l, u, range, ceil_sqrt(range))
            .unwrap()
            .unwrap();
        assert_eq!(got, U256::from_u64(x));
    }

    #[test]
    fn radix_detection() {
        // Come da richiesta: `8000000000 ffffffffff` è hex nudo,
        // perché `ffffffffff` contiene cifre a-f.
        assert_eq!(resolve_base(&["8000000000", "ffffffffff"], None), Base::Hex);
        // Due numeri solo-cifre restano decimali.
        assert_eq!(resolve_base(&["12345", "20000"], None), Base::Dec);
        // Un 0x esplicito non forza gli altri numeri nudi a diventare hex.
        assert_eq!(resolve_base(&["0x10", "20"], None), Base::Dec);
        assert_eq!(resolve_base(&["0x10", "0x20"], None), Base::Dec);
        // --hex / --dec forzano la base dei numeri nudi.
        assert_eq!(resolve_base(&["10", "20"], Some(Base::Hex)), Base::Hex);
        assert_eq!(resolve_base(&["10", "20"], Some(Base::Dec)), Base::Dec);

        assert_eq!(
            parse_num("8000000000", Base::Hex).unwrap().to_decimal(),
            "549755813888"
        );
        assert_eq!(
            parse_num("ffffffffff", Base::Hex).unwrap().to_decimal(),
            "1099511627775"
        );
        assert_eq!(parse_num("10", Base::Dec).unwrap(), U256::from_u64(10));
        assert_eq!(parse_num("0x10", Base::Dec).unwrap(), U256::from_u64(16));
        assert_eq!(
            parse_num("ffff", Base::Hex).unwrap(),
            U256::from_u64(0xffff)
        );
        assert!(parse_num("ffffffffff", Base::Dec).is_err());
    }

    #[test]
    fn ceil_sqrt_u256_values() {
        let h = |s: &str| U256::parse_hex(s).unwrap();
        assert_eq!(ceil_sqrt_u256(&U256::ZERO), Some(0));
        assert_eq!(ceil_sqrt_u256(&U256::ONE), Some(1));
        assert_eq!(ceil_sqrt_u256(&U256::from_u64(2)), Some(2));
        assert_eq!(ceil_sqrt_u256(&U256::from_u64(4)), Some(2));
        assert_eq!(ceil_sqrt_u256(&U256::from_u64(5)), Some(3));
        // 2^79 (primo caso dell'utente): m = 777472127994
        assert_eq!(
            ceil_sqrt_u256(&h("80000000000000000000")),
            Some(777_472_127_994)
        );
        // 2^128 -> 2^64
        assert_eq!(
            ceil_sqrt_u256(&h("100000000000000000000000000000000")),
            Some(1u128 << 64)
        );
        // 2^159 (spazio da 160 bit) -> 854839645001009215068542
        assert_eq!(
            ceil_sqrt_u256(&h("8000000000000000000000000000000000000000")),
            Some(854_839_645_001_009_215_068_542)
        );
    }

    #[test]
    fn fallback_senza_rilevamento_non_autorizza_gigabyte() {
        // Bug storico: senza `/proc/meminfo` (Windows, macOS) il guard
        // ripiegava su 100M entry, cioè 8,5 GB di tabella autorizzati senza
        // sapere nulla della macchina. Il fallback deve stare sotto 1 GB.
        let cap = decide_max_m(None, None);
        let bytes = cap * BYTES_PER_ENTRY;
        assert!(
            bytes <= 1024 * 1024 * 1024,
            "senza rilevamento autorizza {} ({cap} entry)",
            human_bytes(bytes)
        );
    }

    #[test]
    fn ram_rilevata_limita_m() {
        // Caso concreto del bug: 8 GB liberi non devono permettere
        // m = 94_900_000 (~8 GB di sola tabella).
        let cap = decide_max_m(None, Some(8192));
        assert!(cap < 94_900_000, "con 8192 MB il limite risulta {cap}");
        assert!(
            cap * BYTES_PER_ENTRY <= 8192 * 1024 * 1024,
            "il limite supera la RAM dichiarata"
        );
    }

    #[test]
    fn env_override_vince_sempre() {
        // `ECBSGS_MAX_M` ha la precedenza, sia con RAM nota sia senza.
        assert_eq!(decide_max_m(Some(42), Some(8192)), 42);
        assert_eq!(decide_max_m(Some(42), None), 42);
        assert_eq!(decide_max_m(Some(0), Some(8192)), 0);
    }

    #[test]
    fn ram_rilevata_resta_identica_al_calcolo_storico() {
        // Contratto invariato (quello che un utente Linux vedeva prima):
        // 80% della RAM disponibile, meno l'overhead fisso, diviso per
        // BYTES_PER_ENTRY, con cap finale a u32::MAX.
        for avail_mb in [0u128, 100, 187, 512, 2048, 8192, 65536, 1_048_576] {
            let expected = ((avail_mb * 80 / 100).saturating_sub(FIXED_OVERHEAD_MB)
                * (1024 * 1024)
                / BYTES_PER_ENTRY)
                .min(u32::MAX as u128);
            assert_eq!(
                decide_max_m(None, Some(avail_mb)),
                expected,
                "avail = {avail_mb} MB"
            );
        }
    }

    #[test]
    fn avvisa_solo_a_guard_cieco() {
        // Avviso solo quando il limite è davvero deciso alla cieca.
        assert!(should_warn_blind_guard(None, None));
        // RAM rilevata: il limite viene da una misura, niente avviso.
        assert!(!should_warn_blind_guard(None, Some(8192)));
        // ECBSGS_MAX_M impostato: è una scelta esplicita dell'utente.
        assert!(!should_warn_blind_guard(Some(1_000), None));
        assert!(!should_warn_blind_guard(Some(1_000), Some(8192)));
    }

    #[test]
    fn avviso_guard_cieco_una_volta_sola() {
        // L'avviso non deve ripetersi a ogni tick delle statistiche.
        assert!(
            warn_mem_undetectable(),
            "il primo avviso deve essere emesso"
        );
        assert!(
            !warn_mem_undetectable(),
            "il secondo avviso non deve essere emesso"
        );
        assert!(!warn_mem_undetectable());
    }

    #[test]
    fn cap_u32_con_molta_ram() {
        // 1 TB disponibile: il limite resta tappato a u32::MAX, perché
        // l'indice j nella tabella è un u32.
        assert_eq!(decide_max_m(None, Some(1_048_576)), u32::MAX as u128);
    }

    #[test]
    fn high_160bit_narrow_range() {
        // Chiave a 160 bit (2^159 + 12345) con intervallo stretto: deve funzionare.
        let l = U256::parse_hex("8000000000000000000000000000000000000000").unwrap();
        let x = l.add(&U256::from_u64(12345)).unwrap();
        let u = l.add(&U256::from_u64(100000)).unwrap();
        let q = pubkey_from_scalar(&x).unwrap();
        let range = 100_001u128;
        let m = ceil_sqrt(range);
        let got = solve_ecdlp(q, l, u, range, m).unwrap().unwrap();
        assert_eq!(got, x);
    }
}
