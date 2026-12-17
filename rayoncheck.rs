// Micro-benchmark di rayon: confronta la somma seriale e quella parallela
// su 200 milioni di elementi e verifica che i risultati coincidano.
use rayon::prelude::*;
use std::time::Instant;

fn main() {
    println!("rayon threads: {}", rayon::current_num_threads());
    let n = 200_000_000u64;

    let t0 = Instant::now();
    let serial: u64 = (0..n).map(|x| x % 7).sum();
    let serial_elapsed = t0.elapsed();

    let t1 = Instant::now();
    let parallel: u64 = (0..n).into_par_iter().map(|x| x % 7).sum();
    let parallel_elapsed = t1.elapsed();

    assert_eq!(
        serial, parallel,
        "i risultati seriale e parallelo devono coincidere"
    );
    println!("serial:   {:.2?} -> {}", serial_elapsed, serial);
    println!("parallel: {:.2?} -> {}", parallel_elapsed, parallel);
    println!(
        "speedup: {:.2}x",
        serial_elapsed.as_secs_f64() / parallel_elapsed.as_secs_f64()
    );
}
