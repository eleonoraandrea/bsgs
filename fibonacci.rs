use std::env;
use std::process;

// Fibonacci iterativo con overflow controllato: restituisce None se il
// risultato supera u128::MAX. Il più grande n rappresentabile è 186.
fn fibonacci(n: u128) -> Option<u128> {
    if n == 0 {
        return Some(0);
    }
    // Dopo k iterazioni: (a, b) = (F_k, F_{k+1}).
    // Iteriamo fino a n-1 passi: l'ultimo next calcolato è F_n, senza
    // need di calcolare anche F_{n+1} (che farebbe scattare l'overflow prima).
    let (mut a, mut b) = (0u128, 1u128);
    for _ in 1..n {
        let next = a.checked_add(b)?;
        a = b;
        b = next;
    }
    Some(b)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().map(String::as_str).unwrap_or("fibonacci");
    if args.len() != 2 {
        eprintln!("uso: {} <n>", prog);
        process::exit(1);
    }

    let n: u128 = match args[1].parse() {
        Ok(n) => n,
        Err(_) => {
            eprintln!("errore: '{}' non è un numero intero non negativo", args[1]);
            process::exit(2);
        }
    };

    match fibonacci(n) {
        Some(f) => println!("fibonacci({}) = {}", n, f),
        None => {
            eprintln!("errore: overflow u128 per n = {} (il massimo è n = 186)", n);
            process::exit(3);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        assert_eq!(fibonacci(0), Some(0));
        assert_eq!(fibonacci(1), Some(1));
        assert_eq!(fibonacci(2), Some(1));
        assert_eq!(fibonacci(3), Some(2));
        assert_eq!(fibonacci(10), Some(55));
        assert_eq!(fibonacci(50), Some(12_586_269_025));
        assert_eq!(fibonacci(100), Some(354_224_848_179_261_915_075));
    }

    #[test]
    fn overflow_boundary() {
        assert_eq!(
            fibonacci(186),
            Some(332_825_110_087_067_562_321_196_029_789_634_457_848)
        );
        assert_eq!(fibonacci(187), None);
        // si ferma subito all'overflow, senza iterare fino a n.
        assert_eq!(fibonacci(u128::MAX), None);
    }
}
