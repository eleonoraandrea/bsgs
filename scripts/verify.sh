#!/usr/bin/env bash
#
# verify.sh — verifica la correttezza di bsgs contro una ricerca esaustiva.
#
# Uso:
#   ./scripts/verify.sh [NumeroCasiPerPrimo] [MaxP] [Threads]
#
#   NumeroCasiPerPrimo  quanti casi (g, h) testare per ogni primo (default 5)
#   MaxP                considera i primi < MaxP (default 1000)
#   Threads             valore per RAYON_NUM_THREADS (default: lascia decidere rayon)
#
# Per ogni primo p < MaxP genera casi pseudo-casuali (g, h), calcola con awk
# la soluzione minima x >= 0 (o "nessuna") e la confronta con l'output di bsgs.
# Iterando da 0 a p-1 con un'unica moltiplicazione incrementale, awk calcola
# la soluzione in modo esatto per p < 1e7.
#
# Exit code: 0 se tutti i casi combaciano, 1 se c'è almeno una discrepanza.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)"
BIN="$SCRIPT_DIR/../target/release/bsgs"

N_CASES="${1:-5}"
MAX_P="${2:-1000}"
THREADS="${3:-}"

if [[ ! -x "$BIN" ]]; then
    echo "errore: binario non trovato: $BIN" >&2
    echo "        compila prima con: cargo build --release" >&2
    exit 1
fi

if (( MAX_P > 10_000_000 )); then
    echo "errore: MaxP troppo grande per l'aritmetica in doppia precisione di awk (max 1e7)" >&2
    exit 1
fi

# Sieve dei primi < $1
primes_below() {
    local limit=$1
    awk -v n="$limit" 'BEGIN {
        for (i = 2; i < n; i++) sieve[i] = 1
        for (i = 2; i * i < n; i++)
            if (sieve[i])
                for (j = i * i; j < n; j += i) sieve[j] = 0
        for (i = 2; i < n; i++) if (sieve[i]) print i
    }'
}

# Soluzione minima x >= 0 di g^x ≡ h (mod p), oppure vuoto se non esiste.
brute_force_min() {
    local g=$1 h=$2 p=$3
    awk -v g="$g" -v h="$h" -v p="$p" 'BEGIN {
        cur = 1
        for (x = 0; x < p; x++) {
            if (cur == h) { printf "%d", x; exit }
            cur = (cur * g) % p
        }
    }'
}

echo "verifica BSGS vs ricerca esaustiva (primi < $MAX_P, $N_CASES casi per primo)"
if [[ -n "$THREADS" ]]; then
    echo "RAYON_NUM_THREADS=$THREADS"
fi
echo "----------------------------------------------------------------------"

total=0
failures=0

while read -r p; do
    for (( t = 0; t < N_CASES; t++ )); do
        # g e h in [1, p-1] (p primo, quindi ogni g != 0 è invertibile)
        g=$(( (p * t + 7) % (p - 1) + 1 ))
        h=$(( (p * (t + 13) + 29) % (p - 1) + 1 ))

        expected="$(brute_force_min "$g" "$h" "$p")"

        if [[ -n "$THREADS" ]]; then
            output="$(RAYON_NUM_THREADS="$THREADS" "$BIN" "$g" "$h" "$p")"
        else
            output="$("$BIN" "$g" "$h" "$p")"
        fi

        # il binario stampa "x = N  (...)" oppure "nessuna soluzione"
        if [[ "$output" =~ ^x\ =\ ([0-9]+) ]]; then
            got="${BASH_REMATCH[1]}"
        else
            got=""
        fi

        total=$(( total + 1 ))
        if [[ "$got" != "$expected" ]]; then
            failures=$(( failures + 1 ))
            printf 'FAIL  p=%-5s g=%-5s h=%-5s  atteso=%-7s ottenuto=%s\n' \
                "$p" "$g" "$h" "${expected:-nessuna}" "${got:-nessuna}"
        fi
    done
done < <(primes_below "$MAX_P")

echo "----------------------------------------------------------------------"
printf 'casi testati: %d, discrepanze: %d\n' "$total" "$failures"

if (( failures > 0 )); then
    exit 1
fi
echo "OK: bsgs è coerente con la ricerca esaustiva."