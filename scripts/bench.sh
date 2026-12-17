#!/usr/bin/env bash
#
# bench.sh — confronto veloce: bsgs a 1 thread vs tutti i thread disponibili.
#
# Usa un primo noto (p = 1e9+7, g = 5, x = 12345), calcola h = g^x mod p con
# aritmetica bash a 64 bit e misura il tempo di risoluzione del logaritmo.
#
# Uso: ./scripts/bench.sh
# Exit code: 0 se entrambe le esecuzioni restituiscono x = 12345.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)"
ROOT="$SCRIPT_DIR/.."
BIN="$ROOT/target/release/bsgs"

if [[ ! -x "$BIN" ]]; then
    echo "== compilo i binari (cargo build --release) =="
    (cd "$ROOT" && cargo build --release)
fi

# pow_mod per bash (sicuro per p <= ~3e9: i prodotti restano in int64).
pow_mod() {
    local b=$1 e=$2 m=$3 r=1
    b=$(( b % m ))
    while (( e > 0 )); do
        (( e & 1 )) && r=$(( r * b % m ))
        b=$(( b * b % m ))
        (( e >>= 1 ))
    done
    printf '%s' "$r"
}

P=1000000007
G=5
X=12345
H="$(pow_mod "$G" "$X" "$P")"
THREADS="$(nproc 2>/dev/null || echo "?")"

echo "primo p = $P, g = $G, h = $G^$X mod p = $H"
echo "thread disponibili: $THREADS"
echo "----------------------------------------------------------------------"

run_timed() {
    local label=$1
    shift
    local start end out code
    start=$(date +%s%N)
    if out="$("$@" 2>&1)"; then code=0; else code=$?; fi
    end=$(date +%s%N)
    printf '%-20s %6d ms   %s\n' "$label" "$(( (end - start) / 1000000 ))" "$out"

    if [[ "$code" -ne 0 || "$out" != "x = $X "* ]]; then
        echo "errore: risultato inatteso da '$label': exit=$code, output=$out" >&2
        return 1
    fi
}

run_timed "1 thread" env RAYON_NUM_THREADS=1 "$BIN" "$G" "$H" "$P"
run_timed "tutti i thread" "$BIN" "$G" "$H" "$P"

echo "----------------------------------------------------------------------"
echo "OK: entrambe le esecuzioni hanno recuperato x = $X."