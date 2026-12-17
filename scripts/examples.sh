#!/usr/bin/env bash
#
# examples.sh — esempi pratici d'uso di bsgs e fibonacci con verifica output.
#
# Compila i binari in release se mancanti, poi esegue una serie di esempi e
# controlla che ogni risultato corrisponda a quello atteso.
#
# Uso: ./scripts/examples.sh
# Exit code: 0 se tutti gli esempi passano, 1 altrimenti.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)"
ROOT="$SCRIPT_DIR/.."
BIN="$ROOT/target/release/bsgs"
FIB="$ROOT/target/release/fibonacci"

if [[ ! -x "$BIN" || ! -x "$FIB" ]]; then
    echo "== compilo i binari (cargo build --release) =="
    (cd "$ROOT" && cargo build --release)
fi

pass=0
fail=0

# pow_mod base esp mod — aritmetica a 64 bit di bash, sicura per p <= ~3e9.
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

# check_bsgs <g> <h> <p> <expected_x|nessuna> [descrizione]
check_bsgs() {
    local g=$1 h=$2 p=$3 expected=$4 desc=${5:-}
    local out x
    out="$("$BIN" "$g" "$h" "$p")"
    if [[ "$out" =~ ^x\ =\ ([0-9]+) ]]; then
        x="${BASH_REMATCH[1]}"
    else
        x="nessuna"
    fi
    if [[ "$x" == "$expected" ]]; then
        printf '  OK    bsgs %s %s %s -> x = %s   %s\n' "$g" "$h" "$p" "$x" "$desc"
        pass=$(( pass + 1 ))
    else
        printf '  FAIL  bsgs %s %s %s -> atteso %s, ottenuto %s\n' \
            "$g" "$h" "$p" "$expected" "$x"
        fail=$(( fail + 1 ))
    fi
}

# check_bsgs_err <expected_exit> <substring> <descrizione> -- <args...>
check_bsgs_err() {
    local expected_code=$1 needle=$2 desc=$3
    shift 4 # rimuove anche il separatore "--"
    local out code
    if out="$("$BIN" "$@" 2>&1)"; then code=0; else code=$?; fi
    if [[ "$code" -eq "$expected_code" && "$out" == *"$needle"* ]]; then
        printf '  OK    bsgs %s -> exit %d, messaggio corretto   %s\n' "$*" "$code" "$desc"
        pass=$(( pass + 1 ))
    else
        printf '  FAIL  bsgs %s -> atteso exit %d con "%s", ottenuto exit %d: %s\n' \
            "$*" "$expected_code" "$needle" "$code" "$out"
        fail=$(( fail + 1 ))
    fi
}

# check_fib <n> <expected_value>
check_fib() {
    local n=$1 expected=$2
    local out got
    out="$("$FIB" "$n")"
    got="${out#fibonacci($n) = }"
    if [[ "$got" == "$expected" ]]; then
        printf '  OK    fibonacci(%s) = %s\n' "$n" "$got"
        pass=$(( pass + 1 ))
    else
        printf '  FAIL  fibonacci(%s) -> atteso %s, ottenuto %s\n' "$n" "$expected" "$got"
        fail=$(( fail + 1 ))
    fi
}

# check_fib_err <n> <expected_exit> <substring>
check_fib_err() {
    local n=$1 expected_code=$2 needle=$3
    local out code
    if out="$("$FIB" "$n" 2>&1)"; then code=0; else code=$?; fi
    if [[ "$code" -eq "$expected_code" && "$out" == *"$needle"* ]]; then
        printf '  OK    fibonacci(%s) -> exit %d, "%s"\n' "$n" "$code" "$out"
        pass=$(( pass + 1 ))
    else
        printf '  FAIL  fibonacci(%s) -> atteso exit %d con "%s", ottenuto exit %d: %s\n' \
            "$n" "$expected_code" "$needle" "$code" "$out"
        fail=$(( fail + 1 ))
    fi
}

echo "== 1. BSGS: esempi base =="
check_bsgs 2 8 13 3 "2^3 = 8 mod 13"
check_bsgs 2 3 13 4 "2^4 = 16 ≡ 3 mod 13"
check_bsgs 2 1 13 0 "g^0 = 1"
check_bsgs 12 12 13 1 "g non generatore: il minimo è 1 (non 3)"
check_bsgs 4 3 7 nessuna "3 non è nel sottogruppo generato da 4 mod 7"
check_bsgs 5 4 23 4 "5^4 = 625 ≡ 4 mod 23"

echo
echo "== 2. BSGS: logaritmo discreto con primo grande (p = 1e9+7) =="
P=1000000007
G=5
X=12345
H="$(pow_mod "$G" "$X" "$P")"
echo "  calcolato h = $G^$X mod $P = $H"
check_bsgs "$G" "$H" "$P" "$X" "recupera x = $X"

echo
echo "== 3. BSGS: gestione errori di input =="
check_bsgs_err 1 "uso:" "argomenti mancanti" -- 2 3
check_bsgs_err 2 "non è un numero" "argomento non numerico" -- due 3 13
check_bsgs_err 2 "non è primo" "modulo non primo" -- 2 3 15

echo
echo "== 4. Fibonacci: valori noti =="
check_fib 0 0
check_fib 1 1
check_fib 10 55
check_fib 50 12586269025
check_fib 100 354224848179261915075
check_fib 186 332825110087067562321196029789634457848

echo
echo "== 5. Fibonacci: errori =="
check_fib_err 187 3 "overflow u128"
check_fib_err abc 2 "non è un numero"

echo
echo "----------------------------------------------------------------------"
printf 'esempi passati: %d, falliti: %d\n' "$pass" "$fail"

if (( fail > 0 )); then
    exit 1
fi
echo "OK: tutti gli esempi sono coerenti."