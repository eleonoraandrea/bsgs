#!/usr/bin/env bash
#
# ecbsgs_examples.sh — esempi d'uso di ecbsgs su chiave pubblica secp256k1
# (Bitcoin) + intervallo, con verifica degli output.
#
# Uso: ./scripts/ecbsgs_examples.sh
# Exit code: 0 se tutti gli esempi passano, 1 altrimenti.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)"
ROOT="$SCRIPT_DIR/.."
BIN="$ROOT/target/release/ecbsgs"

if [[ ! -x "$BIN" ]]; then
    echo "== compilo i binari (cargo build --release) =="
    (cd "$ROOT" && cargo build --release)
fi

pass=0
fail=0

# Vettori noti (generati con un'implementazione indipendente).
G_COMP="0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
G_UNCOMP="0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
D12345_COMP="03f01d6b9018ab421dd410404cb869072065522bf85734008f105cf385a023a80f"
D12345_UNCOMP="04f01d6b9018ab421dd410404cb869072065522bf85734008f105cf385a023a80f0eba29d0f0c5408ed681984dc525982abefccd9f7ff01dd26da4999cf3f6a295"
ORDER_HEX="0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"

derive_field() {
    # derive_field <priv> <campo>
    local priv=$1 field=$2
    "$BIN" --derive "$priv" | awk -F' = ' -v f="$field" '$1 == f { print $2 }'
}

# check_derive <priv> <expected_comp> <desc>
check_derive() {
    local priv=$1 expected=$2 desc=${3:-}
    local got
    got="$(derive_field "$priv" pubkey_compressed)"
    if [[ "$got" == "$expected" ]]; then
        printf '  OK    derive(%s) -> %s   %s\n' "$priv" "$got" "$desc"
        pass=$(( pass + 1 ))
    else
        printf '  FAIL  derive(%s) -> atteso %s, ottenuto %s\n' "$priv" "$expected" "$got"
        fail=$(( fail + 1 ))
    fi
}

# check_solve <pubkey> <L> <U> <expected_x|nessuna> <desc>
check_solve() {
    local pub=$1 l=$2 u=$3 expected=$4 desc=${5:-}
    local out got
    out="$("$BIN" "$pub" "$l" "$u" 2>&1)"
    if [[ "$out" =~ x\ =\ ([0-9]+) ]]; then
        got="${BASH_REMATCH[1]}"
    elif [[ "$out" == *"nessuna soluzione nell'intervallo"* ]]; then
        got="nessuna"
    else
        got="ERRORE: $out"
    fi
    if [[ "$got" == "$expected" ]]; then
        printf '  OK    solve [%s, %s] -> x = %s   %s\n' "$l" "$u" "$got" "$desc"
        pass=$(( pass + 1 ))
    else
        printf '  FAIL  solve [%s, %s] -> atteso %s, ottenuto %s\n' \
            "$l" "$u" "$expected" "$got"
        fail=$(( fail + 1 ))
    fi
}

# check_solve_threads <threads> <pubkey> <L> <U> <expected> <desc>
check_solve_threads() {
    local threads=$1 pub=$2 l=$3 u=$4 expected=$5 desc=${6:-}
    local out got
    out="$(RAYON_NUM_THREADS="$threads" "$BIN" "$pub" "$l" "$u" 2>&1)"
    if [[ "$out" =~ x\ =\ ([0-9]+) ]]; then
        got="${BASH_REMATCH[1]}"
    else
        got="ERRORE: $out"
    fi
    if [[ "$got" == "$expected" ]]; then
        printf '  OK    threads=%-2s solve [%s, %s] -> x = %s   %s\n' \
            "$threads" "$l" "$u" "$got" "$desc"
        pass=$(( pass + 1 ))
    else
        printf '  FAIL  threads=%s solve -> atteso %s, ottenuto %s\n' \
            "$threads" "$expected" "$got"
        fail=$(( fail + 1 ))
    fi
}

# check_err <expected_rc> <needle> <desc> -- <args...>
check_err() {
    local expected_rc=$1 needle=$2 desc=$3
    shift 4
    local out rc
    if out="$("$BIN" "$@" 2>&1)"; then rc=0; else rc=$?; fi
    if [[ "$rc" -eq "$expected_rc" && "$out" == *"$needle"* ]]; then
        printf '  OK    ecbsgs %s -> exit %d, "%s"   %s\n' "$*" "$rc" "$needle" "$desc"
        pass=$(( pass + 1 ))
    else
        printf '  FAIL  ecbsgs %s -> atteso exit %d con "%s", ottenuto exit %d: %s\n' \
            "$*" "$expected_rc" "$needle" "$rc" "$out"
        fail=$(( fail + 1 ))
    fi
}

# check_solve_opt <desc> <expected_x|nessuna> <pubkey> <L> <U> [flag...]
check_solve_opt() {
    local desc=$1 expected=$2 pub=$3 l=$4 u=$5
    shift 5
    local out got
    out="$("$BIN" "$@" "$pub" "$l" "$u" 2>&1)"
    if [[ "$out" =~ x\ =\ ([0-9]+) ]]; then
        got="${BASH_REMATCH[1]}"
    elif [[ "$out" == *"nessuna soluzione nell'intervallo"* ]]; then
        got="nessuna"
    else
        got="ERRORE: $out"
    fi
    if [[ "$got" == "$expected" ]]; then
        printf '  OK    solve [%s, %s] -> x = %s   %s\n' "$l" "$u" "$got" "$desc"
        pass=$(( pass + 1 ))
    else
        printf '  FAIL  solve [%s, %s] -> atteso %s, ottenuto %s\n' \
            "$l" "$u" "$expected" "$got"
        fail=$(( fail + 1 ))
    fi
}

echo "== 1. Derivazione chiave pubblica (vettori noti) =="
check_derive 1 "$G_COMP" "1*G = generatore"
check_derive 12345 "$D12345_COMP" "vettore noto"
check_derive "0x123456789abcdef" \
    "031a1fd15fce078234aa292fc024178056bf006433c9b4bd208f59eb4c9efec95b" \
    "chiave hex"

echo
echo "== 2. Intervallo con generatore noto =="
check_solve "$G_COMP" 1 1000 1 "x = 1 dentro [1, 1000]"
check_solve "$G_UNCOMP" 1 1000 1 "stessa pubkey non compressa"
check_solve "$G_COMP" 2 1000 nessuna "x = 1 fuori da [2, 1000]"

echo
echo "== 3. Intervallo stile puzzle: x = 123456789 in [2^26, 2^27 - 1] =="
# 2^26 = 67108864, 2^27 - 1 = 134217727
PUB_PUZZLE="$(derive_field 123456789 pubkey_compressed)"
echo "  pubkey = $PUB_PUZZLE"
check_solve "$PUB_PUZZLE" 67108864 134217727 123456789 "intervallo [2^26, 2^27-1]"

echo
echo "== 4. Intervallo piccolo con vettore noto =="
# 12345 in [8192, 16383] = [2^13, 2^14 - 1]
check_solve "$D12345_COMP" 8192 16383 12345 "compressed"
check_solve "$D12345_UNCOMP" 8192 16383 12345 "uncompressed"

echo
echo "== 5. Estremi dell'intervallo =="
PUB_50M="$(derive_field 50000000 pubkey_compressed)"
check_solve "$PUB_50M" 50000000 60000000 50000000 "x = L"
check_solve "$PUB_50M" 40000000 50000000 50000000 "x = U"
check_solve "$PUB_50M" 50000000 50000000 50000000 "intervallo singolo [x, x]"

echo
echo "== 6. Estremi in esadecimale =="
PUB_HEX="$(derive_field 0x123456789abcdef pubkey_compressed)"
check_solve "$PUB_HEX" "0x123456780000000" "0x123456790000000" 81985529216486895 \
    "range in hex"

echo
echo "== 6b. Hex senza prefisso 0x =="
PUB_BARE="$(derive_field 0x8000000001 pubkey_compressed)"
# 0x8000000000 .. 0xffffffffff = [2^39, 2^40 - 1] (stile puzzle n = 40)
check_solve "$PUB_BARE" 8000000000 ffffffffff "$((0x8000000001))" \
    "L e U in hex nudo (come da richiesta)"
PUB_ABCDEF="$(derive_field 0xabcdef12 pubkey_compressed)"
check_solve "$PUB_ABCDEF" abc00000 abffffff "$((0xabcdef12))" \
    "hex nudo con lettere"
# --hex forza l'hex anche se entrambi gli estremi sono solo cifre
check_solve_opt "--hex con estremi solo-cifre" "$((0x8000000001))" \
    "$PUB_BARE" 8000000000 9000000000 --hex

echo
echo "== 6c. Chiavi/estremi a 160 bit e intervalli enormi =="
# x = 2^159 + 12345, pubkey verificata con un riferimento Python indipendente
check_derive "0x8000000000000000000000000000000000003039" \
    "02c45d73fb009fb2902bd0f590e79abf67a3dd814ca61dd7897811f821c4c297c3" \
    "chiave a 160 bit"
PUB_160="$(derive_field 0x8000000000000000000000000000000000003039 pubkey_compressed)"
# intervallo stretto attorno a x: N = 100001, funziona anche a 160 bit
check_solve "$PUB_160" \
    8000000000000000000000000000000000000000 \
    80000000000000000000000000000000000186a0 \
    730750818665451459101842416358141509827966283833 \
    "chiave a 160 bit, intervallo stretto"
# intervalli enormi: niente errore "N < 2^128", ma stima memoria e rifiuto chiaro
check_err 2 "TB" "range 2^79 (~60 TB di RAM)" -- "$G_COMP" \
    80000000000000000000 ffffffffffffffffffff
check_err 2 "YB" "range 2^159 (~60 YB di RAM)" -- "$G_COMP" \
    8000000000000000000000000000000000000000 \
    ffffffffffffffffffffffffffffffffffffffff

echo
echo "== 6d. Statistiche di velocità in tempo reale =="
# intervallo 2^44 (~0,6 s) con aggiornamento ogni 100 ms: devono comparire
# righe [stats] con fase, velocità, ETA, più il risultato finale corretto.
STATS_OUT="$(ECBSGS_STATS_MS=100 "$BIN" "$PUB_HEX" 81976733123464687 81994325309509102 2>&1)"
if [[ "$STATS_OUT" == *"[stats] baby"* && "$STATS_OUT" == *"pt/s"* \
    && "$STATS_OUT" == *"ETA"* && "$STATS_OUT" == *"x = 81985529216486895"* ]]; then
    echo "  OK    aggiornamenti in tempo reale (baby, velocità, ETA) + risultato"
    pass=$(( pass + 1 ))
else
    echo "  FAIL  statistiche in tempo reale mancanti o errate"
    printf '%s\n' "$STATS_OUT" | sed 's/^/        /'
    fail=$(( fail + 1 ))
fi
# ECBSGS_STATS_MS=0 disattiva le statistiche
STATS_OFF="$(ECBSGS_STATS_MS=0 "$BIN" "$PUB_HEX" 81976733123464687 81994325309509102 2>&1)"
if [[ "$STATS_OFF" != *"[stats]"* && "$STATS_OFF" == *"x = 81985529216486895"* ]]; then
    echo "  OK    ECBSGS_STATS_MS=0 disattiva le statistiche"
    pass=$(( pass + 1 ))
else
    echo "  FAIL  ECBSGS_STATS_MS=0 non ha disattivato le statistiche"
    fail=$(( fail + 1 ))
fi

echo
echo "== 7. Determinismo su più thread =="
for t in 1 2 3; do
    check_solve_threads "$t" "$PUB_PUZZLE" 67108864 134217727 123456789 \
        "stesso risultato"
done

echo
echo "== 8. Gestione errori =="
check_err 1 "uso:" "argomenti mancanti" --
check_err 2 "chiave pubblica non valida" "pubkey malformata" -- 02deadbeef 1 10
check_err 2 "chiave privata non valida" "privkey 0" -- --derive 0
check_err 2 "chiave privata non valida" "privkey = n" -- --derive "$ORDER_HEX"
check_err 2 "L deve essere >= 1" "L = 0" -- "$G_COMP" 0 10
check_err 2 "intervallo vuoto" "L > U" -- "$G_COMP" 20 10
check_err 2 "U deve essere < n" "U >= ordine" -- "$G_COMP" 1 "$ORDER_HEX"
check_err 2 "carattere non valido" "hex nudo rifiutato con --dec" -- --dec "$G_COMP" 1 ffff

echo
echo "----------------------------------------------------------------------"
printf 'esempi passati: %d, falliti: %d\n' "$pass" "$fail"

if (( fail > 0 )); then
    exit 1
fi
echo "OK: tutti gli esempi ecbsgs sono coerenti."
