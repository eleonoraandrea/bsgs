#!/usr/bin/env bash
#
# ecbsgs_verify.sh — verifica randomizzata di ecbsgs contro un riferimento
# indipendente scritto in Python (stessa curva, implementazione diversa).
#
# Genera chiavi private casuali di varie dimensioni, ne calcola la pubkey in
# Python, poi chiede a ecbsgs di risolvere l'ECDLP su intervalli:
#   - stile puzzle: [2^(b-1), 2^b - 1]
#   - offset casuale attorno alla chiave
#   - intervalli disgiunti (atteso: nessuna soluzione)
# Ogni caso viene eseguito con più configurazioni di thread.
#
# Uso: ./scripts/ecbsgs_verify.sh
# Env: VERIFY_THREADS="1 2"   configurazioni di RAYON_NUM_THREADS da testare
# Richiede: python3, cargo (per il build se manca il binario)

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)"
ROOT="$SCRIPT_DIR/.."
BIN="$ROOT/target/release/ecbsgs"
THREADS_LIST="${VERIFY_THREADS:-1 2}"

if ! command -v python3 >/dev/null 2>&1; then
    echo "errore: serve python3 per il riferimento indipendente" >&2
    exit 1
fi

if [[ ! -x "$BIN" ]]; then
    echo "== compilo i binari (cargo build --release) =="
    (cd "$ROOT" && cargo build --release)
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

echo "genero i casi di test con il riferimento Python indipendente..."
python3 - > "$tmp" <<'PY'
import random

p = 2**256 - 2**32 - 977
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (Gx, Gy)


def inv(a):
    return pow(a, p - 2, p)


def add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if P == Q:
        lam = (3 * x1 * x1) * inv(2 * y1) % p
    else:
        lam = (y2 - y1) * inv(x2 - x1) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def mul(k, P):
    R = None
    while k:
        if k & 1:
            R = add(R, P)
        P = add(P, P)
        k >>= 1
    return R


def compressed(x):
    q = mul(x, G)
    prefix = "02" if q[1] % 2 == 0 else "03"
    return prefix + "%064x" % q[0]


random.seed(20261217)
cases = []

# 1) intervallo stile Bitcoin puzzle [2^(b-1), 2^b - 1]
for bits in [8, 12, 16, 20, 24, 28, 32, 36, 40]:
    x = random.randrange(1 << (bits - 1), 1 << bits)
    cases.append((x, 1 << (bits - 1), (1 << bits) - 1, x))

# 2) intervallo stretto attorno alla chiave, spostato a caso
for bits in [10, 14, 18, 22, 26, 30]:
    x = random.randrange(1 << (bits - 1), 1 << bits)
    width = 1 << random.randrange(4, 16)
    L = x - random.randrange(0, width // 2 + 1)
    if L < 1:
        L = 1
    U = L + width - 1
    if x < L:
        L = x
    if x > U:
        U = x
    cases.append((x, L, U, x))

# 3) intervallo disgiunto dalla chiave: atteso "none"
for bits in [12, 18, 24]:
    x = random.randrange(1 << (bits - 1), 1 << bits)
    L = 1 << bits  # x < 2^bits <= L
    U = L + (1 << 12) - 1
    cases.append((x, L, U, None))

for x, L, U, expected in cases:
    exp = "none" if expected is None else str(expected)
    print(compressed(x), L, U, exp)
PY

n_cases="$(wc -l < "$tmp")"
echo "casi generati: $n_cases, thread configs: [$THREADS_LIST]"
echo "----------------------------------------------------------------------"

total=0
fail=0

while read -r PUB L U EXPECTED; do
    for T in $THREADS_LIST; do
        if out="$(RAYON_NUM_THREADS="$T" "$BIN" "$PUB" "$L" "$U" 2>&1)"; then
            rc=0
        else
            rc=$?
        fi

        if [[ "$out" =~ x\ =\ ([0-9]+) ]]; then
            got="${BASH_REMATCH[1]}"
        elif [[ "$out" == *"nessuna soluzione nell'intervallo"* ]]; then
            got="none"
        else
            got="ERR(rc=$rc): $out"
        fi

        total=$(( total + 1 ))
        if [[ "$got" != "$EXPECTED" ]]; then
            fail=$(( fail + 1 ))
            printf 'FAIL  threads=%s L=%s U=%s atteso=%s ottenuto=%s\n' \
                "$T" "$L" "$U" "$EXPECTED" "$got"
        fi
    done
done < "$tmp"

echo "----------------------------------------------------------------------"
printf 'esecuzioni: %d, discrepanze: %d\n' "$total" "$fail"

if (( fail > 0 )); then
    exit 1
fi
echo "OK: ecbsgs coincide con il riferimento Python su tutti i casi."