# BSGS — Discrete Logarithm Solver

[![CI](https://github.com/eleonoraandrea/bsgs/actions/workflows/ci.yml/badge.svg)](https://github.com/eleonoraandrea/bsgs/actions/workflows/ci.yml)

A small, dependency-light Rust toolkit for **Baby-Step Giant-Step (BSGS)** discrete
logarithms. It ships two solvers and two tiny utilities:

| Binary | What it does |
|--------|--------------|
| `bsgs` | Solves the discrete logarithm `g^x ≡ h (mod p)` in the multiplicative group of a prime field. Returns the smallest `x ≥ 0`. |
| `ecbsgs` | Solves the elliptic-curve discrete logarithm `x·G = Q` on **secp256k1** (Bitcoin curve) when `x` is known to lie in an interval `[L, U]`. Includes a self-contained secp256k1 implementation and a `--derive` helper. |
| `fibonacci` | Iterative `u128` Fibonacci with checked overflow (max representable `n = 186`). |
| `rayoncheck` | Small serial-vs-parallel `rayon` benchmark. |

The project is written in Rust (edition 2021) and only depends on `rayon` and
`dashmap`.

> **Language note:** this documentation and all repository explanations are in
> English. Inline source comments and runtime CLI messages are currently kept in
> Italian.

---

## Table of contents

- [Highlights](#highlights)
- [Repository layout](#repository-layout)
- [Build and test](#build-and-test)
- [`bsgs` — discrete log in prime fields](#bsgs--discrete-log-in-prime-fields)
- [`ecbsgs` — range ECDLP on secp256k1](#ecbsgs--range-ecdlp-on-secp256k1)
- [Real-time statistics](#real-time-statistics)
- [Performance and feasibility limits](#performance-and-feasibility-limits)
- [Scripts](#scripts)
- [Testing](#testing)
- [Implementation notes](#implementation-notes)
- [Safety and legal notice](#safety-and-legal-notice)

---

## Highlights

- **Parallel BSGS** using `rayon` work-stealing and `dashmap` for the shared
  baby-step hash table.
- **Pure-Rust secp256k1** module: 256-bit field arithmetic, Jacobian curve
  arithmetic, mixed addition, batch inversion, compressed/uncompressed public
  key parsing, and public key derivation. No external cryptography crates.
- **Memory-conscious**: 32-bit baby-step indices, bounded temporary buffers
  (`SUB_BATCH = 32768`), and an automatic memory guard derived from the
  available RAM (Linux `/proc/meminfo`, Windows `GlobalMemoryStatusEx`). On
  platforms where available RAM cannot be read, the guard says so on stderr and
  falls back to a conservative limit instead of assuming memory is plentiful.
- **Real-time progress statistics** on stderr: phase, percentage, points done,
  instantaneous and average speed, ETA, and resident memory.
- **Flexible numeric input**: decimal, `0x`-prefixed hex, or bare hex (with a
  consistent rule when at least one bare value contains `a-f`).
- **Thorough verification scripts** against independent brute force and an
  independent Python secp256k1 reference.
- **Clear feasibility feedback**: large ranges are accepted, analyzed, and
  rejected with an exact memory/time estimate instead of an arbitrary cutoff.

---

## Repository layout

```
LICENSE                     MIT license
Cargo.toml / Cargo.lock
bsgs.rs         modular discrete-log solver (prime fields)
ecbsgs.rs       secp256k1 range ECDLP solver + CLI
secp256k1.rs    self-contained secp256k1 implementation and tests
fibonacci.rs    checked u128 Fibonacci demo
rayoncheck.rs   rayon serial-vs-parallel micro-benchmark
scripts/        shell demos, verifiers and benchmarks
.github/        GitHub Actions CI (Linux, Windows, macOS)
README.md
.gitignore
```

---

## Build and test

Requirements: Rust toolchain (stable, tested with 1.95) and `cargo`.

```bash
cargo build --release
cargo test --release
```

The binaries are written to `target/release/`:

```
target/release/bsgs
target/release/ecbsgs
target/release/fibonacci
target/release/rayoncheck
```

---

## `bsgs` — discrete log in prime fields

Solves:

```
g^x ≡ h (mod p),  p prime,  x ≥ 0 minimal
```

### Usage

```bash
./target/release/bsgs <g> <h> <p>

# 2^3 ≡ 8 (mod 13)
./target/release/bsgs 2 8 13
# x = 3  (2^3 ≡ 8 mod 13)

# Minimal solution when g is not a generator: x = 1 (not 3)
./target/release/bsgs 12 12 13
# x = 1  (12^1 ≡ 12 mod 13)

# No solution in the subgroup
./target/release/bsgs 4 3 7
# nessuna soluzione
```

Exit codes: `1` wrong usage; `2` invalid argument or non-prime modulus.

### Algorithm

- `m = ceil(sqrt(p))`.
- **Baby steps** (parallel): build a hash table of `h·g^j mod p` for
  `j = 0 … m-1`. For each key the **maximum** `j` is kept, and duplicates are
  resolved atomically with `DashMap::entry`.
- **Giant steps** (parallel): iterate `g^(i·m) mod p` for `i = 0 … m+1`. A hit
  gives `x = i·m − j`; if `i·m < j`, it is reduced modulo `p−1` (Fermat).
  The minimum candidate is selected and verified with a final
  `g^x ≡ h (mod p)` check.
- **Primality test**: deterministic Miller-Rabin with the 12 prime bases
  `2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37`, deterministic for
  `n < 3.317 × 10^24`, preceded by division by those small primes.
- Complexity: `O(sqrt(p))` time and memory.
- Modular multiplication uses `u128` checked arithmetic, safe for moduli up to
  roughly `2^64`. Moduli above `2^64 - 1` are rejected at input validation,
  before any modular arithmetic runs.
- The baby-step table is sized before allocation and refused if it would not
  fit in the memory budget, since an oversized `DashMap` allocation aborts the
  process instead of panicking. Override with `BSGS_MAX_M`.

---

## `ecbsgs` — range ECDLP on secp256k1

Solves:

```
x·G = Q,   L ≤ x ≤ U
```

where `G` is the secp256k1 generator, `Q` is a public key, and `[L, U]` is the
known private-key interval. This is the typical setting of Bitcoin puzzle-style
challenges and of weak/structured keys whose search space is small enough.

### Usage

```bash
# Derive a public key from a private key (useful for tests)
./target/release/ecbsgs --derive 12345
# privkey = 12345
# privkey_hex = 0x...3039
# pubkey_compressed = 03f01d6b...a023a80f
# pubkey_uncompressed = 04f01d6b...cf3f6a295

# Solve x·G = Q for L ≤ x ≤ U
./target/release/ecbsgs <pubkey_hex> <L> <U>

# Example: generator G corresponds to x = 1
./target/release/ecbsgs \
  0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 1 1000
# x = 1
```

Public keys accepted:

- **compressed**: 33 bytes, prefix `02` or `03`;
- **uncompressed**: 65 bytes, prefix `04`.

#### Numeric formats (`L`, `U`, `--derive` private key)

- **decimal**, e.g. `8192`
- **hex with prefix**, e.g. `0x1ffff`
- **bare hex**, e.g. `ffffffffff`. Rule:
  - if at least one bare numeric argument contains a hex digit `a-f`, **all**
    bare numeric arguments are parsed as hex;
  - otherwise bare arguments are parsed as decimal;
  - an explicit `0x` prefix is always hex and does not force other bare
    arguments to hex.
- Flags `--hex` / `--dec` force the base for all arguments without `0x`.

Examples:

```bash
# Decimals
./target/release/ecbsgs <pubkey> 8192 16383

# Bare hex: both endpoints are hex because the second contains f
# [0x8000000000, 0xffffffffff] = [2^39, 2^40-1]
./target/release/ecbsgs <pubkey> 8000000000 ffffffffff

# --hex also accepts all-digit endpoints as hex
./target/release/ecbsgs --hex <pubkey> 8000000000 9000000000

# --dec rejects bare hex
./target/release/ecbsgs --dec <pubkey> 1 ffff
```

### Environment variables

| Variable | Meaning |
|----------|---------|
| `RAYON_NUM_THREADS` | Number of worker threads (default: all available cores). |
| `ECBSGS_MAX_M` | Hard limit on `m = ceil(sqrt(N))`. If unset, the limit is derived automatically from the available RAM (max 80%); if that cannot be read, a conservative fallback of `6 316 128` entries (~512 MB of table) applies and a warning is printed. |
| `ECBSGS_STATS_MS` | Progress update interval in milliseconds (default `1000`; `0` disables statistics). |

### Range-BSGS algorithm

Let `N = U − L + 1` and `m = ceil(sqrt(N))`.

1. Shift the target: `Q' = Q − L·G = y·G` with `y = x − L ∈ [0, N−1]`.
   If `Q'` is the point at infinity, then `x = L` immediately.
2. **Baby steps** (parallel): store `j·G` for `j = 1 … m−1` in a hash table
   keyed by the affine point (x-coordinate + y parity). Chunks are processed in
   `SUB_BATCH = 32768` sub-batches; each sub-batch is converted from Jacobian
   to affine coordinates with a single Montgomery batch inversion.
3. **Giant steps** (parallel): compute `Q' − i·m·G` for `i = 0 … floor((N−1)/m)`
   and look each point up in the table. A hit with `j` gives `y = i·m + j`.
   The point-at-infinity case (`j = 0`, not stored in the table) is handled
   separately.
4. Take the minimum candidate `y`, compute `x = L + y`, verify that `x ∈ [L, U]`
   and `x·G = Q` before printing the result.

If the target is outside the interval the program prints
`nessuna soluzione nell'intervallo` ("no solution in the interval").

### Input validation

- `1 ≤ L ≤ U < n` (secp256k1 group order);
- the public key must be a valid point on `y² = x³ + 7`.

### Examples

```bash
# Puzzle-style interval [2^26, 2^27 - 1] for private key 123456789
PUB=$(./target/release/ecbsgs --derive 123456789 \
  | awk -F' = ' '/pubkey_compressed/{print $2}')
./target/release/ecbsgs "$PUB" 67108864 134217727
# x = 123456789

# 160-bit key with a narrow interval: x = 2^159 + 12345
./target/release/ecbsgs \
  02c45d73fb009fb2902bd0f590e79abf67a3dd814ca61dd7897811f821c4c297c3 \
  8000000000000000000000000000000000000000 \
  80000000000000000000000000000000000186a0
# x = 730750818665451459101842416358141509827966283833
```

---

## Real-time statistics

During a run `ecbsgs` writes progress lines to **stderr** (stdout stays clean
and contains only the final `x = ...`). The interval is controlled by
`ECBSGS_STATS_MS` (default 1000 ms; `0` disables statistics).

Example (`ECBSGS_STATS_MS=250` on a `2^46`-wide interval):

```
# intervallo [...], N = 70368744177664, m = 8388608
# stima: memoria ~830.0 MB, tempo ~1.1 s (20 thread), RAM libera ~35.5 GB, limite m = 357231338
[stats] baby  32.8% | 2.75M/8.39M | tot  16.4% | 0.25s | vel 10.92M pt/s | media 10.92M pt/s | ETA 1.3 s | RSS 885.0 MB
[stats] baby  78.4% | 6.58M/8.39M | tot  39.2% | 0.50s | vel 15.30M pt/s | media 13.10M pt/s | ETA 778.5 ms | RSS 891.0 MB
[stats] giant  19.9% | 1.67M/8.39M | tot  60.0% | 0.75s | vel 13.91M pt/s | media 13.37M pt/s | ETA 502.5 ms | RSS 876.0 MB
[stats] giant  82.3% | 6.90M/8.39M | tot  91.1% | 1.00s | vel 20.87M pt/s | media 15.24M pt/s | ETA 97.6 ms | RSS 880.0 MB
[stats] fine: 16.78M punti in 1.1 s, media 14.99M pt/s, RSS 915.0 MB (20 thread)
x = 81985529216486895  (0x...0123456789abcdef)
```

Fields:

| Field | Meaning |
|-------|---------|
| `baby` / `giant` | Current phase (baby-step table build / giant-step search). |
| `32.8%` | Progress within the current phase. |
| `2.75M/8.39M` | Points processed / total points in the current phase. |
| `tot 16.4%` | Overall progress (baby + giant). |
| `0.25s` | Elapsed time. |
| `vel … pt/s` | Instantaneous speed over the last interval. |
| `media … pt/s` | Average speed since start. |
| `ETA …` | Estimated time remaining (based on average speed). |
| `RSS …` | Current resident set size of the process. |
| `[stats] fine: …` | Final summary: total points, elapsed time, average speed, RSS, threads. |

Statistics use atomic counters updated once per sub-batch, so they add
negligible overhead. A monitor thread is woken immediately when the search
finishes.

---

## Performance and feasibility limits

BSGS requires `O(sqrt(N))` memory **and** `O(sqrt(N))` time for an interval of
width `N = U − L + 1`. Memory estimates below are conservative
(`~85 bytes/entry + 150 MB fixed overhead`) and measured peak RSS includes
Rayon thread stacks and temporary buffers.

### Measured on 20 threads

| Interval width `N` | `m = ceil(sqrt(N))` | Peak RSS | Time |
|--------------------:|--------------------:|---------:|-----:|
| `2^32` | 65 536 | 23 MB | ~0.00 s |
| `2^36` | 262 144 | 79 MB | 0.03 s |
| `2^40` | 1 048 576 | 249 MB | 0.15 s |
| `2^44` | 4 194 304 | 555 MB | 0.63 s |
| `2^46` | 8 388 608 | 961 MB | 1.20 s |
| `2^49` | 23 726 567 | 1.77 GB | 3.36 s |
| `2^50` | 33 554 432 | ~2.4 GB (estimate) | ~5 s (estimate) |

### Puzzle-style intervals `[2^(n-1), 2^n − 1]`

| Puzzle `n` | `m` | RAM (estimate) | Time (estimate, 20 threads) |
|-----------:|----:|---------------:|----------------------------:|
| 40 | 7.4e5 | ~250 MB | ~0.1 s |
| 50 | 2.37e7 | ~1.8 GB | ~3 s (measured) |
| 57 | 2.68e8 | ~22 GB | ~35 s |
| 58 | 3.80e8 | ~30 GB | ~50 s (above auto limit on ~36 GB free) |
| 64 | 3.04e9 | ~240 GB | ~7 min |
| 80 | 7.77e11 | ~60 TB | ~1.2 days |
| 160 | 8.55e23 | ~60 YB | ~3.6e9 years |

### Why `2^159` of range cannot be computed

This is a mathematical/physical bound, not a software limitation. An interval of
width `N = 2^159` needs `m = ceil(sqrt(N)) ≈ 8.55 × 10^23` baby-step entries:
roughly **60 yottabytes of RAM** and about **3.6 billion years** of computation
on 20 threads. Pollard's kangaroo algorithm reduces memory to `O(1)` but still
needs `O(sqrt(N)) ≈ 2^79.5 ≈ 10^24` curve operations, which is equally
infeasible. Any range up to full 256-bit keys is parsed, validated, and
estimated accurately; ranges that exceed the available memory are refused with
a clear message and a memory/time estimate.

With ~36 GB free RAM, the automatic limit is about `m ≈ 3.6 × 10^8`, i.e.
`N ≈ 1.3 × 10^17 ≈ 2^57` (puzzles up to `n ≈ 57`). For larger spaces with
`O(1)` memory, a Pollard-kangaroo implementation would be the natural next step
(not included yet); for `n = 160` it is still infeasible.

---

## Scripts

All scripts live in `scripts/` and are executable. They build the release
binaries automatically if missing.

| Script | Purpose |
|--------|---------|
| `examples.sh` | Verified examples for `bsgs` and `fibonacci` (18 checks). |
| `verify.sh` | Compares `bsgs` against exhaustive brute force for all primes below `MAX_P` (default 1000). |
| `bench.sh` | Compares `bsgs` at 1 thread vs all threads on `p = 1e9 + 7`. |
| `ecbsgs_examples.sh` | Verified `ecbsgs` examples: known vectors, compressed/uncompressed keys, puzzle-style intervals, hex formats, 160-bit keys, huge-range estimates, real-time stats, error handling, thread determinism (33 checks). |
| `ecbsgs_verify.sh` | Randomized verification of `ecbsgs` against an independent Python secp256k1 reference; generates random keys/ranges and checks solutions and no-solution cases across thread settings (requires `python3`). |

Usage:

```bash
./scripts/examples.sh
./scripts/verify.sh 5 1000
./scripts/verify.sh 3 5000 4
./scripts/bench.sh
./scripts/ecbsgs_examples.sh
./scripts/ecbsgs_verify.sh
VERIFY_THREADS="1 2 4" ./scripts/ecbsgs_verify.sh
```

`verify.sh` arguments: `[cases_per_prime] [max_p] [threads]`.
`ecbsgs_verify.sh` respects `VERIFY_THREADS` (default `1 2`).

---

## Testing

- **Unit tests** (`cargo test --release`): 19 tests total — 4 for `bsgs`,
  13 for `ecbsgs`/`secp256k1` (field arithmetic, known public-key vectors,
  group order/negation, batch inversion, range-BSGS edge cases, 160-bit key,
  `ceil_sqrt` and radix detection), 2 for `fibonacci`.
- **Independent references**:
  - modular solver checked against exhaustive search (`scripts/verify.sh`);
  - secp256k1 public keys checked against known vectors and the Python
    reference (`scripts/ecbsgs_verify.sh`);
  - script `ecbsgs_examples.sh` also verifies 160-bit derivation against an
    independently computed compressed key.
- **Lint/format**: `cargo clippy --release --all-targets` produces 0 warnings;
  `cargo fmt --check` is clean.
- **Continuous integration**: [`.github/workflows/ci.yml`](.github/workflows/ci.yml)
  builds and runs the unit tests on Linux, Windows and macOS; on Linux it also
  runs formatting, clippy with warnings as errors, and all verification
  scripts.

Latest local results:

```
cargo test --release        -> 4 + 13 + 2 tests passed
scripts/examples.sh         -> 18 passed, 0 failed
scripts/verify.sh 5 1000    -> 840 cases, 0 discrepancies
scripts/ecbsgs_examples.sh  -> 33 passed, 0 failed
scripts/ecbsgs_verify.sh    -> 36 executions, 0 discrepancies
```

---

## Implementation notes

### `secp256k1.rs`

- Field `F_p` elements are `[u64; 4]` (little-endian) in canonical form.
  Addition, subtraction, multiplication (with pseudo-Mersenne reduction using
  `2^256 ≡ 2^32 + 977 mod p`), squaring, exponentiation, inversion
  (`a^(p−2)`), and square root (`a^((p+1)/4)`) are implemented.
- Curve operations use Jacobian coordinates with a mixed affine addition
  formula and standard doubling (`a = 0`). Scalar multiplication is MSB-first
  double-and-add.
- Batch-to-affine conversion uses one inversion per sub-batch (Montgomery's
  trick).
- Public keys are parsed from compressed (`02`/`03`) or uncompressed (`04`)
  hex; the curve equation and field bounds are validated.
- `U256` provides 256-bit scalars, parsing/formatting (decimal/hex), shifts,
  comparison, `u128` conversion, and exact `u128 × u128 → U256` products.

### Solver details

- Parallelism: `rayon`; the baby-step table is a `DashMap<PointKey, u32>` with
  shard count scaled to the thread count.
- `PointKey` is the x-coordinate plus the parity of y, so only the canonical
  affine representation is stored.
- Sub-batches keep temporary buffers bounded regardless of `m`.
- Memory/time estimates printed before the run use the same constants as the
  automatic limit.

---

## Safety and legal notice

This software is provided for **education, research, and public challenges**
such as the well-known Bitcoin puzzle, and for recovering keys that you own or
are explicitly authorized to test.

- Do **not** use it to attempt to recover private keys of third parties or to
  access funds you do not own.
- BSGS solves the ECDLP only when the **public key** is known. A Bitcoin
  address alone is a hash (`HASH160`); if the public key has never been revealed,
  this tool cannot target the address directly.
- The authors assume no responsibility for misuse. Check the laws of your
  jurisdiction before using cryptanalytic tools.

---

## License

MIT — see [LICENSE](LICENSE).
