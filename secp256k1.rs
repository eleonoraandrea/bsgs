//! Implementazione minimale e autonoma di secp256k1.
//!
//! Contiene:
//! - aritmetica nel campo F_p (p = 2^256 - 2^32 - 977) su 4 limb da 64 bit;
//! - interi a 256 bit (U256) per scalari e intervalli;
//! - aritmetica di curva in coordinate Jacobiane + addizione mista;
//! - parsing di chiavi pubbliche compresse (02/03) e non compresse (04);
//! - derivazione della chiave pubblica da una chiave privata.
//!
//! Nessuna dipendenza esterna: utile per test/ricerca didattica su ECDLP.

#![allow(clippy::needless_range_loop)]

use std::cmp::Ordering;

/// Modulo del campo: p = 2^256 - 2^32 - 977 (limb little-endian).
pub const P: [u64; 4] = [
    0xffff_fffe_ffff_fc2f,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// Ordine del gruppo di secp256k1 (limb little-endian).
pub const N: [u64; 4] = [
    0xbfd2_5e8c_d036_4141,
    0xbaae_dce6_af48_a03b,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
];

/// 2^256 - p = 2^32 + 977: usato per la riduzione pseudo-Mersenne.
const C: u64 = 0x1_0000_03d1;
const MASK64: u128 = 0xffff_ffff_ffff_ffff;

/// p - 2, esponente per l'inversione (teorema di Fermat).
const P_MINUS_2: [u64; 4] = [
    0xffff_fffe_ffff_fc2d,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// (p + 1) / 4, esponente per la radice quadrata (p ≡ 3 mod 4).
const SQRT_EXP: [u64; 4] = [
    0xffff_ffff_bfff_ff0c,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x3fff_ffff_ffff_ffff,
];

// Coordinate del generatore G.
const GX: [u64; 4] = [
    0x59f2_815b_16f8_1798,
    0x029b_fcdb_2dce_28d9,
    0x55a0_6295_ce87_0b07,
    0x79be_667e_f9dc_bbac,
];
const GY: [u64; 4] = [
    0x9c47_d08f_fb10_d4b8,
    0xfd17_b448_a685_5419,
    0x5da4_fbfc_0e11_08a8,
    0x483a_da77_26a3_c465,
];

/// Elemento del campo F_p, in forma canonica (`0 <= valore < p`), limb
/// little-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Fe(pub [u64; 4]);

impl Fe {
    pub const ZERO: Fe = Fe([0, 0, 0, 0]);
    pub const ONE: Fe = Fe([1, 0, 0, 0]);

    pub fn from_u64(v: u64) -> Fe {
        Fe([v, 0, 0, 0])
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn is_odd(&self) -> bool {
        self.0[0] & 1 == 1
    }

    pub fn add(&self, o: &Fe) -> Fe {
        let mut r = [0u64; 4];
        let mut carry: u128 = 0;
        for i in 0..4 {
            let s = self.0[i] as u128 + o.0[i] as u128 + carry;
            r[i] = s as u64;
            carry = s >> 64;
        }
        if carry != 0 {
            // 2^256 ≡ C (mod p)
            let mut c: u128 = C as u128;
            for i in 0..4 {
                let s = r[i] as u128 + c;
                r[i] = s as u64;
                c = s >> 64;
            }
            debug_assert_eq!(c, 0);
        }
        if ge_p(&r) {
            r = sub_p(&r);
        }
        Fe(r)
    }

    pub fn sub(&self, o: &Fe) -> Fe {
        let mut r = [0u64; 4];
        let mut borrow: u64 = 0;
        for i in 0..4 {
            let (d, b1) = self.0[i].overflowing_sub(o.0[i]);
            let (d2, b2) = d.overflowing_sub(borrow);
            r[i] = d2;
            borrow = (b1 as u64) | (b2 as u64);
        }
        if borrow != 0 {
            // r + p (il riporto finale viene scartato: r + p >= 2^256)
            let mut carry: u128 = 0;
            for i in 0..4 {
                let s = r[i] as u128 + P[i] as u128 + carry;
                r[i] = s as u64;
                carry = s >> 64;
            }
            debug_assert_eq!(carry, 1);
        }
        Fe(r)
    }

    pub fn neg(&self) -> Fe {
        Fe::ZERO.sub(self)
    }

    pub fn double(&self) -> Fe {
        self.add(self)
    }

    pub fn mul(&self, o: &Fe) -> Fe {
        let a = &self.0;
        let b = &o.0;
        // Prodotto 512 bit in t[0..8] (little-endian).
        let mut t = [0u64; 8];
        for i in 0..4 {
            let mut carry: u128 = 0;
            for j in 0..4 {
                let prod = (a[i] as u128) * (b[j] as u128) + (t[i + j] as u128) + carry;
                t[i + j] = prod as u64;
                carry = prod >> 64;
            }
            t[i + 4] = carry as u64;
        }

        // Prima piega: t_lo + t_hi * C (t_hi < 2^256, C < 2^33).
        let mut tmp = [0u64; 5];
        let mut carry: u128 = 0;
        for i in 0..4 {
            let prod = (t[4 + i] as u128) * (C as u128) + carry;
            tmp[i] = prod as u64;
            carry = prod >> 64;
        }
        tmp[4] = carry as u64;
        let mut carry: u128 = 0;
        for i in 0..4 {
            let s = tmp[i] as u128 + t[i] as u128 + carry;
            tmp[i] = s as u64;
            carry = s >> 64;
        }
        tmp[4] += carry as u64;

        // Seconda piega: tmp[0..4] + tmp[4] * C.
        let mut res = [tmp[0], tmp[1], tmp[2], tmp[3]];
        let mut add: u128 = (tmp[4] as u128) * (C as u128);
        let mut carry: u128 = 0;
        for i in 0..4 {
            let s = res[i] as u128 + (add & MASK64) + carry;
            res[i] = s as u64;
            carry = s >> 64;
            add >>= 64;
        }
        // `carry` è 0 o 1: se 1, si è superato 2^256, quindi si aggiunge C.
        for _ in 0..2 {
            if carry == 0 {
                break;
            }
            let mut add: u128 = C as u128;
            let mut c2: u128 = 0;
            for i in 0..4 {
                let s = res[i] as u128 + (add & MASK64) + c2;
                res[i] = s as u64;
                c2 = s >> 64;
                add >>= 64;
            }
            carry = c2;
        }
        debug_assert_eq!(carry, 0);

        if ge_p(&res) {
            res = sub_p(&res);
        }
        Fe(res)
    }

    pub fn square(&self) -> Fe {
        self.mul(self)
    }

    pub fn pow(&self, exp: &[u64; 4]) -> Fe {
        let mut result = Fe::ONE;
        let mut base = *self;
        for i in 0..4 {
            for bit in 0..64 {
                if (exp[i] >> bit) & 1 == 1 {
                    result = result.mul(&base);
                }
                base = base.square();
            }
        }
        result
    }

    pub fn inv(&self) -> Fe {
        self.pow(&P_MINUS_2)
    }

    /// Parsing da 32 byte big-endian, con riduzione mod p (input arbitrario).
    #[allow(dead_code)]
    pub fn from_be_bytes(bytes: &[u8; 32]) -> Fe {
        let mut l = be_bytes_to_limbs(bytes);
        if ge_p(&l) {
            l = sub_p(&l);
        }
        Fe(l)
    }

    /// Parsing da 32 byte big-endian; None se l'input è >= p.
    pub fn from_be_bytes_checked(bytes: &[u8; 32]) -> Option<Fe> {
        let l = be_bytes_to_limbs(bytes);
        if ge_p(&l) {
            None
        } else {
            Some(Fe(l))
        }
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let start = 24 - i * 8;
            out[start..start + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }
}

fn be_bytes_to_limbs(bytes: &[u8; 32]) -> [u64; 4] {
    let mut l = [0u64; 4];
    for (idx, &b) in bytes.iter().rev().enumerate() {
        l[idx / 8] |= (b as u64) << ((idx % 8) * 8);
    }
    l
}

fn ge_p(a: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != P[i] {
            return a[i] > P[i];
        }
    }
    true
}

fn sub_p(a: &[u64; 4]) -> [u64; 4] {
    let mut r = [0u64; 4];
    let mut borrow: u64 = 0;
    for i in 0..4 {
        let (d, b1) = a[i].overflowing_sub(P[i]);
        let (d2, b2) = d.overflowing_sub(borrow);
        r[i] = d2;
        borrow = (b1 as u64) | (b2 as u64);
    }
    debug_assert_eq!(borrow, 0);
    r
}

// ---------------------------------------------------------------------------
// U256: interi a 256 bit (little-endian) per scalari, chiavi private, range.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0, 0, 0, 0]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);

    #[allow(dead_code)]
    pub fn from_u64(v: u64) -> U256 {
        U256([v, 0, 0, 0])
    }

    pub fn from_u128(v: u128) -> U256 {
        U256([v as u64, (v >> 64) as u64, 0, 0])
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn cmp_u(&self, o: &U256) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&o.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }

    pub fn add(&self, o: &U256) -> Option<U256> {
        let mut r = [0u64; 4];
        let mut carry: u128 = 0;
        for i in 0..4 {
            let s = self.0[i] as u128 + o.0[i] as u128 + carry;
            r[i] = s as u64;
            carry = s >> 64;
        }
        if carry != 0 {
            None
        } else {
            Some(U256(r))
        }
    }

    pub fn sub(&self, o: &U256) -> Option<U256> {
        let mut r = [0u64; 4];
        let mut borrow: u64 = 0;
        for i in 0..4 {
            let (d, b1) = self.0[i].overflowing_sub(o.0[i]);
            let (d2, b2) = d.overflowing_sub(borrow);
            r[i] = d2;
            borrow = (b1 as u64) | (b2 as u64);
        }
        if borrow != 0 {
            None
        } else {
            Some(U256(r))
        }
    }

    pub fn add_u64(&self, v: u64) -> Option<U256> {
        let mut r = self.0;
        let mut carry: u128 = v as u128;
        for limb in r.iter_mut() {
            let s = *limb as u128 + carry;
            *limb = s as u64;
            carry = s >> 64;
        }
        if carry != 0 {
            None
        } else {
            Some(U256(r))
        }
    }

    pub fn mul_u64(&self, m: u64) -> Option<U256> {
        let mut r = [0u64; 4];
        let mut carry: u128 = 0;
        for i in 0..4 {
            let p = self.0[i] as u128 * m as u128 + carry;
            r[i] = p as u64;
            carry = p >> 64;
        }
        if carry != 0 {
            None
        } else {
            Some(U256(r))
        }
    }

    pub fn to_u128(self) -> Option<u128> {
        if self.0[2] == 0 && self.0[3] == 0 {
            Some((self.0[0] as u128) | ((self.0[1] as u128) << 64))
        } else {
            None
        }
    }

    /// Prodotto esatto di due `u128` in un `U256` (il risultato entra sempre
    /// in 256 bit: (2^128 - 1)^2 < 2^256).
    pub fn mul_u128(a: u128, b: u128) -> U256 {
        let a0 = a as u64;
        let a1 = (a >> 64) as u64;
        let b0 = b as u64;
        let b1 = (b >> 64) as u64;
        let p00 = (a0 as u128) * (b0 as u128);
        let p01 = (a0 as u128) * (b1 as u128);
        let p10 = (a1 as u128) * (b0 as u128);
        let p11 = (a1 as u128) * (b1 as u128);
        let r0 = p00 as u64;
        let mid = (p00 >> 64) + (p01 & MASK64) + (p10 & MASK64);
        let r1 = mid as u64;
        let hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
        U256([r0, r1, hi as u64, (hi >> 64) as u64])
    }

    /// Parsing esadecimale (con o senza prefisso `0x`/`0X`).
    pub fn parse_hex(s: &str) -> Result<U256, String> {
        let s = s.trim();
        let hex = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s);
        if hex.is_empty() {
            return Err(format!("numero esadecimale vuoto: '{s}'"));
        }
        if hex.len() > 64 {
            return Err(format!("numero esadecimale troppo grande: '{s}'"));
        }
        let mut r = [0u64; 4];
        for (pos, ch) in hex.chars().rev().enumerate() {
            let nib = ch
                .to_digit(16)
                .ok_or_else(|| format!("carattere esadecimale non valido in '{s}'"))?;
            let limb = pos / 16;
            let shift = (pos % 16) * 4;
            r[limb] |= (nib as u64) << shift;
        }
        Ok(U256(r))
    }

    /// Parsing decimale (solo cifre `0`-`9`).
    pub fn parse_dec(s: &str) -> Result<U256, String> {
        let s = s.trim();
        if s.is_empty() {
            return Err("numero vuoto".to_string());
        }
        let mut acc = U256::ZERO;
        for ch in s.chars() {
            let d = ch
                .to_digit(10)
                .ok_or_else(|| format!("carattere non valido in '{s}'"))?;
            acc = acc
                .mul_u64(10)
                .ok_or_else(|| format!("numero troppo grande: '{s}'"))?;
            acc = acc
                .add_u64(d as u64)
                .ok_or_else(|| format!("numero troppo grande: '{s}'"))?;
        }
        Ok(acc)
    }

    /// Auto: `0x...` -> hex, altrimenti decimale.
    #[allow(dead_code)]
    pub fn parse(s: &str) -> Result<U256, String> {
        let s = s.trim();
        if s.starts_with("0x") || s.starts_with("0X") {
            U256::parse_hex(s)
        } else {
            U256::parse_dec(s)
        }
    }

    /// 64 caratteri esadecimali minuscoli (senza prefisso).
    pub fn to_hex(self) -> String {
        format!(
            "{:016x}{:016x}{:016x}{:016x}",
            self.0[3], self.0[2], self.0[1], self.0[0]
        )
    }

    pub fn to_hex0x(self) -> String {
        format!("0x{}", self.to_hex())
    }

    pub fn to_decimal(self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut tmp = self.0;
        let mut digits = Vec::new();
        loop {
            let mut rem: u128 = 0;
            for i in (0..4).rev() {
                let cur = (rem << 64) | tmp[i] as u128;
                tmp[i] = (cur / 10) as u64;
                rem = cur % 10;
            }
            digits.push(b'0' + rem as u8);
            if tmp == [0, 0, 0, 0] {
                break;
            }
        }
        digits.reverse();
        String::from_utf8(digits).expect("cifre ASCII valide")
    }
}

// ---------------------------------------------------------------------------
// Aritmetica di curva secp256k1: y^2 = x^3 + 7
// ---------------------------------------------------------------------------

/// Punto affine sulla curva.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Affine {
    pub x: Fe,
    pub y: Fe,
}

impl Affine {
    pub fn neg(&self) -> Affine {
        Affine {
            x: self.x,
            y: self.y.neg(),
        }
    }

    pub fn to_compressed(self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = if self.y.is_odd() { 3 } else { 2 };
        out[1..].copy_from_slice(&self.x.to_be_bytes());
        out
    }

    pub fn to_uncompressed(self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = 4;
        out[1..33].copy_from_slice(&self.x.to_be_bytes());
        out[33..65].copy_from_slice(&self.y.to_be_bytes());
        out
    }
}

/// Punto in coordinate Jacobiane: x_affine = X/Z^2, y_affine = Y/Z^3.
/// L'infinito è rappresentato da Z = 0.
#[derive(Clone, Copy, Debug)]
pub struct Jac {
    pub x: Fe,
    pub y: Fe,
    pub z: Fe,
}

impl Jac {
    pub const INFINITY: Jac = Jac {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ZERO,
    };

    pub fn from_affine(a: Affine) -> Jac {
        Jac {
            x: a.x,
            y: a.y,
            z: Fe::ONE,
        }
    }

    pub fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }

    pub fn to_affine(self) -> Option<Affine> {
        if self.z.is_zero() {
            return None;
        }
        let zinv = self.z.inv();
        let zinv2 = zinv.square();
        let zinv3 = zinv2.mul(&zinv);
        Some(Affine {
            x: self.x.mul(&zinv2),
            y: self.y.mul(&zinv3),
        })
    }
}

/// Generatore G di secp256k1.
pub fn generator() -> Affine {
    Affine {
        x: Fe(GX),
        y: Fe(GY),
    }
}

/// Raddoppio in coordinate Jacobiane (a = 0).
pub fn dbl(p: Jac) -> Jac {
    if p.z.is_zero() || p.y.is_zero() {
        return Jac::INFINITY;
    }
    let a = p.x.square();
    let b = p.y.square();
    let c = b.square();
    let d = p.x.add(&b).square().sub(&a).sub(&c).double(); // 4*X*Y^2
    let e = a.double().add(&a); // 3*X^2
    let f = e.square();
    let x3 = f.sub(&d.double());
    let y3 = e.mul(&d.sub(&x3)).sub(&c.double().double().double());
    let z3 = p.y.mul(&p.z).double();
    Jac {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Addizione mista: Jacobiana `p` + affine `q`.
pub fn add_mixed(p: Jac, q: Affine) -> Jac {
    if p.z.is_zero() {
        return Jac::from_affine(q);
    }
    let z1z1 = p.z.square();
    let u2 = q.x.mul(&z1z1);
    let s2 = q.y.mul(&p.z).mul(&z1z1);
    let h = u2.sub(&p.x);
    let r = s2.sub(&p.y).double();
    if h.is_zero() {
        if r.is_zero() {
            return dbl(p);
        }
        return Jac::INFINITY;
    }
    let hh = h.square();
    let i = hh.double().double(); // 4*HH
    let j = h.mul(&i);
    let v = p.x.mul(&i);
    let x3 = r.square().sub(&j).sub(&v.double());
    let y3 = r.mul(&v.sub(&x3)).sub(&p.y.mul(&j).double());
    let z3 = p.z.add(&h).square().sub(&z1z1).sub(&hh);
    Jac {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Moltiplicazione scalare `k * p` con double-and-add (MSB-first).
pub fn scalar_mult(p: &Affine, k: &U256) -> Jac {
    let mut result = Jac::INFINITY;
    for limb in (0..4).rev() {
        for bit in (0..64).rev() {
            result = dbl(result);
            if (k.0[limb] >> bit) & 1 == 1 {
                result = add_mixed(result, *p);
            }
        }
    }
    result
}

/// Converte in affine un blocco di punti Jacobiani usando una sola inversione
/// (trucco di Montgomery). I punti all'infinito (Z = 0) vanno filtrati prima.
pub fn batch_to_affine<I: Copy>(points: &[(I, Jac)]) -> Vec<(I, Affine)> {
    let n = points.len();
    if n == 0 {
        return Vec::new();
    }
    let mut prefix = Vec::with_capacity(n);
    let mut acc = Fe::ONE;
    for (_, p) in points {
        debug_assert!(!p.z.is_zero(), "batch_to_affine: punto all'infinito");
        acc = acc.mul(&p.z);
        prefix.push(acc);
    }
    let mut inv_acc = acc.inv();
    let mut zs = vec![Fe::ZERO; n];
    for i in (0..n).rev() {
        let prev = if i == 0 { Fe::ONE } else { prefix[i - 1] };
        zs[i] = inv_acc.mul(&prev);
        inv_acc = inv_acc.mul(&points[i].1.z);
    }
    let mut out = Vec::with_capacity(n);
    for (idx, (key, p)) in points.iter().enumerate() {
        let zinv = zs[idx];
        let zinv2 = zinv.square();
        let zinv3 = zinv2.mul(&zinv);
        out.push((
            *key,
            Affine {
                x: p.x.mul(&zinv2),
                y: p.y.mul(&zinv3),
            },
        ));
    }
    out
}

/// Deriva la chiave pubblica `k * G` da una chiave privata `1 <= k < n`.
pub fn pubkey_from_scalar(k: &U256) -> Option<Affine> {
    let n = U256(N);
    if k.is_zero() || k.cmp_u(&n) != Ordering::Less {
        return None;
    }
    scalar_mult(&generator(), k).to_affine()
}

// ---------------------------------------------------------------------------
// Hex e parsing delle chiavi pubbliche
// ---------------------------------------------------------------------------

pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let h = s.trim();
    let h = h
        .strip_prefix("0x")
        .or_else(|| h.strip_prefix("0X"))
        .unwrap_or(h);
    if h.is_empty() {
        return Err("stringa esadecimale vuota".to_string());
    }
    if !h.len().is_multiple_of(2) {
        return Err("numero di cifre esadecimali dispari".to_string());
    }
    let mut out = Vec::with_capacity(h.len() / 2);
    let bytes = h.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("carattere esadecimale non valido: '{}'", b as char)),
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

/// Parsing di una chiave pubblica secp256k1 da hex:
/// - 33 byte, prefisso 02/03 (compressa);
/// - 65 byte, prefisso 04 (non compressa).
pub fn parse_pubkey(hex: &str) -> Result<Affine, String> {
    let bytes = decode_hex(hex)?;
    match bytes.len() {
        33 => {
            let prefix = bytes[0];
            if prefix != 2 && prefix != 3 {
                return Err(format!(
                    "prefisso compresso non valido: 0x{prefix:02x} (atteso 02 o 03)"
                ));
            }
            let mut xb = [0u8; 32];
            xb.copy_from_slice(&bytes[1..33]);
            let x = Fe::from_be_bytes_checked(&xb)
                .ok_or_else(|| "coordinata x fuori campo (x >= p)".to_string())?;
            let rhs = x.square().mul(&x).add(&Fe::from_u64(7));
            let mut y = rhs.pow(&SQRT_EXP);
            if y.square() != rhs {
                return Err("punto non valido: x non è ascissa di un punto sulla curva".to_string());
            }
            if y.is_odd() != (prefix == 3) {
                y = y.neg();
            }
            Ok(Affine { x, y })
        }
        65 => {
            if bytes[0] != 4 {
                return Err(format!(
                    "prefisso non compresso non valido: 0x{:02x} (atteso 04)",
                    bytes[0]
                ));
            }
            let mut xb = [0u8; 32];
            let mut yb = [0u8; 32];
            xb.copy_from_slice(&bytes[1..33]);
            yb.copy_from_slice(&bytes[33..65]);
            let x = Fe::from_be_bytes_checked(&xb)
                .ok_or_else(|| "coordinata x fuori campo (x >= p)".to_string())?;
            let y = Fe::from_be_bytes_checked(&yb)
                .ok_or_else(|| "coordinata y fuori campo (y >= p)".to_string())?;
            let lhs = y.square();
            let rhs = x.square().mul(&x).add(&Fe::from_u64(7));
            if lhs != rhs {
                return Err("punto non valido: non soddisfa y^2 = x^3 + 7".to_string());
            }
            Ok(Affine { x, y })
        }
        n => Err(format!(
            "lunghezza chiave pubblica non valida: {n} byte (attesi 33 o 65)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(hex: &str) -> U256 {
        U256::parse(hex).unwrap()
    }

    fn compressed_of(d: &str) -> String {
        encode_hex(&pubkey_from_scalar(&u(d)).unwrap().to_compressed())
    }

    #[test]
    fn field_basics() {
        // (-1)*(-1) = 1
        let neg_one = Fe::ZERO.sub(&Fe::ONE);
        assert_eq!(neg_one.mul(&neg_one), Fe::ONE);
        assert_eq!(neg_one.add(&Fe::ONE), Fe::ZERO);
        // inverso
        for v in [1u64, 2, 3, 7, 977, 123456789] {
            let a = Fe::from_u64(v);
            assert_eq!(a.mul(&a.inv()), Fe::ONE);
        }
        // add/sub
        let a = Fe::from_u64(5);
        let b = Fe::from_u64(7);
        assert_eq!(a.add(&b), Fe::from_u64(12));
        assert_eq!(a.sub(&b), Fe::ZERO.sub(&Fe::from_u64(2)));
        // round-trip bytes
        let x = Fe::from_u64(0x1234_5678_9abc_def0);
        let bytes = x.to_be_bytes();
        assert_eq!(Fe::from_be_bytes_checked(&bytes), Some(x));
    }

    #[test]
    fn scalar_parse_format_roundtrip() {
        let vals = [
            "0",
            "1",
            "123456789",
            "81985529216486895",
            "0x123456789abcdef",
            "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
        ];
        for s in vals {
            let v = U256::parse(s).unwrap();
            assert_eq!(U256::parse(&v.to_decimal()).unwrap(), v);
            assert_eq!(U256::parse(&v.to_hex0x()).unwrap(), v);
        }
        assert_eq!(U256::parse_hex("10").unwrap(), U256::from_u64(16));
        assert_eq!(U256::parse_hex("0x10").unwrap(), U256::from_u64(16));
        assert_eq!(U256::parse_dec("10").unwrap(), U256::from_u64(10));
        assert!(U256::parse_dec("ff").is_err());
        assert!(U256::parse_hex("zz").is_err());
        assert!(U256::parse("notanumber").is_err());
        assert!(U256::parse("0x").is_err());

        // to_u128 deve usare entrambi i limb bassi (bug: prima solo limb 0).
        for v in [
            0u128,
            1,
            u64::MAX as u128,
            1u128 << 64,
            (1u128 << 79) | 12345,
            u128::MAX,
        ] {
            assert_eq!(U256::from_u128(v).to_u128(), Some(v));
        }
        assert_eq!(
            U256::parse_hex("80000000000000000000").unwrap().to_u128(),
            Some(1u128 << 79)
        );
        // >= 2^128: non rappresentabile in u128.
        assert_eq!(
            U256::parse_hex("100000000000000000000000000000000")
                .unwrap()
                .to_u128(),
            None
        );

        // mul_u128 (prodotto esatto di due u128).
        assert_eq!(
            U256::mul_u128(0x1234_5678_9abc_def0u128, 0xfedc_ba98_7654_3210u128),
            U256::parse_hex("121fa00ad77d7422236d88fe5618cf00").unwrap()
        );
        assert_eq!(
            U256::mul_u128(1u128 << 127, 2),
            U256::parse_hex("100000000000000000000000000000000").unwrap()
        );
        assert_eq!(
            U256::mul_u128(u128::MAX, u128::MAX),
            U256::parse_hex("fffffffffffffffffffffffffffffffe00000000000000000000000000000001")
                .unwrap()
        );
    }

    #[test]
    fn known_pubkeys() {
        // Vettori noti generati con una implementazione indipendente.
        assert_eq!(
            compressed_of("1"),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        assert_eq!(
            compressed_of("2"),
            "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        );
        assert_eq!(
            compressed_of("3"),
            "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
        );
        assert_eq!(
            compressed_of("4"),
            "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
        );
        assert_eq!(
            compressed_of("12345"),
            "03f01d6b9018ab421dd410404cb869072065522bf85734008f105cf385a023a80f"
        );
        assert_eq!(
            compressed_of("0x123456789abcdef"),
            "031a1fd15fce078234aa292fc024178056bf006433c9b4bd208f59eb4c9efec95b"
        );
    }

    #[test]
    fn order_and_negation() {
        let g = generator();
        let n = U256(N);
        // n*G = infinito
        assert!(scalar_mult(&g, &n).is_infinity());
        // (n-1)*G = -G
        let n_minus_1 = n.sub(&U256::ONE).unwrap();
        let p = scalar_mult(&g, &n_minus_1).to_affine().unwrap();
        assert_eq!(p, g.neg());
        // 0*G = infinito
        assert!(scalar_mult(&g, &U256::ZERO).is_infinity());
    }

    #[test]
    fn parse_pubkeys() {
        let g = generator();
        let comp = encode_hex(&g.to_compressed());
        let uncomp = encode_hex(&g.to_uncompressed());
        assert_eq!(parse_pubkey(&comp).unwrap(), g);
        assert_eq!(parse_pubkey(&uncomp).unwrap(), g);
        // x che non ha radice: usare un valore arbitrario non garantito sulla curva
        assert!(parse_pubkey("02").is_err());
        assert!(parse_pubkey("04").is_err());
    }

    #[test]
    fn batch_inversion_consistency() {
        // Verifica la conversione batch in affine usata da ecbsgs.
        let g = generator();
        let mut jacs = Vec::new();
        let mut cur = Jac::from_affine(g);
        for j in 1..=10u64 {
            jacs.push((j as u128, cur));
            cur = add_mixed(cur, g);
        }
        for (j, aff) in batch_to_affine(&jacs) {
            let direct = scalar_mult(&g, &U256::from_u64(j as u64))
                .to_affine()
                .unwrap();
            assert_eq!(aff, direct);
        }
    }
}
