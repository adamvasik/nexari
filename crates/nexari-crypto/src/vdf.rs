//! Zero-trusted-setup Wesolowski Verifiable Delay Function (`VDF`) over imaginary quadratic class groups.

use crate::CryptoError;
use nexari_primitives::codec::{Decode, Encode};
use nexari_primitives::{Hash256, Network};
use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};

/// Production class-group discriminant size in bits (`Mainnet` / `Testnet`).
pub const DEFAULT_VDF_DISCRIMINANT_BITS: usize = 512;

/// Fast class-group discriminant size in bits (`Regtest` / `Devnet`).
pub const TEST_VDF_DISCRIMINANT_BITS: usize = 256;

const MILLER_RABIN_BASES: [u64; 20] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
];

/// Wesolowski `VDF` output and compact proof bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VdfProofOutput {
    /// Canonical encoded class-group output form $y = g^{2^T}$.
    pub output: Vec<u8>,
    /// Canonical encoded Wesolowski proof form $\pi = g^{\lfloor 2^T / \ell \rfloor}$.
    pub proof: Vec<u8>,
}

/// Wesolowski Verifiable Delay Function verification interface (NIP-002).
pub trait VdfVerifier {
    /// Verifies that `output` and `proof` represent `iterations` sequential steps from `challenge`.
    fn verify_proof(
        &self,
        challenge: &Hash256,
        output: &[u8],
        proof: &[u8],
        iterations: u64,
    ) -> Result<(), CryptoError>;
}

/// Binary quadratic form $(a, b, c)$ of discriminant $\Delta = b^2 - 4ac < 0$.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassGroupForm {
    a: BigInt,
    b: BigInt,
    c: BigInt,
}

impl ClassGroupForm {
    /// Returns the reduced identity form $(1, 1, (1 - \Delta)/4)$ for $\Delta \equiv 1 \pmod 4$.
    pub fn identity(disc: &BigInt) -> Self {
        let one = BigInt::one();
        let c = (&one - disc) / BigInt::from(4);
        Self {
            a: one.clone(),
            b: one,
            c,
        }
    }

    /// Validates discriminant equality and Lagrange reduction invariants.
    pub fn is_valid(&self, disc: &BigInt) -> bool {
        if self.a <= BigInt::zero() || self.c <= BigInt::zero() {
            return false;
        }
        let check_disc = &self.b * &self.b - BigInt::from(4) * &self.a * &self.c;
        if &check_disc != disc {
            return false;
        }
        if self.b <= -(&self.a) || self.b > self.a {
            return false;
        }
        if self.a > self.c {
            return false;
        }
        if self.a == self.c && self.b < BigInt::zero() {
            return false;
        }
        true
    }

    /// Reduces `(a, b, c)` to its unique reduced representative in $\text{Cl}(\Delta)$.
    #[must_use]
    pub fn reduce(mut self, disc: &BigInt) -> Self {
        let four = BigInt::from(4);
        loop {
            let two_a = &self.a << 1;
            let mut r = self.b.mod_floor(&two_a);
            if r > self.a {
                r -= &two_a;
            }
            self.b = r;
            self.c = (&self.b * &self.b - disc) / (&four * &self.a);

            if self.a < self.c {
                break;
            }
            if self.a == self.c {
                if self.b < BigInt::zero() {
                    self.b = -self.b;
                }
                break;
            }
            std::mem::swap(&mut self.a, &mut self.c);
            self.b = -self.b;
        }
        self
    }

    /// Composes two forms in $\text{Cl}(\Delta)$ via Gauss/Cohen composition and reduces.
    #[must_use]
    pub fn compose(&self, other: &Self, disc: &BigInt) -> Self {
        let s = (&self.b + &other.b) >> 1;
        let n = (&self.b - &other.b) >> 1;

        let (d1, _, v1) = extended_gcd(&self.a, &other.a);
        let (d, u2, v2) = extended_gcd(&d1, &s);

        let a1_div_d = &self.a / &d;
        let a2_div_d = &other.a / &d;
        let a3 = &a1_div_d * &a2_div_d;

        let k_numer: BigInt = (&u2 * &v1 * &n) - (&v2 * &other.c);
        let k = k_numer.mod_floor(&a1_div_d);
        let b3 = &other.b + ((&a2_div_d << 1) * &k);
        let c3 = (&b3 * &b3 - disc) / (BigInt::from(4) * &a3);

        Self {
            a: a3,
            b: b3,
            c: c3,
        }
        .reduce(disc)
    }

    /// Computes $x^2 \in \text{Cl}(\Delta)$.
    #[must_use]
    pub fn square(&self, disc: &BigInt) -> Self {
        self.compose(self, disc)
    }

    /// Computes $x^{\text{exp}} \in \text{Cl}(\Delta)$ via square-and-multiply.
    #[must_use]
    pub fn pow(&self, exp: &BigUint, disc: &BigInt) -> Self {
        let mut res = Self::identity(disc);
        let mut base = self.clone();
        let bits = exp.bits();
        for bit_idx in 0..bits {
            if exp.bit(bit_idx) {
                res = res.compose(&base, disc);
            }
            if bit_idx + 1 < bits {
                base = base.square(disc);
            }
        }
        res
    }

    /// Serializes `(a, b)` canonically; `c` is uniquely determined by $\Delta = b^2 - 4ac$.
    pub fn encode_bytes(&self) -> Vec<u8> {
        let (_, a_bytes) = self.a.to_bytes_be();
        let (b_sign, b_bytes) = self.b.to_bytes_be();
        let sign_byte: u8 = match b_sign {
            Sign::Minus => 1,
            Sign::NoSign | Sign::Plus => 0,
        };
        let mut out = Vec::with_capacity(8 + a_bytes.len() + 1 + b_bytes.len());
        out.extend_from_slice(&a_bytes.encode_to_vec());
        out.push(sign_byte);
        out.extend_from_slice(&b_bytes.encode_to_vec());
        out
    }

    /// Decodes a form from bytes and validates discriminant & Lagrange reduction invariants.
    pub fn decode_bytes(bytes: &[u8], disc: &BigInt) -> Result<Self, CryptoError> {
        let mut cursor = std::io::Cursor::new(bytes);
        let a_bytes = Vec::<u8>::decode(&mut cursor).map_err(|_| CryptoError::InvalidVdfProof)?;
        let sign_byte = u8::decode(&mut cursor).map_err(|_| CryptoError::InvalidVdfProof)?;
        let b_bytes = Vec::<u8>::decode(&mut cursor).map_err(|_| CryptoError::InvalidVdfProof)?;
        let pos = usize::try_from(cursor.position()).unwrap_or(bytes.len());
        if pos != bytes.len() {
            return Err(CryptoError::InvalidVdfProof);
        }

        let a = BigInt::from_bytes_be(Sign::Plus, &a_bytes);
        let b_sign = match sign_byte {
            0 => Sign::Plus,
            1 => Sign::Minus,
            _ => return Err(CryptoError::InvalidVdfProof),
        };
        let b = BigInt::from_bytes_be(b_sign, &b_bytes);
        if a <= BigInt::zero() {
            return Err(CryptoError::InvalidVdfProof);
        }

        let four_a = BigInt::from(4) * &a;
        let numer = &b * &b - disc;
        let (c, rem) = numer.div_rem(&four_a);
        if !rem.is_zero() {
            return Err(CryptoError::InvalidVdfProof);
        }

        let form = Self { a, b, c };
        if !form.is_valid(disc) {
            return Err(CryptoError::InvalidVdfProof);
        }
        Ok(form)
    }
}

/// Wesolowski `VDF` prover and verifier over a deterministic negative prime discriminant $\Delta$.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassGroupVdf {
    discriminant: BigInt,
}

impl ClassGroupVdf {
    /// Creates a [`ClassGroupVdf`] from a deterministic seed and discriminant bit length.
    pub fn from_seed(seed: &[u8], bits: usize) -> Self {
        Self {
            discriminant: derive_discriminant(seed, bits),
        }
    }

    /// Returns the canonical [`ClassGroupVdf`] instance for `network`.
    pub fn for_network(network: Network) -> Self {
        let bits = match network {
            Network::Mainnet | Network::Testnet => DEFAULT_VDF_DISCRIMINANT_BITS,
            Network::Devnet | Network::Regtest => TEST_VDF_DISCRIMINANT_BITS,
        };
        let mut seed = b"nexari.vdf.discriminant.v1".to_vec();
        seed.extend_from_slice(network.to_string().as_bytes());
        Self::from_seed(&seed, bits)
    }

    /// Returns the underlying negative class-group discriminant $\Delta$.
    pub fn discriminant(&self) -> &BigInt {
        &self.discriminant
    }

    /// Evaluates $y = g^{2^T}$ and produces a compact Wesolowski proof $\pi$.
    pub fn prove(&self, challenge: &Hash256, iterations: u64) -> VdfProofOutput {
        let g = hash_to_form(&self.discriminant, challenge);
        let mut y = g.clone();
        for _ in 0..iterations {
            y = y.square(&self.discriminant);
        }

        let ell = wesolowski_challenge(&self.discriminant, &g, &y, iterations);
        let pi = wesolowski_eval_proof(&g, &self.discriminant, iterations, &ell);

        VdfProofOutput {
            output: y.encode_bytes(),
            proof: pi.encode_bytes(),
        }
    }
}

impl VdfVerifier for ClassGroupVdf {
    fn verify_proof(
        &self,
        challenge: &Hash256,
        output: &[u8],
        proof: &[u8],
        iterations: u64,
    ) -> Result<(), CryptoError> {
        let y = ClassGroupForm::decode_bytes(output, &self.discriminant)?;
        let pi = ClassGroupForm::decode_bytes(proof, &self.discriminant)?;
        let g = hash_to_form(&self.discriminant, challenge);

        let ell = wesolowski_challenge(&self.discriminant, &g, &y, iterations);
        let r = BigUint::from(2u8).modpow(&BigUint::from(iterations), &ell);

        let lhs = pi
            .pow(&ell, &self.discriminant)
            .compose(&g.pow(&r, &self.discriminant), &self.discriminant);

        if lhs == y {
            Ok(())
        } else {
            Err(CryptoError::InvalidVdfProof)
        }
    }
}

fn wesolowski_challenge(
    disc: &BigInt,
    g: &ClassGroupForm,
    y: &ClassGroupForm,
    iterations: u64,
) -> BigUint {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"nexari.vdf.fiat_shamir.v1");
    let (_, disc_bytes) = disc.to_bytes_be();
    hasher.update(&disc_bytes);
    hasher.update(&g.encode_bytes());
    hasher.update(&y.encode_bytes());
    hasher.update(&iterations.to_le_bytes());

    let mut xof = hasher.finalize_xof();
    let mut buf = [0u8; 16];
    xof.fill(&mut buf);
    buf[0] |= 0x80;
    buf[15] |= 0x01;
    let mut candidate = BigUint::from_bytes_be(&buf);
    let two = BigUint::from(2u8);
    while !is_probable_prime(&candidate) {
        candidate += &two;
    }
    candidate
}

fn wesolowski_eval_proof(
    g: &ClassGroupForm,
    disc: &BigInt,
    iterations: u64,
    ell: &BigUint,
) -> ClassGroupForm {
    let mut pi = ClassGroupForm::identity(disc);
    let mut r = BigUint::one();
    for _ in 0..iterations {
        let two_r = &r << 1;
        let q_bit = &two_r >= ell;
        r = if q_bit { two_r - ell } else { two_r };
        pi = pi.square(disc);
        if q_bit {
            pi = pi.compose(g, disc);
        }
    }
    pi
}

fn hash_to_form(disc: &BigInt, challenge: &Hash256) -> ClassGroupForm {
    let (_, disc_bytes) = disc.to_bytes_be();
    let mut counter: u32 = 0;

    loop {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"nexari.vdf.form.v1");
        hasher.update(&disc_bytes);
        hasher.update(challenge.as_bytes());
        hasher.update(&counter.to_le_bytes());
        counter = counter.wrapping_add(1);

        let digest = hasher.finalize();
        let mut a_bytes = [0u8; 8];
        a_bytes.copy_from_slice(&digest.as_bytes()[..8]);
        let mut a_u64 = u64::from_be_bytes(a_bytes) | (1u64 << 63) | 3u64;
        loop {
            let a_uint = BigUint::from(a_u64);
            if is_probable_prime(&a_uint) {
                let a_signed = BigInt::from(a_u64);
                let d_mod_a = disc
                    .mod_floor(&a_signed)
                    .to_biguint()
                    .expect("mod_floor >= 0");
                if !d_mod_a.is_zero() {
                    let exp_leg = (&a_uint - BigUint::one()) >> 1;
                    if d_mod_a.modpow(&exp_leg, &a_uint) == BigUint::one() {
                        let exp_sqrt = (&a_uint + BigUint::one()) >> 2;
                        let r = d_mod_a.modpow(&exp_sqrt, &a_uint);
                        let b_uint = if r.is_even() { &a_uint - r } else { r };
                        let b = BigInt::from(b_uint);
                        let c = (&b * &b - disc) / (BigInt::from(4) * &a_signed);
                        return ClassGroupForm { a: a_signed, b, c }.reduce(disc);
                    }
                }
                break;
            }
            a_u64 = a_u64.wrapping_add(4);
        }
    }
}

fn derive_discriminant(seed: &[u8], bits: usize) -> BigInt {
    let byte_len = bits.div_ceil(8).max(8);
    let mut hasher = blake3::Hasher::new();
    hasher.update(seed);
    let mut xof = hasher.finalize_xof();
    let mut buf = vec![0u8; byte_len];
    xof.fill(&mut buf);
    buf[0] |= 0x80;
    buf[byte_len - 1] |= 0x03;

    let mut p = BigUint::from_bytes_be(&buf);
    let four = BigUint::from(4u8);
    while !is_probable_prime(&p) {
        p += &four;
    }
    -BigInt::from(p)
}

fn extended_gcd(lhs: &BigInt, rhs: &BigInt) -> (BigInt, BigInt, BigInt) {
    let mut old_r = lhs.clone();
    let mut rem = rhs.clone();
    let mut old_s = BigInt::one();
    let mut bezout_s = BigInt::zero();
    let mut old_t = BigInt::zero();
    let mut bezout_t = BigInt::one();

    while !rem.is_zero() {
        let quotient = &old_r / &rem;
        let next_r = &old_r - &quotient * &rem;
        old_r = rem;
        rem = next_r;

        let next_s = &old_s - &quotient * &bezout_s;
        old_s = bezout_s;
        bezout_s = next_s;

        let next_t = &old_t - &quotient * &bezout_t;
        old_t = bezout_t;
        bezout_t = next_t;
    }

    if old_r < BigInt::zero() {
        (-old_r, -old_s, -old_t)
    } else {
        (old_r, old_s, old_t)
    }
}

fn is_probable_prime(n: &BigUint) -> bool {
    let two = BigUint::from(2u8);
    if *n < two {
        return false;
    }
    for &p in &MILLER_RABIN_BASES {
        let p_big = BigUint::from(p);
        if *n == p_big {
            return true;
        }
        if (n % &p_big).is_zero() {
            return false;
        }
    }

    let one = BigUint::one();
    let n_minus_one = n - &one;
    let s = n_minus_one.trailing_zeros().unwrap_or(0);
    let d = &n_minus_one >> s;

    'witness: for &base_u64 in &MILLER_RABIN_BASES {
        let base = BigUint::from(base_u64);
        if base >= *n {
            continue;
        }
        let mut x = base.modpow(&d, n);
        if x == one || x == n_minus_one {
            continue;
        }
        for _ in 1..s {
            x = (&x * &x) % n;
            if x == n_minus_one {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexari_primitives::HashDomain;

    #[test]
    fn class_group_axioms_hold() {
        let vdf = ClassGroupVdf::for_network(Network::Regtest);
        let disc = vdf.discriminant();
        let id = ClassGroupForm::identity(disc);
        assert!(id.is_valid(disc));

        let g = hash_to_form(disc, &Hash256::domain_hash(HashDomain::PocChallenge, b"g"));
        let h = hash_to_form(disc, &Hash256::domain_hash(HashDomain::PocChallenge, b"h"));
        let k = hash_to_form(disc, &Hash256::domain_hash(HashDomain::PocChallenge, b"k"));

        assert!(g.is_valid(disc));
        assert_eq!(g.compose(&id, disc), g);
        assert_eq!(g.compose(&h, disc), h.compose(&g, disc));
        assert_eq!(
            g.compose(&h, disc).compose(&k, disc),
            g.compose(&h.compose(&k, disc), disc)
        );

        let g_inv = ClassGroupForm {
            a: g.a.clone(),
            b: -g.b.clone(),
            c: g.c.clone(),
        }
        .reduce(disc);
        assert_eq!(g.compose(&g_inv, disc), id);
    }

    #[test]
    fn wesolowski_vdf_prove_verify_and_tamper_rejection() {
        let vdf = ClassGroupVdf::for_network(Network::Regtest);
        let challenge = Hash256::domain_hash(HashDomain::PocChallenge, b"block-1");

        for iterations in [1u64, 10, 100] {
            let out = vdf.prove(&challenge, iterations);
            assert!(
                vdf.verify_proof(&challenge, &out.output, &out.proof, iterations)
                    .is_ok(),
                "VDF verification failed at T={iterations}"
            );

            // Tampered output must fail
            let mut bad_out = out.output.clone();
            let last = bad_out.len() - 1;
            bad_out[last] ^= 0x01;
            assert_eq!(
                vdf.verify_proof(&challenge, &bad_out, &out.proof, iterations),
                Err(CryptoError::InvalidVdfProof)
            );

            // Tampered proof must fail
            let mut bad_proof = out.proof.clone();
            let last_p = bad_proof.len() - 1;
            bad_proof[last_p] ^= 0x01;
            assert_eq!(
                vdf.verify_proof(&challenge, &out.output, &bad_proof, iterations),
                Err(CryptoError::InvalidVdfProof)
            );

            // Wrong iteration count must fail
            assert_eq!(
                vdf.verify_proof(&challenge, &out.output, &out.proof, iterations + 1),
                Err(CryptoError::InvalidVdfProof)
            );
        }
    }
}
