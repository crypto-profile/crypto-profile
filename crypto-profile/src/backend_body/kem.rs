//! ML-KEM key encapsulation (FIPS 203) under a profile. The shared key K stays inside the
//! crate: it leaves only through a KDF (`SharedKey::derive`) or as an AEAD key
//! (`SharedKey::into_aead_key`), each admitted by the profile. Keys and shared keys are bound to
//! the profile and options of the `Admitted` they were made under, and refuse any other.
use crate::kdf::{self, DerivedKey, Spec};
use crate::{Admitted, CryptoError, aead};
use aws_lc_rs::digest::{SHA3_256, digest};
use aws_lc_rs::kem as km;
use crypto_profile::{AeadAlgorithm, Algorithm, KemAlgorithm, Options, Profile};
use std::fmt;
use zeroize::Zeroizing;

const Q: u16 = 3329;

fn module(k: KemAlgorithm) -> Result<&'static km::Algorithm, CryptoError> {
    match k {
        KemAlgorithm::MlKem512 => Ok(&km::ML_KEM_512),
        KemAlgorithm::MlKem768 => Ok(&km::ML_KEM_768),
        KemAlgorithm::MlKem1024 => Ok(&km::ML_KEM_1024),
        _ => Err(CryptoError::Unavailable(Algorithm::Kem(k))),
    }
}

// 384·k: the length of ByteEncode_12 of k polynomials (FIPS 203 Algorithm 13).
fn polys_len(k: KemAlgorithm) -> usize {
    k.encapsulation_key_len() - 32
}

/// FIPS 203 §7.2: every coefficient `ByteDecode_12` reads from the first 384·k bytes is below q.
fn ek_coefficients_below_q(k: KemAlgorithm, ek: &[u8]) -> bool {
    ek.get(..polys_len(k)).is_some_and(|t| {
        t.as_chunks::<3>().0.iter().all(|c| {
            let [b0, b1, b2] = c.map(u16::from);
            b0 + ((b1 & 0x0F) << 8) < Q && (b1 >> 4) + (b2 << 4) < Q
        })
    })
}

/// FIPS 203 §7.3: the hash a decapsulation key carries is SHA3-256 of the key's own `ek`.
fn dk_hash_matches(k: KemAlgorithm, dk: &[u8]) -> bool {
    let r = polys_len(k);
    match (dk.get(r..2 * r + 32), dk.get(2 * r + 32..2 * r + 64)) {
        (Some(ek), Some(h)) => digest(&SHA3_256, ek).as_ref() == h,
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    profile: Profile,
    options: Options,
}

impl Binding {
    fn of(a: &Admitted) -> Self {
        Self {
            profile: a.profile(),
            options: a.options(),
        }
    }
}

fn check_binding(bound: Binding, a: &Admitted) -> Result<(), CryptoError> {
    let given = Binding::of(a);
    if bound == given {
        return Ok(());
    }
    Err(CryptoError::KemBindingMismatch {
        bound: bound.profile,
        bound_options: bound.options,
        given: given.profile,
        given_options: given.options,
    })
}

fn ek_is_valid(k: KemAlgorithm, ek: &[u8]) -> bool {
    ek.len() == k.encapsulation_key_len()
        && ek_coefficients_below_q(k, ek)
        && module(k).is_ok_and(|m| km::EncapsulationKey::new(m, ek).is_ok())
}

/// A shared key K, 32 bytes held on the heap, zeroized on drop. It has no byte accessor: K
/// leaves only through [`SharedKey::derive`] or [`SharedKey::into_aead_key`], each consuming it,
/// and only under the profile and options it was made under. `Debug` prints its parameter set
/// only.
pub struct SharedKey {
    algorithm: KemAlgorithm,
    binding: Binding,
    secret: Box<Zeroizing<[u8; KemAlgorithm::SHARED_KEY_LEN]>>,
}

impl fmt::Debug for SharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SharedKey({}, ..)", self.algorithm)
    }
}

fn heap_secret(
    k: &[u8],
) -> Result<Box<Zeroizing<[u8; KemAlgorithm::SHARED_KEY_LEN]>>, CryptoError> {
    if k.len() != KemAlgorithm::SHARED_KEY_LEN {
        return Err(CryptoError::Primitive);
    }
    let mut secret = Box::new(Zeroizing::new([0; KemAlgorithm::SHARED_KEY_LEN]));
    secret.copy_from_slice(k);
    Ok(secret)
}

impl SharedKey {
    fn new(
        algorithm: KemAlgorithm,
        binding: Binding,
        k: &km::SharedSecret,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            algorithm,
            binding,
            secret: heap_secret(k.as_ref())?,
        })
    }

    /// The parameter set that made it.
    pub fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }

    /// Derives `len` bytes with K as the secret, as `spec` says (SP 800-227 §4.3, SP 800-56C Rev.
    /// 2). Refuses, in this order: an `a` of another profile or options than the key was made
    /// under (`CryptoError::KemBindingMismatch`); a parameter set `a` does not admit
    /// (`Admitted::admit_kem`); then whatever [`kdf::derive`] refuses, `kdf::Spec::Dhkem` first.
    pub fn derive(
        self,
        a: &Admitted,
        spec: &Spec<'_>,
        len: usize,
    ) -> Result<DerivedKey, CryptoError> {
        check_binding(self.binding, a)?;
        a.admit_kem(self.algorithm)?;
        kdf::derive(a, self.secret.as_slice(), spec, len)
    }

    /// K as an AEAD key (SP 800-227 §4.1 step 5): whole for AES-256-GCM and ChaCha20-Poly1305,
    /// its first 16 bytes for AES-128-GCM (§4.3). Refuses, in this order: an `a` of another
    /// profile or options than the key was made under (`CryptoError::KemBindingMismatch`); a
    /// parameter set `a` does not admit as a direct key (`Admitted::admit_kem_direct`); then
    /// whatever [`aead::Key::new`] refuses, an AEAD `a` does not admit first.
    pub fn into_aead_key(self, a: &Admitted, alg: AeadAlgorithm) -> Result<aead::Key, CryptoError> {
        check_binding(self.binding, a)?;
        a.admit_kem_direct(self.algorithm)?;
        let key = self
            .secret
            .get(..alg.key_len())
            .unwrap_or(self.secret.as_slice());
        aead::Key::new(a, alg, key)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn secret(&self) -> Box<Zeroizing<[u8; KemAlgorithm::SHARED_KEY_LEN]>> {
        self.secret.clone()
    }
}

/// An encapsulation key: a peer's, imported with [`EncapsulationKey::from_bytes`], or a
/// decapsulation key's own. `Debug` prints its parameter set and length.
#[derive(Clone)]
pub struct EncapsulationKey {
    algorithm: KemAlgorithm,
    binding: Binding,
    bytes: Vec<u8>,
}

impl fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EncapsulationKey({}, {} bytes)",
            self.algorithm,
            self.bytes.len()
        )
    }
}

impl EncapsulationKey {
    /// Imports an encapsulation key: exactly `algorithm.encapsulation_key_len()` bytes, every
    /// coefficient below q (the FIPS 203 §7.2 check). Refuses a parameter set `a` does not admit
    /// (`Admitted::admit_kem`), then a key of another length, one failing the check, or one the
    /// module refuses (`CryptoError::KemEncapsulationKey`).
    pub fn from_bytes(
        a: &Admitted,
        algorithm: KemAlgorithm,
        ek: &[u8],
    ) -> Result<Self, CryptoError> {
        a.admit_kem(algorithm)?;
        if !ek_is_valid(algorithm, ek) {
            return Err(CryptoError::KemEncapsulationKey { algorithm });
        }
        Ok(Self {
            algorithm,
            binding: Binding::of(a),
            bytes: ek.to_vec(),
        })
    }

    /// The parameter set.
    pub fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }

    /// The key's FIPS 203 encoding, `algorithm().encapsulation_key_len()` bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Encapsulates a fresh shared key to this key, returning the ciphertext to send and K.
    /// Refuses, in this order: an `a` of another profile or options than the key was made under
    /// (`CryptoError::KemBindingMismatch`); a parameter set `a` does not admit
    /// (`Admitted::admit_kem`); a module failure (`CryptoError::Primitive`).
    pub fn encapsulate(&self, a: &Admitted) -> Result<(Vec<u8>, SharedKey), CryptoError> {
        check_binding(self.binding, a)?;
        a.admit_kem(self.algorithm)?;
        let key = km::EncapsulationKey::new(module(self.algorithm)?, &self.bytes)
            .map_err(|_| CryptoError::Primitive)?;
        let (ciphertext, k) = key.encapsulate().map_err(|_| CryptoError::Primitive)?;
        let shared = SharedKey::new(self.algorithm, self.binding, &k)?;
        Ok((ciphertext.as_ref().to_vec(), shared))
    }
}

struct Inner {
    algorithm: KemAlgorithm,
    binding: Binding,
    key: km::DecapsulationKey,
    ek: EncapsulationKey,
}

impl Inner {
    fn generate(a: &Admitted, algorithm: KemAlgorithm) -> Result<Self, CryptoError> {
        a.admit_kem(algorithm)?;
        let key = km::DecapsulationKey::generate(module(algorithm)?)
            .map_err(|_| CryptoError::Primitive)?;
        let ek = key
            .encapsulation_key()
            .and_then(|e| e.key_bytes())
            .map_err(|_| CryptoError::Primitive)?;
        let binding = Binding::of(a);
        Ok(Self {
            algorithm,
            binding,
            key,
            ek: EncapsulationKey {
                algorithm,
                binding,
                bytes: ek.as_ref().to_vec(),
            },
        })
    }

    fn decapsulate(&self, a: &Admitted, ciphertext: &[u8]) -> Result<SharedKey, CryptoError> {
        check_binding(self.binding, a)?;
        a.admit_kem(self.algorithm)?;
        if ciphertext.len() != self.algorithm.ciphertext_len() {
            return Err(CryptoError::KemCiphertext {
                algorithm: self.algorithm,
            });
        }
        let k = self
            .key
            .decapsulate(ciphertext.into())
            .map_err(|_| CryptoError::Primitive)?;
        SharedKey::new(self.algorithm, self.binding, &k)
    }
}

/// A static decapsulation key: generated here, or imported as the expanded FIPS 203 key a
/// previous [`DecapsulationKey::to_bytes`] gave. Not `Clone`; its bytes are zeroized on drop.
/// `Debug` prints its parameter set only.
pub struct DecapsulationKey {
    inner: Inner,
    dk: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DecapsulationKey({}, ..)", self.inner.algorithm)
    }
}

impl DecapsulationKey {
    /// A fresh key for `algorithm`. Refuses a parameter set `a` does not admit
    /// (`Admitted::admit_kem`), then a module failure (`CryptoError::Primitive`).
    pub fn generate(a: &Admitted, algorithm: KemAlgorithm) -> Result<Self, CryptoError> {
        let inner = Inner::generate(a, algorithm)?;
        let dk = inner.key.key_bytes().map_err(|_| CryptoError::Primitive)?;
        Ok(Self {
            inner,
            dk: Zeroizing::new(dk.as_ref().to_vec()),
        })
    }

    /// Imports an expanded FIPS 203 decapsulation key: exactly
    /// `algorithm.decapsulation_key_len()` bytes, whose hash of its `ek` matches that `ek` (the
    /// FIPS 203 §7.3 check), and whose `ek` passes the checks of [`EncapsulationKey::from_bytes`].
    /// Refuses a parameter set `a` does not admit (`Admitted::admit_kem`), then a key of another
    /// length, one failing a check, or one the module refuses (`CryptoError::KemDecapsulationKey`).
    pub fn from_bytes(
        a: &Admitted,
        algorithm: KemAlgorithm,
        dk: &[u8],
    ) -> Result<Self, CryptoError> {
        a.admit_kem(algorithm)?;
        let refused = CryptoError::KemDecapsulationKey { algorithm };
        let r = polys_len(algorithm);
        let ek = match dk.get(r..2 * r + 32) {
            Some(ek)
                if dk.len() == algorithm.decapsulation_key_len()
                    && dk_hash_matches(algorithm, dk)
                    && ek_is_valid(algorithm, ek) =>
            {
                ek
            }
            _ => return Err(refused),
        };
        let key = km::DecapsulationKey::new(module(algorithm)?, dk).map_err(|_| refused)?;
        let binding = Binding::of(a);
        Ok(Self {
            inner: Inner {
                algorithm,
                binding,
                key,
                ek: EncapsulationKey {
                    algorithm,
                    binding,
                    bytes: ek.to_vec(),
                },
            },
            dk: Zeroizing::new(dk.to_vec()),
        })
    }

    /// The expanded FIPS 203 decapsulation key, for storage.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        self.dk.clone()
    }

    /// The key's encapsulation key, to publish.
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        &self.inner.ek
    }

    /// Decapsulates `ciphertext` to K. A tampered ciphertext of the right length decapsulates
    /// without error, to an unrelated K (FIPS 203 implicit rejection). Refuses, in this order: an
    /// `a` of another profile or options than the key was made under
    /// (`CryptoError::KemBindingMismatch`); a parameter set `a` does not admit
    /// (`Admitted::admit_kem`); a ciphertext of another length than
    /// `algorithm.ciphertext_len()` (`CryptoError::KemCiphertext`); a module failure
    /// (`CryptoError::Primitive`).
    pub fn decapsulate(&self, a: &Admitted, ciphertext: &[u8]) -> Result<SharedKey, CryptoError> {
        self.inner.decapsulate(a, ciphertext)
    }
}

/// An ephemeral decapsulation key, generated for one key establishment and never exported:
/// `decapsulate` consumes it (SP 800-227 §4.2). `Debug` prints its parameter set only.
pub struct EphemeralDecapsulationKey {
    inner: Inner,
}

impl fmt::Debug for EphemeralDecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EphemeralDecapsulationKey({}, ..)", self.inner.algorithm)
    }
}

impl EphemeralDecapsulationKey {
    /// A fresh key for `algorithm`. Refuses as [`DecapsulationKey::generate`] does.
    pub fn generate(a: &Admitted, algorithm: KemAlgorithm) -> Result<Self, CryptoError> {
        Ok(Self {
            inner: Inner::generate(a, algorithm)?,
        })
    }

    /// The key's encapsulation key, to send the peer.
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        &self.inner.ek
    }

    /// Decapsulates `ciphertext` to K and destroys the key. Refuses as
    /// [`DecapsulationKey::decapsulate`] does, and destroys the key on a refusal too.
    pub fn decapsulate(self, a: &Admitted, ciphertext: &[u8]) -> Result<SharedKey, CryptoError> {
        self.inner.decapsulate(a, ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::kem_shared_secret;
    use crate::{Options, Profile, admit};
    use KemAlgorithm as K;
    use crypto_profile::conformance::__hex;
    use crypto_profile::{AeadAlgorithm, Algorithm, KdfAlgorithm};

    fn unrestricted() -> Admitted {
        admit(Profile::Unrestricted, Options::default())
    }

    fn rank_bytes(k: KemAlgorithm) -> usize {
        match k {
            K::MlKem512 => 768,
            K::MlKem768 => 1152,
            K::MlKem1024 => 1536,
            _ => panic!("{k:?}"),
        }
    }

    fn with_coefficient(ek: &[u8], index: usize, value: u16) -> Vec<u8> {
        let mut ek = ek.to_vec();
        let [lo, hi] = value.to_le_bytes();
        match index {
            0 => {
                ek[0] = lo;
                ek[1] = (ek[1] & 0xF0) | (hi & 0x0F);
            }
            1 => {
                ek[1] = (ek[1] & 0x0F) | (lo << 4);
                ek[2] = ((value >> 4) & 0xFF) as u8;
            }
            _ => panic!("index {index}"),
        }
        ek
    }

    fn stale_dk(k: KemAlgorithm, dk: &[u8]) -> Vec<u8> {
        let mut dk = dk.to_vec();
        dk[2 * rank_bytes(k)] ^= 0x01;
        dk
    }

    fn hkdf<'a>() -> Spec<'a> {
        Spec::Hkdf {
            algorithm: KdfAlgorithm::HkdfSha384,
            salt: Some(b"s"),
            info: b"i",
        }
    }

    fn seal_open(sealer: &aead::Key, opener: &aead::Key) {
        let mut buf = b"kem".to_vec();
        let (nonce, tag) = sealer.seal_in_place(b"", &mut buf).unwrap();
        buf.extend_from_slice(&tag);
        assert_eq!(opener.open_in_place(&nonce, b"", &mut buf).unwrap(), b"kem");
    }

    #[test]
    fn ek_modulus_check_rejects_q_at_even_and_odd_index() {
        let a = unrestricted();
        for &k in K::ALL {
            let dk = DecapsulationKey::generate(&a, k).unwrap();
            let ek = dk.encapsulation_key().as_bytes();
            assert!(ek_coefficients_below_q(k, ek), "{k:?}");
            let even = with_coefficient(ek, 0, 3329);
            assert_eq!((even[0], even[1] & 0x0F), (0x01, 0x0D), "{k:?}");
            assert!(!ek_coefficients_below_q(k, &even), "{k:?}");
            let odd = with_coefficient(ek, 1, 3329);
            assert_eq!((odd[1] >> 4, odd[2]), (0x1, 0xD0), "{k:?}");
            assert!(!ek_coefficients_below_q(k, &odd), "{k:?}");
            assert!(
                ek_coefficients_below_q(k, &with_coefficient(ek, 0, 3328)),
                "{k:?}"
            );
            assert!(
                ek_coefficients_below_q(k, &with_coefficient(ek, 1, 3328)),
                "{k:?}"
            );
        }
    }

    #[test]
    fn dk_hash_check_detects_a_stale_hash() {
        let a = unrestricted();
        for &k in K::ALL {
            let dk = DecapsulationKey::generate(&a, k).unwrap().to_bytes();
            assert!(dk_hash_matches(k, &dk), "{k:?}");
            assert!(!dk_hash_matches(k, &stale_dk(k, &dk)), "{k:?}");
        }
    }

    #[test]
    fn round_trip_shares_one_key() {
        let a = unrestricted();
        for &k in K::ALL {
            let dk = DecapsulationKey::generate(&a, k).unwrap();
            let (ct, sent) = dk.encapsulation_key().encapsulate(&a).unwrap();
            assert_eq!(ct.len(), k.ciphertext_len(), "{k:?}");
            let received = dk.decapsulate(&a, &ct).unwrap();
            assert_eq!(sent.algorithm(), k);
            assert_eq!(received.algorithm(), k);
            assert_eq!(
                kem_shared_secret(&sent),
                kem_shared_secret(&received),
                "{k:?}"
            );

            let eph = EphemeralDecapsulationKey::generate(&a, k).unwrap();
            let (ct, sent) = eph.encapsulation_key().encapsulate(&a).unwrap();
            let received = eph.decapsulate(&a, &ct).unwrap();
            assert_eq!(
                kem_shared_secret(&sent),
                kem_shared_secret(&received),
                "{k:?}"
            );
        }
    }

    #[test]
    fn stored_dk_reloads_with_its_ek() {
        let a = unrestricted();
        for &k in K::ALL {
            let dk = DecapsulationKey::generate(&a, k).unwrap();
            let bytes = dk.to_bytes();
            assert_eq!(bytes.len(), k.decapsulation_key_len(), "{k:?}");
            let reloaded = DecapsulationKey::from_bytes(&a, k, &bytes).unwrap();
            assert_eq!(
                reloaded.encapsulation_key().as_bytes(),
                dk.encapsulation_key().as_bytes(),
                "{k:?}"
            );
            assert_eq!(*reloaded.to_bytes(), *bytes, "{k:?}");
            let (ct, sent) = dk.encapsulation_key().encapsulate(&a).unwrap();
            let received = reloaded.decapsulate(&a, &ct).unwrap();
            assert_eq!(
                kem_shared_secret(&sent),
                kem_shared_secret(&received),
                "{k:?}"
            );
        }
    }

    #[test]
    fn lengths_are_checked() {
        let a = unrestricted();
        for &k in K::ALL {
            let dk = DecapsulationKey::generate(&a, k).unwrap();
            let ek = dk.encapsulation_key().as_bytes().to_vec();
            let dk = dk.to_bytes().to_vec();
            let mut long = ek.clone();
            long.push(0);
            for bad in [&ek[..ek.len() - 1], &long[..]] {
                assert_eq!(
                    EncapsulationKey::from_bytes(&a, k, bad).err(),
                    Some(CryptoError::KemEncapsulationKey { algorithm: k }),
                    "{k:?} {}",
                    bad.len()
                );
            }
            let mut long = dk.clone();
            long.push(0);
            for bad in [&dk[..dk.len() - 1], &long[..]] {
                assert_eq!(
                    DecapsulationKey::from_bytes(&a, k, bad).err(),
                    Some(CryptoError::KemDecapsulationKey { algorithm: k }),
                    "{k:?} {}",
                    bad.len()
                );
            }
        }
    }

    #[test]
    fn ek_with_a_coefficient_of_q_is_refused() {
        let a = unrestricted();
        for &k in K::ALL {
            let dk = DecapsulationKey::generate(&a, k).unwrap();
            let ek = dk.encapsulation_key().as_bytes();
            assert!(EncapsulationKey::from_bytes(&a, k, ek).is_ok(), "{k:?}");
            assert_eq!(
                EncapsulationKey::from_bytes(&a, k, &with_coefficient(ek, 1, 3329)).err(),
                Some(CryptoError::KemEncapsulationKey { algorithm: k }),
                "{k:?}"
            );
        }
    }

    #[test]
    fn dk_with_a_stale_hash_is_refused() {
        let a = unrestricted();
        for &k in K::ALL {
            let dk = DecapsulationKey::generate(&a, k).unwrap().to_bytes();
            assert_eq!(
                DecapsulationKey::from_bytes(&a, k, &stale_dk(k, &dk)).err(),
                Some(CryptoError::KemDecapsulationKey { algorithm: k }),
                "{k:?}"
            );
        }
    }

    #[test]
    fn dk_with_an_embedded_ek_coefficient_of_q_is_refused() {
        let a = unrestricted();
        for &k in K::ALL {
            let r = rank_bytes(k);
            let mut dk = DecapsulationKey::generate(&a, k)
                .unwrap()
                .to_bytes()
                .to_vec();
            let ek = with_coefficient(&dk[r..2 * r + 32], 1, 3329);
            dk[r..2 * r + 32].copy_from_slice(&ek);
            let h = digest(&SHA3_256, &ek);
            dk[2 * r + 32..2 * r + 64].copy_from_slice(h.as_ref());
            assert!(dk_hash_matches(k, &dk), "{k:?}");
            assert_eq!(
                DecapsulationKey::from_bytes(&a, k, &dk).err(),
                Some(CryptoError::KemDecapsulationKey { algorithm: k }),
                "{k:?}"
            );
        }
    }

    #[test]
    fn ciphertext_length_is_checked_and_tamper_is_silent() {
        let a = unrestricted();
        for &k in K::ALL {
            let dk = DecapsulationKey::generate(&a, k).unwrap();
            let (ct, sent) = dk.encapsulation_key().encapsulate(&a).unwrap();
            let mut long = ct.clone();
            long.push(0);
            for bad in [&ct[..ct.len() - 1], &long[..]] {
                assert_eq!(
                    dk.decapsulate(&a, bad).err(),
                    Some(CryptoError::KemCiphertext { algorithm: k }),
                    "{k:?} {}",
                    bad.len()
                );
            }
            let mut tampered = ct.clone();
            tampered[0] ^= 0x01;
            let received = dk.decapsulate(&a, &tampered).unwrap();
            assert_ne!(
                kem_shared_secret(&sent),
                kem_shared_secret(&received),
                "{k:?}"
            );
        }
    }

    #[test]
    fn heap_secret_takes_exactly_the_shared_key_length() {
        let k: [u8; KemAlgorithm::SHARED_KEY_LEN] = std::array::from_fn(|i| i as u8);
        let secret: Box<Zeroizing<[u8; KemAlgorithm::SHARED_KEY_LEN]>> = heap_secret(&k).unwrap();
        assert_eq!(**secret, k);
        for bad in [&k[..31], &[0; 33][..], &[]] {
            assert_eq!(
                heap_secret(bad).err(),
                Some(CryptoError::Primitive),
                "{}",
                bad.len()
            );
        }
    }

    #[test]
    fn from_bytes_admits_before_checking_the_key() {
        let fips = admit(Profile::Fips1403, Options::default());
        let refused = [(Profile::Bsi, K::ALL), (Profile::Cnsa2, &[K::MlKem768][..])];
        for (p, kems) in refused {
            let a = admit(p, Options::default());
            for &k in kems {
                let want = Some(CryptoError::NotInProfile {
                    profile: p,
                    algorithm: Algorithm::Kem(k),
                });
                let dk = DecapsulationKey::generate(&fips, k).unwrap();
                let ek = dk.encapsulation_key().as_bytes();
                let dk = dk.to_bytes();
                assert_eq!(
                    EncapsulationKey::from_bytes(&a, k, &ek[1..]).err(),
                    want,
                    "{p:?} {k:?}"
                );
                assert_eq!(
                    DecapsulationKey::from_bytes(&a, k, &dk[1..]).err(),
                    want,
                    "{p:?} {k:?}"
                );
            }
        }
    }

    #[test]
    fn refusals_name_the_family() {
        let cnsa2 = admit(Profile::Cnsa2, Options::default());
        assert_eq!(
            DecapsulationKey::generate(&cnsa2, K::MlKem768).err(),
            Some(CryptoError::NotInProfile {
                profile: Profile::Cnsa2,
                algorithm: Algorithm::Kem(K::MlKem768),
            })
        );
        for p in [
            Profile::Bsi,
            Profile::Cnsa1,
            Profile::Fips1402,
            Profile::Kcmvp,
        ] {
            let a = admit(p, Options::default());
            for &k in K::ALL {
                assert_eq!(
                    DecapsulationKey::generate(&a, k).err(),
                    Some(CryptoError::NotInProfile {
                        profile: p,
                        algorithm: Algorithm::Kem(k),
                    }),
                    "{p:?} {k:?}"
                );
            }
        }
    }

    #[test]
    fn operations_refuse_another_binding() {
        let fips = admit(Profile::Fips1403, Options::default());
        let mut o = Options::default();
        o.pq_key_exchange_required = true;
        let others = [
            (unrestricted(), K::MlKem768),
            (admit(Profile::Cnsa2, Options::default()), K::MlKem512),
            (admit(Profile::Fips1403, o), K::MlKem768),
        ];
        for (other, k) in others {
            let dk = DecapsulationKey::generate(&fips, k).unwrap();
            let (ct, _) = dk.encapsulation_key().encapsulate(&fips).unwrap();
            let want = Some(CryptoError::KemBindingMismatch {
                bound: Profile::Fips1403,
                bound_options: Options::default(),
                given: other.profile(),
                given_options: other.options(),
            });
            assert_eq!(
                dk.encapsulation_key().encapsulate(&other).err(),
                want,
                "{other:?}"
            );
            assert_eq!(dk.decapsulate(&other, &ct).err(), want, "{other:?}");
            let eph = EphemeralDecapsulationKey::generate(&fips, k).unwrap();
            assert_eq!(eph.decapsulate(&other, &ct).err(), want, "{other:?}");
        }
    }

    #[test]
    fn derive_matches_kdf_over_k() {
        let a = admit(Profile::Fips1403, Options::default());
        for &k in K::ALL {
            let dk = DecapsulationKey::generate(&a, k).unwrap();
            let (ct, shared) = dk.encapsulation_key().encapsulate(&a).unwrap();
            let copy = dk.decapsulate(&a, &ct).unwrap();
            let want = kdf::derive(&a, &kem_shared_secret(&copy)[..], &hkdf(), 32).unwrap();
            let got = shared.derive(&a, &hkdf(), 32).unwrap();
            assert_eq!(got.as_bytes(), want.as_bytes(), "{k:?}");
        }
    }

    #[test]
    fn derive_refuses_dhkem() {
        let a = unrestricted();
        for &k in K::ALL {
            let dk = DecapsulationKey::generate(&a, k).unwrap();
            let (_, shared) = dk.encapsulation_key().encapsulate(&a).unwrap();
            let spec = Spec::Dhkem {
                algorithm: KdfAlgorithm::HkdfSha384,
            };
            assert_eq!(
                shared.derive(&a, &spec, 48).err(),
                Some(CryptoError::KdfSpecMismatch {
                    algorithm: KdfAlgorithm::HkdfSha384
                }),
                "{k:?}"
            );
        }
    }

    #[test]
    fn cnsa2_derives_with_hkdf_only() {
        let a = admit(Profile::Cnsa2, Options::default());
        let dk = DecapsulationKey::generate(&a, K::MlKem1024).unwrap();
        let (ct, shared) = dk.encapsulation_key().encapsulate(&a).unwrap();
        assert_eq!(shared.derive(&a, &hkdf(), 32).unwrap().as_bytes().len(), 32);
        let shared = dk.decapsulate(&a, &ct).unwrap();
        let spec = Spec::OneStep {
            algorithm: KdfAlgorithm::OneStepSha384,
            fixed_info: b"f",
        };
        assert_eq!(
            shared.derive(&a, &spec, 32).err(),
            Some(CryptoError::NotInProfile {
                profile: Profile::Cnsa2,
                algorithm: Algorithm::Kdf(KdfAlgorithm::OneStepSha384),
            })
        );
    }

    #[test]
    fn direct_exit_is_admitted_per_profile() {
        let admitted = [
            (Profile::Unrestricted, K::ALL),
            (Profile::Preferred, &[K::MlKem1024, K::MlKem768][..]),
            (Profile::Fips1403, K::ALL),
        ];
        for (p, kems) in admitted {
            let a = admit(p, Options::default());
            for &k in kems {
                let dk = DecapsulationKey::generate(&a, k).unwrap();
                let (ct, sent) = dk.encapsulation_key().encapsulate(&a).unwrap();
                let received = dk.decapsulate(&a, &ct).unwrap();
                let sealer = sent.into_aead_key(&a, AeadAlgorithm::Aes256Gcm).unwrap();
                let opener = received
                    .into_aead_key(&a, AeadAlgorithm::Aes256Gcm)
                    .unwrap();
                seal_open(&sealer, &opener);
            }
        }
        let cnsa2 = admit(Profile::Cnsa2, Options::default());
        let dk = DecapsulationKey::generate(&cnsa2, K::MlKem1024).unwrap();
        let (_, shared) = dk.encapsulation_key().encapsulate(&cnsa2).unwrap();
        assert_eq!(
            shared.into_aead_key(&cnsa2, AeadAlgorithm::Aes256Gcm).err(),
            Some(CryptoError::NotInProfile {
                profile: Profile::Cnsa2,
                algorithm: Algorithm::KemDirect(K::MlKem1024),
            })
        );
    }

    #[test]
    fn aes_128_takes_the_first_16_bytes_of_k() {
        let a = admit(Profile::Fips1403, Options::default());
        for &k in K::ALL {
            let dk = DecapsulationKey::generate(&a, k).unwrap();
            let (ct, sent) = dk.encapsulation_key().encapsulate(&a).unwrap();
            let received = dk.decapsulate(&a, &ct).unwrap();
            let copy = dk.decapsulate(&a, &ct).unwrap();
            let sealer = sent.into_aead_key(&a, AeadAlgorithm::Aes128Gcm).unwrap();
            let opener = received
                .into_aead_key(&a, AeadAlgorithm::Aes128Gcm)
                .unwrap();
            seal_open(&sealer, &opener);
            let truncated = aead::Key::new(
                &a,
                AeadAlgorithm::Aes128Gcm,
                &kem_shared_secret(&copy)[..16],
            )
            .unwrap();
            seal_open(&sealer, &truncated);
        }
    }

    #[test]
    fn chacha_direct_only_where_admitted() {
        for &k in K::ALL {
            let a = unrestricted();
            let dk = DecapsulationKey::generate(&a, k).unwrap();
            let (ct, sent) = dk.encapsulation_key().encapsulate(&a).unwrap();
            let received = dk.decapsulate(&a, &ct).unwrap();
            let sealer = sent
                .into_aead_key(&a, AeadAlgorithm::Chacha20Poly1305)
                .unwrap();
            let opener = received
                .into_aead_key(&a, AeadAlgorithm::Chacha20Poly1305)
                .unwrap();
            seal_open(&sealer, &opener);

            let fips = admit(Profile::Fips1403, Options::default());
            let dk = DecapsulationKey::generate(&fips, k).unwrap();
            let (_, shared) = dk.encapsulation_key().encapsulate(&fips).unwrap();
            assert_eq!(
                shared
                    .into_aead_key(&fips, AeadAlgorithm::Chacha20Poly1305)
                    .err(),
                Some(CryptoError::NotInProfile {
                    profile: Profile::Fips1403,
                    algorithm: Algorithm::Aead(AeadAlgorithm::Chacha20Poly1305),
                }),
                "{k:?}"
            );
        }
    }

    #[test]
    fn exits_refuse_another_binding() {
        let cnsa2 = admit(Profile::Cnsa2, Options::default());
        let other = unrestricted();
        let want = Some(CryptoError::KemBindingMismatch {
            bound: Profile::Cnsa2,
            bound_options: Options::default(),
            given: Profile::Unrestricted,
            given_options: Options::default(),
        });
        let dk = DecapsulationKey::generate(&cnsa2, K::MlKem1024).unwrap();
        let (ct, shared) = dk.encapsulation_key().encapsulate(&cnsa2).unwrap();
        assert_eq!(shared.derive(&other, &hkdf(), 32).err(), want);
        let shared = dk.decapsulate(&cnsa2, &ct).unwrap();
        assert_eq!(
            shared.into_aead_key(&other, AeadAlgorithm::Aes256Gcm).err(),
            want
        );
    }

    #[test]
    fn debug_prints_no_key_material() {
        let a = unrestricted();
        for &k in K::ALL {
            let dk = DecapsulationKey::generate(&a, k).unwrap();
            let eph = EphemeralDecapsulationKey::generate(&a, k).unwrap();
            let (_, shared) = dk.encapsulation_key().encapsulate(&a).unwrap();
            let secret = kem_shared_secret(&shared);
            let material = [&dk.to_bytes()[..], &secret[..]];
            let ek = dk.encapsulation_key();
            let debug = format!("{ek:?}");
            assert!(debug.contains(k.as_str()), "{debug}");
            assert!(
                debug.contains(&format!("{} bytes", k.encapsulation_key_len())),
                "{debug}"
            );
            for run in ek.as_bytes().windows(8) {
                assert!(!debug.contains(&__hex::encode(run)), "{debug}");
            }
            for debug in [format!("{dk:?}"), format!("{eph:?}"), format!("{shared:?}")] {
                assert!(debug.contains(k.as_str()), "{debug}");
                for m in material {
                    for run in m.windows(8) {
                        assert!(!debug.contains(&__hex::encode(run)), "{debug}");
                    }
                }
            }
        }
    }
}
