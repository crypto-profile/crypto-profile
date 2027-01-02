//! Sealed boxes. Version 1, in this module: an ephemeral P-384 ECDH to the recipient's static key,
//! HKDF-SHA384 keyed by a caller-chosen domain, and AES-256-GCM over the plaintext with the
//! caller's AAD. Wire format: version, ephemeral point, nonce, ciphertext, tag. Every operation
//! refuses unless the profile admits ECDH on P-384, HKDF-SHA384 and AES-256-GCM. Version 2, in
//! [`mlkem`]: the same construction with ML-KEM-1024 key establishment.
mod keys;

pub use crypto_profile::sealbox_wire::{
    EPHEMERAL_KEY_LEN, HEADER_LEN, NONCE_LEN, TAG_LEN, VERSION,
};
pub use keys::{PEM_LEN, PrivateKey, PublicKey, SPKI_LEN};

use crate::aead;
use crate::ecdh::EphemeralKey;
use crate::fips::assert_fips_module;
use crate::kdf::Spec;
use crate::{Admitted, CryptoError};
use crypto_profile::sealbox_wire::{parse_blob, sealed_len};
use crypto_profile::{AeadAlgorithm, KdfAlgorithm, KeyAgreementAlgorithm};
use std::fmt;
use zeroize::Zeroizing;

const KDF_SUITE: &[u8] = b" p384 hkdf-sha384 aes-256-gcm";
const AGREEMENT: KeyAgreementAlgorithm = KeyAgreementAlgorithm::EcdhP384;
const KDF: KdfAlgorithm = KdfAlgorithm::HkdfSha384;
const AEAD: AeadAlgorithm = AeadAlgorithm::Aes256Gcm;
const KEY_LEN: usize = AEAD.key_len();

/// The wire bytes of one sealed box.
pub struct SealedBlob(Vec<u8>);

impl SealedBlob {
    /// The blob's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the blob, returning its bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for SealedBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealedBlob(<{} bytes>)", self.0.len())
    }
}

fn admit(a: &Admitted) -> Result<(), CryptoError> {
    a.admit_key_agreement(AGREEMENT)?;
    a.admit_kdf(KDF)?;
    a.admit_aead(AEAD)
}

fn kdf_info(domain: &[u8], ephemeral: &[u8], recipient: &PublicKey) -> Vec<u8> {
    let spki = recipient.spki_der();
    let mut info =
        Vec::with_capacity(domain.len() + KDF_SUITE.len() + ephemeral.len() + spki.len());
    info.extend_from_slice(domain);
    info.extend_from_slice(KDF_SUITE);
    info.extend_from_slice(ephemeral);
    info.extend_from_slice(spki);
    info
}

fn kdf_spec<'a>(domain: &'a [u8], info: &'a [u8]) -> Spec<'a> {
    Spec::Hkdf {
        algorithm: KDF,
        salt: Some(domain),
        info,
    }
}

fn aead_key(a: &Admitted, okm: &[u8]) -> Result<aead::Key, CryptoError> {
    aead::Key::new(a, AEAD, okm)
}

fn check_domain(domain: &[u8]) -> Result<(), CryptoError> {
    if domain.is_empty() {
        return Err(CryptoError::SealDomainEmpty);
    }
    Ok(())
}

fn check_plaintext(plaintext: &[u8]) -> Result<(), CryptoError> {
    if plaintext.is_empty() {
        return Err(CryptoError::SealPlaintext);
    }
    Ok(())
}

/// Seals a non-empty `plaintext` to `recipient` under a non-empty `domain`, authenticating `aad`.
/// Refuses, in this order: outside FIPS mode (`CryptoError::NotFips`); a profile that does not
/// admit ECDH on P-384, HKDF-SHA384 and AES-256-GCM (`CryptoError::NotInProfile`); an empty `domain`
/// (`CryptoError::SealDomainEmpty`); an empty `plaintext`.
pub fn seal(
    a: &Admitted,
    recipient: &PublicKey,
    domain: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<SealedBlob, CryptoError> {
    assert_fips_module()
        .and_then(|()| admit(a))
        .and_then(|()| check_domain(domain))
        .and_then(|()| check_plaintext(plaintext))?;
    let ephemeral = EphemeralKey::generate(a, AGREEMENT)?;
    let point = <[u8; EPHEMERAL_KEY_LEN]>::try_from(ephemeral.public_key())
        .map_err(|_| CryptoError::Primitive)?;
    let info = kdf_info(domain, &point, recipient);
    let okm = ephemeral.agree(recipient.point(), &kdf_spec(domain, &info), KEY_LEN)?;
    let sealer = aead_key(a, okm.as_bytes())?;
    let mut out = Zeroizing::new(Vec::with_capacity(sealed_len(plaintext.len())));
    out.push(VERSION);
    out.extend_from_slice(&point);
    out.extend_from_slice(&[0u8; NONCE_LEN]);
    out.extend_from_slice(plaintext);
    let (head, body) = out.split_at_mut(HEADER_LEN);
    let (nonce, tag) = sealer.seal_in_place(aad, body)?;
    head[1 + EPHEMERAL_KEY_LEN..].copy_from_slice(&nonce);
    out.extend_from_slice(&tag);
    Ok(SealedBlob(std::mem::take(&mut *out)))
}

/// Opens a blob sealed to `recipient` under `domain` and `aad`. Refuses outside FIPS mode, then a
/// profile that does not admit ECDH on P-384, HKDF-SHA384 and AES-256-GCM, then an empty `domain`
/// (`CryptoError::SealDomainEmpty`), before reading the blob.
pub fn open(
    a: &Admitted,
    recipient: &PrivateKey,
    domain: &[u8],
    aad: &[u8],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let parts = assert_fips_module()
        .and_then(|()| admit(a))
        .and_then(|()| check_domain(domain))
        .and_then(|()| parse_blob(blob))?;
    let info = kdf_info(domain, parts.ephemeral, recipient.recipient());
    let okm = recipient
        .agreement_key()
        .agree(parts.ephemeral, &kdf_spec(domain, &info), KEY_LEN)
        .map_err(|e| match e {
            CryptoError::KeyAgreementPeerKey { .. } => CryptoError::SealEphemeralKey,
            other => other,
        })?;
    let opener = aead_key(a, okm.as_bytes())?;
    let mut buf = Zeroizing::new(Vec::with_capacity(parts.sealed.len()));
    buf.extend_from_slice(parts.sealed);
    let opened = opener.open_in_place(&parts.nonce, aad, &mut buf[..]);
    let plaintext_len = opened.map_err(|_| CryptoError::SealOpen)?.len();
    buf.truncate(plaintext_len);
    Ok(buf)
}

pub mod mlkem {
    //! A sealed box to a static ML-KEM-1024 key: an encapsulation to the recipient's encapsulation
    //! key, HKDF-SHA384 over the shared key, keyed by a caller-chosen domain, and AES-256-GCM over
    //! the plaintext with the caller's AAD. Wire format version 2: version, KEM ciphertext, nonce,
    //! ciphertext, tag. Every operation refuses unless the profile admits ML-KEM-1024, HKDF-SHA384
    //! and AES-256-GCM. Assurance that the owner of an encapsulation key the caller did not
    //! generate holds its decapsulation key (RM3) is the integrator's job: `docs/profiles.md`
    //! section 4, item 37.
    pub use crypto_profile::sealbox_wire::{HEADER_LEN_MLKEM, KEM_CIPHERTEXT_LEN, VERSION_MLKEM};

    use super::{
        AEAD, KDF, KEY_LEN, NONCE_LEN, SealedBlob, aead_key, assert_fips_module, check_domain,
        check_plaintext, kdf_spec,
    };
    use crate::kem::{DecapsulationKey, EncapsulationKey};
    use crate::{Admitted, CryptoError};
    use crypto_profile::KemAlgorithm;
    use crypto_profile::sealbox_wire::{parse_blob_mlkem, sealed_len_mlkem};
    use zeroize::Zeroizing;

    const KDF_SUITE: &[u8] = b" ml-kem-1024 hkdf-sha384 aes-256-gcm";
    const KEM: KemAlgorithm = KemAlgorithm::MlKem1024;

    fn admit(a: &Admitted) -> Result<(), CryptoError> {
        a.admit_kem(KEM)?;
        a.admit_kdf(KDF)?;
        a.admit_aead(AEAD)
    }

    fn check_recipient(algorithm: KemAlgorithm) -> Result<(), CryptoError> {
        if algorithm != KEM {
            return Err(CryptoError::SealKemAlgorithm { algorithm });
        }
        Ok(())
    }

    fn kdf_info(domain: &[u8], ciphertext: &[u8], recipient: &EncapsulationKey) -> Vec<u8> {
        let ek = recipient.as_bytes();
        let mut info =
            Vec::with_capacity(domain.len() + KDF_SUITE.len() + ciphertext.len() + ek.len());
        info.extend_from_slice(domain);
        info.extend_from_slice(KDF_SUITE);
        info.extend_from_slice(ciphertext);
        info.extend_from_slice(ek);
        info
    }

    /// Seals a non-empty `plaintext` to the ML-KEM-1024 key `recipient` under a non-empty
    /// `domain`, authenticating `aad`. Refuses, in this order: outside FIPS mode
    /// (`CryptoError::NotFips`); a profile that does not admit ML-KEM-1024, HKDF-SHA384 and
    /// AES-256-GCM (`CryptoError::NotInProfile`); a `recipient` of another parameter set
    /// (`CryptoError::SealKemAlgorithm`); an empty `domain` (`CryptoError::SealDomainEmpty`); an
    /// empty `plaintext` (`CryptoError::SealPlaintext`); then whatever
    /// [`EncapsulationKey::encapsulate`] refuses, a key made under another profile or options
    /// (`CryptoError::KemBindingMismatch`) first; a module failure of the key derivation
    /// (`CryptoError::Primitive`); then the AEAD's refusals: a plaintext over AES-256-GCM's limit
    /// (`CryptoError::AeadPlaintextLength`), then `AeadLimit`, `AeadSeal` or `Random`.
    pub fn seal(
        a: &Admitted,
        recipient: &EncapsulationKey,
        domain: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<SealedBlob, CryptoError> {
        assert_fips_module()
            .and_then(|()| admit(a))
            .and_then(|()| check_recipient(recipient.algorithm()))
            .and_then(|()| check_domain(domain))
            .and_then(|()| check_plaintext(plaintext))?;
        let (ciphertext, shared) = recipient.encapsulate(a)?;
        let info = kdf_info(domain, &ciphertext, recipient);
        let okm = shared.derive(a, &kdf_spec(domain, &info), KEY_LEN)?;
        let sealer = aead_key(a, okm.as_bytes())?;
        let mut out = Zeroizing::new(Vec::with_capacity(sealed_len_mlkem(plaintext.len())));
        out.push(VERSION_MLKEM);
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(&[0u8; NONCE_LEN]);
        out.extend_from_slice(plaintext);
        let (head, body) = out.split_at_mut(HEADER_LEN_MLKEM);
        let (nonce, tag) = sealer.seal_in_place(aad, body)?;
        head[1 + KEM_CIPHERTEXT_LEN..].copy_from_slice(&nonce);
        out.extend_from_slice(&tag);
        Ok(SealedBlob(std::mem::take(&mut *out)))
    }

    /// Opens a version-2 blob sealed to `recipient`'s encapsulation key under `domain` and `aad`.
    /// Refuses outside FIPS mode, then a profile that does not admit ML-KEM-1024, HKDF-SHA384 and
    /// AES-256-GCM, then a `recipient` of another parameter set
    /// (`CryptoError::SealKemAlgorithm`), then an empty `domain` (`CryptoError::SealDomainEmpty`),
    /// before reading the blob. Then the blob: an empty blob is `CryptoError::SealBlob`, a first
    /// byte other than 2 is `CryptoError::SealVersion`, and a blob shorter than 1598 bytes is
    /// `CryptoError::SealBlob`. Only then does decapsulation run, and it refuses a key made under another profile or options
    /// (`CryptoError::KemBindingMismatch`). Any tampering the framing does not catch, a tampered
    /// KEM ciphertext included, is `CryptoError::SealOpen`.
    pub fn open(
        a: &Admitted,
        recipient: &DecapsulationKey,
        domain: &[u8],
        aad: &[u8],
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let ek = recipient.encapsulation_key();
        let parts = assert_fips_module()
            .and_then(|()| admit(a))
            .and_then(|()| check_recipient(ek.algorithm()))
            .and_then(|()| check_domain(domain))
            .and_then(|()| parse_blob_mlkem(blob))?;
        let shared = recipient.decapsulate(a, parts.kem_ciphertext)?;
        let info = kdf_info(domain, parts.kem_ciphertext, ek);
        let okm = shared.derive(a, &kdf_spec(domain, &info), KEY_LEN)?;
        let opener = aead_key(a, okm.as_bytes())?;
        let mut buf = Zeroizing::new(Vec::with_capacity(parts.sealed.len()));
        buf.extend_from_slice(parts.sealed);
        let opened = opener.open_in_place(&parts.nonce, aad, &mut buf[..]);
        let plaintext_len = opened.map_err(|_| CryptoError::SealOpen)?.len();
        buf.truncate(plaintext_len);
        Ok(buf)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::kdf::Spec;
        use crate::{Algorithm, Options, Profile};
        use crypto_profile::conformance::__hex;
        use crypto_profile::conformance::vectors::sealbox::mlkem as kat;
        use crypto_profile::sealbox_wire::MIN_BLOB_LEN_MLKEM;
        use crypto_profile::{AeadAlgorithm, KdfAlgorithm};

        const K: KemAlgorithm = KemAlgorithm::MlKem1024;
        const DOMAIN: &[u8] = b"sealbox-mlkem-test-domain";
        const AAD: &[u8] = b"sealbox-mlkem-test-aad";
        const TOKEN: &[u8] = b"sealbox-mlkem-plaintext-sentinel-0123456789";

        fn fips() -> Admitted {
            crate::admit(Profile::Fips1403, Options::default())
        }

        fn under(p: Profile) -> Admitted {
            crate::admit(p, Options::default())
        }

        fn key(a: &Admitted) -> DecapsulationKey {
            DecapsulationKey::generate(a, K).unwrap()
        }

        fn unhex(s: &str) -> Vec<u8> {
            __hex::decode(s).unwrap()
        }

        fn kat_key() -> DecapsulationKey {
            DecapsulationKey::from_bytes(&fips(), K, &unhex(kat::DECAPSULATION_KEY_HEX)).unwrap()
        }

        fn not_in_profile(profile: Profile, algorithm: Algorithm) -> CryptoError {
            CryptoError::NotInProfile { profile, algorithm }
        }

        fn sealed(a: &Admitted, dk: &DecapsulationKey) -> Vec<u8> {
            seal(a, dk.encapsulation_key(), DOMAIN, AAD, TOKEN)
                .unwrap()
                .into_bytes()
        }

        fn refusal(dk: &DecapsulationKey, blob: &[u8]) -> CryptoError {
            open(&fips(), dk, DOMAIN, AAD, blob).unwrap_err()
        }

        #[test]
        fn round_trips_under_every_admitting_profile() {
            for p in [
                Profile::Cnsa2,
                Profile::Fips1403,
                Profile::Preferred,
                Profile::Unrestricted,
            ] {
                let a = under(p);
                let dk = key(&a);
                let blob = seal(&a, dk.encapsulation_key(), DOMAIN, AAD, TOKEN).unwrap();
                assert_eq!(blob.as_bytes().len(), sealed_len_mlkem(TOKEN.len()), "{p}");
                assert_eq!(blob.0.capacity(), blob.0.len(), "{p}");
                assert_eq!(blob.as_bytes()[0], VERSION_MLKEM, "{p}");
                let opened = open(&a, &dk, DOMAIN, AAD, blob.as_bytes()).unwrap();
                assert_eq!(opened.as_slice(), TOKEN, "{p}");
                assert_eq!(
                    opened.capacity(),
                    blob.as_bytes().len() - HEADER_LEN_MLKEM,
                    "{p}"
                );
            }
        }

        #[test]
        fn refuses_under_profiles_without_ml_kem_1024() {
            let unrestricted = under(Profile::Unrestricted);
            let dk = key(&unrestricted);
            let blob = sealed(&unrestricted, &dk);
            for p in [
                Profile::Bsi,
                Profile::Cnsa1,
                Profile::Fips1402,
                Profile::Kcmvp,
            ] {
                let a = under(p);
                let refused = not_in_profile(p, Algorithm::Kem(K));
                assert_eq!(
                    seal(&a, dk.encapsulation_key(), DOMAIN, AAD, TOKEN).err(),
                    Some(refused),
                    "{p}"
                );
                assert_eq!(
                    open(&a, &dk, DOMAIN, AAD, &blob).err(),
                    Some(refused),
                    "{p}"
                );
            }
        }

        #[test]
        fn refusal_order() {
            let dk = key(&fips());
            let ek = dk.encapsulation_key();
            let no_kdf = fips().without(Algorithm::Kdf(KDF));
            let refused = not_in_profile(Profile::Fips1403, Algorithm::Kdf(KDF));
            assert_eq!(seal(&no_kdf, ek, b"", b"", b"").err(), Some(refused));
            assert_eq!(open(&no_kdf, &dk, b"", b"", b"").err(), Some(refused));

            let aes = AeadAlgorithm::Aes256Gcm;
            let no_aead = fips().without(Algorithm::Aead(aes));
            let refused = not_in_profile(Profile::Fips1403, Algorithm::Aead(aes));
            assert_eq!(seal(&no_aead, ek, b"", b"", b"").err(), Some(refused));
            assert_eq!(open(&no_aead, &dk, b"", b"", b"").err(), Some(refused));

            let neither = fips()
                .without(Algorithm::Kdf(KDF))
                .without(Algorithm::Aead(aes));
            let refused = not_in_profile(Profile::Fips1403, Algorithm::Kdf(KDF));
            assert_eq!(seal(&neither, ek, b"", b"", b"").err(), Some(refused));
            assert_eq!(open(&neither, &dk, b"", b"", b"").err(), Some(refused));

            let unrestricted = under(Profile::Unrestricted);
            let dk768 = DecapsulationKey::generate(&unrestricted, KemAlgorithm::MlKem768).unwrap();
            let refused = CryptoError::SealKemAlgorithm {
                algorithm: KemAlgorithm::MlKem768,
            };
            assert_eq!(
                seal(&unrestricted, dk768.encapsulation_key(), b"", b"", b"").err(),
                Some(refused)
            );
            assert_eq!(
                open(&unrestricted, &dk768, b"", b"", b"").err(),
                Some(refused)
            );

            let cnsa1 = under(Profile::Cnsa1);
            let refused = not_in_profile(Profile::Cnsa1, Algorithm::Kem(K));
            assert_eq!(
                seal(&cnsa1, dk768.encapsulation_key(), b"", b"", b"").err(),
                Some(refused)
            );
            assert_eq!(open(&cnsa1, &dk768, b"", b"", b"").err(), Some(refused));

            assert_eq!(
                seal(&fips(), ek, b"", b"", b"").err(),
                Some(CryptoError::SealDomainEmpty)
            );
            assert_eq!(
                open(&fips(), &dk, b"", b"", b"").err(),
                Some(CryptoError::SealDomainEmpty)
            );
            assert_eq!(
                seal(&fips(), ek, DOMAIN, b"", b"").err(),
                Some(CryptoError::SealPlaintext)
            );
            assert_eq!(
                open(&fips(), &dk, DOMAIN, b"", b"").err(),
                Some(CryptoError::SealBlob)
            );
        }

        #[test]
        fn domain_aad_and_recipient_separate() {
            let dk = key(&fips());
            let blob = sealed(&fips(), &dk);
            assert_eq!(
                open(&fips(), &dk, b"another domain", AAD, &blob).err(),
                Some(CryptoError::SealOpen)
            );
            assert_eq!(
                open(&fips(), &dk, DOMAIN, b"another aad", &blob).err(),
                Some(CryptoError::SealOpen)
            );
            assert_eq!(refusal(&key(&fips()), &blob), CryptoError::SealOpen);
        }

        #[test]
        fn opens_with_a_reloaded_key() {
            let dk = key(&fips());
            let blob = sealed(&fips(), &dk);
            let reloaded = DecapsulationKey::from_bytes(&fips(), K, &dk.to_bytes()).unwrap();
            assert_eq!(
                open(&fips(), &reloaded, DOMAIN, AAD, &blob)
                    .unwrap()
                    .as_slice(),
                TOKEN
            );
            let ek = EncapsulationKey::from_bytes(&fips(), K, dk.encapsulation_key().as_bytes())
                .unwrap();
            let blob = seal(&fips(), &ek, DOMAIN, AAD, TOKEN).unwrap();
            assert_eq!(
                open(&fips(), &reloaded, DOMAIN, AAD, blob.as_bytes())
                    .unwrap()
                    .as_slice(),
                TOKEN
            );
        }

        #[test]
        fn empty_aad_binds() {
            let dk = key(&fips());
            let blob = seal(&fips(), dk.encapsulation_key(), DOMAIN, b"", TOKEN).unwrap();
            assert_eq!(
                open(&fips(), &dk, DOMAIN, b"", blob.as_bytes())
                    .unwrap()
                    .as_slice(),
                TOKEN
            );
            assert_eq!(
                open(&fips(), &dk, DOMAIN, b"x", blob.as_bytes()).err(),
                Some(CryptoError::SealOpen)
            );
        }

        #[test]
        fn a_key_from_another_profile_is_refused() {
            let unrestricted = under(Profile::Unrestricted);
            let cnsa2 = under(Profile::Cnsa2);
            let dk = key(&unrestricted);
            let blob = sealed(&unrestricted, &dk);
            let refused = CryptoError::KemBindingMismatch {
                bound: Profile::Unrestricted,
                bound_options: Options::default(),
                given: Profile::Cnsa2,
                given_options: Options::default(),
            };
            assert_eq!(
                seal(&cnsa2, dk.encapsulation_key(), DOMAIN, AAD, TOKEN).err(),
                Some(refused)
            );
            assert_eq!(open(&cnsa2, &dk, DOMAIN, AAD, &blob).err(), Some(refused));
        }

        #[test]
        fn other_parameter_sets_are_refused() {
            let unrestricted = under(Profile::Unrestricted);
            for algorithm in [KemAlgorithm::MlKem768, KemAlgorithm::MlKem512] {
                let dk = DecapsulationKey::generate(&unrestricted, algorithm).unwrap();
                let blob = sealed(&unrestricted, &key(&unrestricted));
                let refused = CryptoError::SealKemAlgorithm { algorithm };
                assert_eq!(
                    seal(&unrestricted, dk.encapsulation_key(), DOMAIN, AAD, TOKEN).err(),
                    Some(refused)
                );
                assert_eq!(
                    open(&unrestricted, &dk, DOMAIN, AAD, &blob).err(),
                    Some(refused)
                );
            }
        }

        #[test]
        fn one_byte_plaintext_round_trips() {
            let dk = key(&fips());
            let blob = seal(&fips(), dk.encapsulation_key(), DOMAIN, AAD, b"z").unwrap();
            assert_eq!(blob.as_bytes().len(), 1598);
            assert_eq!(blob.as_bytes().len(), MIN_BLOB_LEN_MLKEM);
            assert_eq!(
                open(&fips(), &dk, DOMAIN, AAD, blob.as_bytes())
                    .unwrap()
                    .as_slice(),
                b"z"
            );
        }

        #[test]
        fn tampered_kem_ciphertext_fails_at_the_tag() {
            let dk = key(&fips());
            let blob = sealed(&fips(), &dk);
            for i in [1, KEM_CIPHERTEXT_LEN, HEADER_LEN_MLKEM - 1, blob.len() - 1] {
                let mut t = blob.clone();
                t[i] ^= 1;
                assert_eq!(refusal(&dk, &t), CryptoError::SealOpen, "{i}");
            }
        }

        #[test]
        fn short_and_long_blobs() {
            let dk = key(&fips());
            let blob = seal(&fips(), dk.encapsulation_key(), DOMAIN, AAD, b"z")
                .unwrap()
                .into_bytes();
            assert_eq!(refusal(&dk, &blob[..blob.len() - 1]), CryptoError::SealBlob);
            let mut long = blob.clone();
            long.push(0);
            assert_eq!(refusal(&dk, &long), CryptoError::SealOpen);
        }

        #[test]
        fn cross_version_refusal() {
            let v1_key = super::super::PrivateKey::generate(&fips()).unwrap();
            let v1_blob =
                super::super::seal(&fips(), v1_key.recipient(), DOMAIN, AAD, TOKEN).unwrap();
            let dk = key(&fips());
            assert_eq!(refusal(&dk, v1_blob.as_bytes()), CryptoError::SealVersion);
            let v2_blob = sealed(&fips(), &dk);
            assert_eq!(
                super::super::open(&fips(), &v1_key, DOMAIN, AAD, &v2_blob).err(),
                Some(CryptoError::SealVersion)
            );
        }

        #[test]
        fn a_non_canonical_ek_is_refused_before_any_seal() {
            let mut ek = key(&fips()).encapsulation_key().as_bytes().to_vec();
            ek[0] = 0x01;
            ek[1] = (ek[1] & 0xF0) | 0x0D;
            assert_eq!(
                EncapsulationKey::from_bytes(&fips(), K, &ek).err(),
                Some(CryptoError::KemEncapsulationKey { algorithm: K })
            );
        }

        #[test]
        fn kdf_inputs_reproduce_the_v2_layout() {
            let dk = kat_key();
            let blob = unhex(kat::BLOB_HEX);
            let ciphertext = &blob[1..1 + KEM_CIPHERTEXT_LEN];
            let info = kdf_info(kat::DOMAIN, ciphertext, dk.encapsulation_key());
            let mut expected = kat::DOMAIN.to_vec();
            expected.extend_from_slice(b" ml-kem-1024 hkdf-sha384 aes-256-gcm");
            expected.extend_from_slice(ciphertext);
            expected.extend_from_slice(dk.encapsulation_key().as_bytes());
            assert_eq!(info, expected);
            assert_eq!(info.capacity(), info.len());
            assert_eq!(
                kdf_spec(kat::DOMAIN, &info),
                Spec::Hkdf {
                    algorithm: KdfAlgorithm::HkdfSha384,
                    salt: Some(kat::DOMAIN),
                    info: &info,
                }
            );
        }

        #[test]
        fn known_answer_blob_opens() {
            let opened = open(
                &fips(),
                &kat_key(),
                kat::DOMAIN,
                kat::AAD,
                &unhex(kat::BLOB_HEX),
            )
            .unwrap();
            assert_eq!(opened.as_slice(), kat::PLAINTEXT);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecdh::StaticKey;
    use crate::{Options, Profile};
    use crypto_profile::conformance::__hex;
    use crypto_profile::conformance::vectors::sealbox as kat;
    use crypto_profile::sealbox_wire::MIN_BLOB_LEN;

    const DOMAIN: &[u8] = kat::DOMAIN;
    const KAT_PLAINTEXT: &[u8] = kat::PLAINTEXT;
    const KAT_NONCE: [u8; NONCE_LEN] = kat::NONCE;
    const TOKEN: &[u8] = b"sealbox-plaintext-sentinel-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-01234";

    fn fips() -> Admitted {
        crate::admit(Profile::Fips1403, Options::default())
    }

    fn kat_aad() -> Vec<u8> {
        kat::aad()
    }

    fn unhex(s: &str) -> Vec<u8> {
        __hex::decode(s).unwrap()
    }

    fn kat_recipient() -> PrivateKey {
        PrivateKey::from_pkcs8_der(&fips(), &unhex(kat::PRIVATE_KEY_PKCS8_HEX)).unwrap()
    }

    fn kat_ephemeral() -> Vec<u8> {
        unhex(kat::BLOB_HEX)[1..1 + EPHEMERAL_KEY_LEN].to_vec()
    }

    fn derive_key(shared: &[u8], ephemeral: &[u8], recipient: &PublicKey) -> aead::Key {
        let info = kdf_info(DOMAIN, ephemeral, recipient);
        let okm = crate::kdf::derive(&fips(), shared, &kdf_spec(DOMAIN, &info), KEY_LEN).unwrap();
        aead_key(&fips(), okm.as_bytes()).unwrap()
    }

    fn seal_with(key: &aead::Key) -> ([u8; NONCE_LEN], Vec<u8>) {
        let mut buf = KAT_PLAINTEXT.to_vec();
        let (nonce, tag) = key.seal_in_place(&kat_aad(), &mut buf).unwrap();
        buf.extend_from_slice(&tag);
        (nonce, buf)
    }

    fn open_with(key: &aead::Key, nonce: [u8; NONCE_LEN], sealed: &[u8]) -> Option<Vec<u8>> {
        let mut buf = sealed.to_vec();
        let n = key.open_in_place(&nonce, &kat_aad(), &mut buf).ok()?.len();
        buf.truncate(n);
        Some(buf)
    }

    fn agreed_key(private: &PrivateKey, ephemeral: &[u8], recipient: &PublicKey) -> aead::Key {
        let info = kdf_info(DOMAIN, ephemeral, recipient);
        let okm = private
            .agreement_key()
            .agree(ephemeral, &kdf_spec(DOMAIN, &info), KEY_LEN)
            .unwrap();
        aead_key(&fips(), okm.as_bytes()).unwrap()
    }

    #[test]
    fn the_kdf_inputs_for_a_domain_reproduce_the_v1_layout() {
        let recipient = kat_recipient();
        let ephemeral = kat_ephemeral();
        let info = kdf_info(kat::DOMAIN, &ephemeral, recipient.recipient());
        let mut expected = kat::DOMAIN.to_vec();
        expected.extend_from_slice(b" p384 hkdf-sha384 aes-256-gcm");
        expected.extend_from_slice(&ephemeral);
        expected.extend_from_slice(recipient.recipient().spki_der());
        assert_eq!(info, expected);
        assert_eq!(info.capacity(), info.len());
        assert_eq!(
            kdf_spec(kat::DOMAIN, &info),
            Spec::Hkdf {
                algorithm: KdfAlgorithm::HkdfSha384,
                salt: Some(kat::DOMAIN),
                info: &info,
            }
        );
    }

    #[test]
    fn only_a_32_byte_okm_makes_an_aes_256_gcm_key() {
        assert_eq!(KEY_LEN, 32);
        assert_eq!(
            aead_key(&fips(), &[7; KEY_LEN]).map(|k| k.algorithm()),
            Ok(AEAD)
        );
        for len in [KEY_LEN - 1, KEY_LEN + 1] {
            assert_eq!(
                aead_key(&fips(), &vec![7; len]).err(),
                Some(CryptoError::AeadKeyLength {
                    algorithm: AEAD,
                    bytes: len
                })
            );
        }
    }

    #[test]
    fn a_blob_sealed_under_one_domain_does_not_open_under_another() {
        let key = PrivateKey::generate(&fips()).unwrap();
        let blob = seal(&fips(), key.recipient(), b"domain-a", b"aad", b"secret").unwrap();
        assert!(matches!(
            open(&fips(), &key, b"domain-b", b"aad", blob.as_bytes()),
            Err(CryptoError::SealOpen)
        ));
    }

    #[test]
    fn an_empty_domain_is_refused_by_seal_and_by_open() {
        let key = PrivateKey::generate(&fips()).unwrap();
        assert!(matches!(
            seal(&fips(), key.recipient(), b"", b"aad", b"secret"),
            Err(CryptoError::SealDomainEmpty)
        ));
        let blob = seal(&fips(), key.recipient(), DOMAIN, b"aad", b"secret").unwrap();
        assert!(matches!(
            open(&fips(), &key, b"", b"aad", blob.as_bytes()),
            Err(CryptoError::SealDomainEmpty)
        ));
        assert!(matches!(
            open(&fips(), &key, b"", b"aad", b""),
            Err(CryptoError::SealDomainEmpty)
        ));
    }

    #[test]
    fn a_profile_without_p384_ecdh_hkdf_sha384_and_aes_256_gcm_is_refused_before_any_input_rule() {
        let key = PrivateKey::generate(&fips()).unwrap();
        let blob = seal(&fips(), key.recipient(), DOMAIN, b"aad", b"secret").unwrap();
        for p in [Profile::Bsi, Profile::Cnsa2, Profile::Kcmvp] {
            let a = crate::admit(p, Options::default());
            let refused = CryptoError::NotInProfile {
                profile: p,
                algorithm: crate::Algorithm::KeyAgreement(AGREEMENT),
            };
            assert_eq!(
                seal(&a, key.recipient(), b"", b"aad", b"").err(),
                Some(refused)
            );
            assert_eq!(open(&a, &key, b"", b"aad", b"").err(), Some(refused));
            assert_eq!(
                open(&a, &key, DOMAIN, b"aad", blob.as_bytes()).err(),
                Some(refused)
            );
        }
        let no_kdf = fips().without(crate::Algorithm::Kdf(KDF));
        let refused = CryptoError::NotInProfile {
            profile: Profile::Fips1403,
            algorithm: crate::Algorithm::Kdf(KDF),
        };
        assert_eq!(
            seal(&no_kdf, key.recipient(), b"", b"", b"").err(),
            Some(refused)
        );
        assert_eq!(open(&no_kdf, &key, b"", b"", b"").err(), Some(refused));
        let no_aead = fips().without(crate::Algorithm::Aead(AEAD));
        assert!(no_aead.key_agreements().contains(&AGREEMENT) && no_aead.kdfs().contains(&KDF));
        let refused = CryptoError::NotInProfile {
            profile: Profile::Fips1403,
            algorithm: crate::Algorithm::Aead(AEAD),
        };
        assert_eq!(
            seal(&no_aead, key.recipient(), b"", b"", b"").err(),
            Some(refused)
        );
        assert_eq!(open(&no_aead, &key, b"", b"", b"").err(), Some(refused));
        assert_eq!(
            open(&no_aead, &key, DOMAIN, b"aad", blob.as_bytes()).err(),
            Some(refused)
        );
        assert_eq!(PrivateKey::generate(&no_aead).err(), Some(refused));
        assert_eq!(
            PrivateKey::from_pkcs8_der(&no_aead, &unhex(kat::PRIVATE_KEY_PKCS8_HEX)).err(),
            Some(refused)
        );
        for p in [
            Profile::Unrestricted,
            Profile::Preferred,
            Profile::Cnsa1,
            Profile::Fips1403,
            Profile::Fips1402,
        ] {
            let a = crate::admit(p, Options::default());
            let blob = seal(&a, key.recipient(), DOMAIN, b"aad", TOKEN).unwrap();
            assert_eq!(
                open(&a, &key, DOMAIN, b"aad", blob.as_bytes())
                    .unwrap()
                    .as_slice(),
                TOKEN,
                "{p}"
            );
        }
    }

    #[test]
    fn an_empty_plaintext_is_refused_so_every_sealed_blob_can_open() {
        let key = PrivateKey::generate(&fips()).unwrap();
        assert!(matches!(
            seal(&fips(), key.recipient(), b"d", b"", b""),
            Err(CryptoError::SealPlaintext)
        ));
    }

    #[test]
    fn a_sealed_blob_is_built_at_exact_capacity_and_opens_to_itself() {
        let key = PrivateKey::generate(&fips()).unwrap();
        let blob = seal(&fips(), key.recipient(), DOMAIN, b"aad", TOKEN).unwrap();
        assert_eq!(blob.as_bytes().len(), sealed_len(TOKEN.len()));
        assert_eq!(blob.0.capacity(), blob.0.len());
        assert_eq!(blob.as_bytes()[0], VERSION);
        let opened = open(&fips(), &key, DOMAIN, b"aad", blob.as_bytes()).unwrap();
        assert!(opened.as_slice() == TOKEN);
        assert_eq!(opened.capacity(), blob.as_bytes().len() - HEADER_LEN);
        assert_eq!(
            format!("{blob:?}"),
            format!("SealedBlob(<{} bytes>)", blob.as_bytes().len())
        );
        let copy = blob.as_bytes().to_vec();
        assert_eq!(blob.into_bytes(), copy);
    }

    #[test]
    fn opens_the_v1_known_answer_blob() {
        let opened = open(
            &fips(),
            &kat_recipient(),
            DOMAIN,
            &kat_aad(),
            &unhex(kat::BLOB_HEX),
        )
        .unwrap();
        assert!(opened.as_slice() == KAT_PLAINTEXT);
    }

    #[test]
    fn the_derived_key_matches_a_known_answer_for_a_fixed_shared_secret() {
        let recipient = kat_recipient();
        let key = derive_key(&[0x33; 48], &kat_ephemeral(), recipient.recipient());
        assert_eq!(
            open_with(&key, KAT_NONCE, &unhex(kat::FIXED_SHARED_CT_HEX)).as_deref(),
            Some(KAT_PLAINTEXT)
        );
    }

    #[test]
    fn a_different_shared_secret_with_the_same_public_inputs_derives_a_different_key() {
        let recipient = kat_recipient();
        let ephemeral = kat_ephemeral();
        let derive = |shared: &[u8]| derive_key(shared, &ephemeral, recipient.recipient());
        let (nonce, ct) = seal_with(&derive(&[0x33; 48]));
        assert_eq!(
            open_with(&derive(&[0x33; 48]), nonce, &ct).as_deref(),
            Some(KAT_PLAINTEXT)
        );
        for other in [[0x34u8; 48], [0u8; 48]] {
            assert_eq!(open_with(&derive(&other), nonce, &ct), None);
        }
    }

    #[test]
    fn a_key_agreed_by_another_recipient_private_key_does_not_open() {
        let recipient = PrivateKey::generate(&fips()).unwrap();
        let intruder = PrivateKey::generate(&fips()).unwrap();
        let ephemeral = StaticKey::generate(&fips(), AGREEMENT).unwrap();
        let point = ephemeral.public_key();
        let right = agreed_key(&recipient, point, recipient.recipient());
        let wrong = agreed_key(&intruder, point, recipient.recipient());
        let (nonce, ct) = seal_with(&right);
        assert_eq!(
            open_with(&right, nonce, &ct).as_deref(),
            Some(KAT_PLAINTEXT)
        );
        assert_eq!(open_with(&wrong, nonce, &ct), None);
    }

    #[test]
    fn each_tampered_field_is_refused_with_its_own_error() {
        let key = PrivateKey::generate(&fips()).unwrap();
        let blob = seal(&fips(), key.recipient(), DOMAIN, b"aad", TOKEN).unwrap();
        let b = blob.as_bytes();
        let refused = |bytes: &[u8]| match open(&fips(), &key, DOMAIN, b"aad", bytes) {
            Ok(_) => panic!("a tampered blob opened"),
            Err(e) => e,
        };
        let mut v2 = b.to_vec();
        v2[0] = 2;
        assert!(matches!(refused(&v2), CryptoError::SealVersion));
        let mut off_curve = b.to_vec();
        off_curve[2..1 + EPHEMERAL_KEY_LEN].fill(0);
        assert!(matches!(refused(&off_curve), CryptoError::SealEphemeralKey));
        for i in [1 + EPHEMERAL_KEY_LEN, HEADER_LEN, b.len() - 1] {
            let mut t = b.to_vec();
            t[i] ^= 1;
            assert!(matches!(refused(&t), CryptoError::SealOpen), "{i}");
        }
        assert!(matches!(
            refused(&b[..MIN_BLOB_LEN - 1]),
            CryptoError::SealBlob
        ));
        assert!(matches!(
            open(&fips(), &key, DOMAIN, b"aaD", b),
            Err(CryptoError::SealOpen)
        ));
    }
}
