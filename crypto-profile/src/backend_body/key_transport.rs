//! RSA-OAEP key transport (RFC 8017 §7.1) under a profile: the key a sender wraps, with a public
//! key, for the holder of the private key. Keys are not bound to a profile (as in `signature`):
//! each constructor admits the variant at load, and `encrypt` and `decrypt` admit it again.
//!
//! The variants, their SHA-1 members and their approval are described at
//! [`KeyTransportAlgorithm`](crate::KeyTransportAlgorithm). The label is always empty.
use super::pkcs8;
use super::signature::rsa_public_key_is;
use crate::{Admitted, CryptoError, KeyTransportAlgorithm as K};
use aws_lc_rs::rsa::{
    OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OAEP_SHA384_MGF1SHA384, OAEP_SHA512_MGF1SHA512,
    OaepAlgorithm, OaepPrivateDecryptingKey, OaepPublicEncryptingKey, PrivateDecryptingKey,
    PublicEncryptingKey, PublicKeyComponents,
};
use aws_lc_rs::signature as sig;
use crypto_profile::Algorithm;
use std::fmt;
use zeroize::Zeroizing;

fn oaep(k: K) -> Result<&'static OaepAlgorithm, CryptoError> {
    match k {
        K::RsaOaep2048Sha1 | K::RsaOaep3072Sha1 | K::RsaOaep4096Sha1 => Ok(&OAEP_SHA1_MGF1SHA1),
        K::RsaOaep2048Sha256 | K::RsaOaep3072Sha256 | K::RsaOaep4096Sha256 => {
            Ok(&OAEP_SHA256_MGF1SHA256)
        }
        K::RsaOaep2048Sha384 | K::RsaOaep3072Sha384 | K::RsaOaep4096Sha384 => {
            Ok(&OAEP_SHA384_MGF1SHA384)
        }
        K::RsaOaep2048Sha512 | K::RsaOaep3072Sha512 | K::RsaOaep4096Sha512 => {
            Ok(&OAEP_SHA512_MGF1SHA512)
        }
        _ => Err(CryptoError::Unavailable(Algorithm::KeyTransport(k))),
    }
}

fn public_error(k: K) -> CryptoError {
    CryptoError::KeyTransportPublicKey { algorithm: k }
}

fn private_error(k: K) -> CryptoError {
    CryptoError::KeyTransportPrivateKey { algorithm: k }
}

fn bits(k: K) -> Result<u32, CryptoError> {
    u32::try_from(k.modulus_bits())
        .map_err(|_| CryptoError::Unavailable(Algorithm::KeyTransport(k)))
}

/// An RSA public key for one RSA-OAEP variant. `Debug` prints the variant only.
pub struct PublicKey {
    alg: K,
    key: OaepPublicEncryptingKey,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({}, ..)", self.alg)
    }
}

impl PublicKey {
    fn held(alg: K, key: PublicEncryptingKey) -> Result<PublicKey, CryptoError> {
        let key = OaepPublicEncryptingKey::new(key).map_err(|_| public_error(alg))?;
        Ok(PublicKey { alg, key })
    }

    /// Loads a DER RFC 5280 §4.1.2.7 SubjectPublicKeyInfo of variant `alg`. Refuses, in this
    /// order, a variant `admitted` does not admit (`Admitted::admit_key_transport`); then, with
    /// `CryptoError::KeyTransportPublicKey`, anything but exactly one SubjectPublicKeyInfo with
    /// `rsaEncryption` and NULL parameters (so never `id-RSASSA-PSS`) and nothing after it, whose
    /// modulus is exactly `alg`'s bit length and whose public exponent is 65537, or a key the
    /// module refuses.
    pub fn from_spki_der(
        admitted: &Admitted,
        alg: K,
        der: &[u8],
    ) -> Result<PublicKey, CryptoError> {
        admitted.admit_key_transport(alg)?;
        let raw = pkcs8::rsa_spki_public_key(der).ok_or_else(|| public_error(alg))?;
        if !rsa_public_key_is(raw, bits(alg)?) {
            return Err(public_error(alg));
        }
        let key = PublicEncryptingKey::from_der(der).map_err(|_| public_error(alg))?;
        PublicKey::held(alg, key)
    }

    /// Loads a raw RFC 8017 A.1.1 `RSAPublicKey`, the form `signature::KeyPair::public_key`
    /// returns, of variant `alg`: [`PublicKey::from_spki_der`]'s refusals, with the same checks on
    /// the modulus and exponent.
    pub fn from_rsa_public_key(
        admitted: &Admitted,
        alg: K,
        der: &[u8],
    ) -> Result<PublicKey, CryptoError> {
        admitted.admit_key_transport(alg)?;
        if !rsa_public_key_is(der, bits(alg)?) {
            return Err(public_error(alg));
        }
        let parsed = sig::RsaSubjectPublicKey::from_der(der).map_err(|_| public_error(alg))?;
        let components = PublicKeyComponents {
            n: parsed.modulus().big_endian_without_leading_zero(),
            e: parsed.exponent().big_endian_without_leading_zero(),
        };
        let key: PublicEncryptingKey = components.try_into().map_err(|_| public_error(alg))?;
        PublicKey::held(alg, key)
    }

    /// The key's variant.
    pub fn algorithm(&self) -> K {
        self.alg
    }
}

/// An RSA private key for one RSA-OAEP variant. `Debug` prints the variant only.
pub struct PrivateKey {
    alg: K,
    key: OaepPrivateDecryptingKey,
    public: PublicKey,
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrivateKey({}, ..)", self.alg)
    }
}

impl PrivateKey {
    /// Loads a DER RFC 5958 §2 PrivateKeyInfo of variant `alg`. Refuses, in this order, a variant
    /// `admitted` does not admit (`Admitted::admit_key_transport`); then, with
    /// `CryptoError::KeyTransportPrivateKey`, any structure `signature::KeyPair::from_pkcs8_der`
    /// refuses for an RSA key: version v1, `rsaEncryption` with NULL parameters, a two-prime
    /// RFC 8017 A.1.2 `RSAPrivateKey` whose modulus is exactly `alg`'s bit length and whose public
    /// exponent is 65537, and nothing after it; or a key the module refuses.
    pub fn from_pkcs8_der(
        admitted: &Admitted,
        alg: K,
        der: &[u8],
    ) -> Result<PrivateKey, CryptoError> {
        admitted.admit_key_transport(alg)?;
        if !pkcs8::rsa(der, alg.modulus_bits()) {
            return Err(private_error(alg));
        }
        let key = PrivateDecryptingKey::from_pkcs8(der).map_err(|_| private_error(alg))?;
        let public = PublicKey::held(alg, key.public_key()).map_err(|_| private_error(alg))?;
        let key = OaepPrivateDecryptingKey::new(key).map_err(|_| private_error(alg))?;
        Ok(PrivateKey { alg, key, public })
    }

    /// The key's variant.
    pub fn algorithm(&self) -> K {
        self.alg
    }

    /// The public key of this private key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }
}

/// Encrypts `plaintext` under `key` with its variant's RSA-OAEP, an empty label, and the
/// variant's hash for both OAEP and MGF1. Refuses, in this order, a variant `admitted` does not
/// admit (`Admitted::admit_key_transport`); then a plaintext longer than the variant's
/// `max_plaintext_len` (`CryptoError::KeyTransportPlaintextLength`); then a failure of the
/// module (`CryptoError::Primitive`). The ciphertext is the modulus length.
pub fn encrypt(
    admitted: &Admitted,
    key: &PublicKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let alg = key.alg;
    admitted.admit_key_transport(alg)?;
    if plaintext.len() > alg.max_plaintext_len() {
        return Err(CryptoError::KeyTransportPlaintextLength {
            algorithm: alg,
            bytes: plaintext.len(),
        });
    }
    let mut out = vec![0; alg.ciphertext_len()];
    let n = key
        .key
        .encrypt(oaep(alg)?, plaintext, &mut out, None)
        .map_err(|_| CryptoError::Primitive)?
        .len();
    out.truncate(n);
    Ok(out)
}

/// Decrypts `ciphertext` under `key` with its variant's RSA-OAEP and an empty label. Refuses, in
/// this order, a variant `admitted` does not admit (`Admitted::admit_key_transport`); then every
/// other failure, whether a ciphertext of the wrong length, one that was altered, one made for
/// another key or label, or a module failure, with the one error
/// `CryptoError::KeyTransportDecrypt`. The plaintext is wiped on drop.
pub fn decrypt(
    admitted: &Admitted,
    key: &PrivateKey,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let alg = key.alg;
    admitted.admit_key_transport(alg)?;
    if ciphertext.len() != alg.ciphertext_len() {
        return Err(CryptoError::KeyTransportDecrypt);
    }
    let mut out = Zeroizing::new(vec![0; key.key.min_output_size()]);
    let n = key
        .key
        .decrypt(
            oaep(alg).map_err(|_| CryptoError::KeyTransportDecrypt)?,
            ciphertext,
            &mut out,
            None,
        )
        .map_err(|_| CryptoError::KeyTransportDecrypt)?
        .len();
    out.truncate(n);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Options, Profile, SignatureAlgorithm as S, admit, signature};
    use std::sync::OnceLock;

    fn unrestricted() -> Admitted {
        admit(Profile::Unrestricted, Options::default())
    }

    struct Fixture {
        pkcs8: Zeroizing<Vec<u8>>,
        raw: Vec<u8>,
    }

    fn generate(s: S) -> Fixture {
        let k = signature::KeyPair::generate(&unrestricted(), s).unwrap();
        Fixture {
            pkcs8: k.to_pkcs8_der().unwrap(),
            raw: k.public_key().to_vec(),
        }
    }

    fn fixture(bits: usize) -> &'static Fixture {
        static KEYS: OnceLock<[Fixture; 3]> = OnceLock::new();
        let keys = KEYS
            .get_or_init(|| [S::Rsa2048Sha384, S::Rsa3072Sha384, S::Rsa4096Sha384].map(generate));
        match bits {
            2048 => &keys[0],
            3072 => &keys[1],
            4096 => &keys[2],
            _ => panic!("{bits}"),
        }
    }

    fn other_2048() -> &'static Fixture {
        static KEY: OnceLock<Fixture> = OnceLock::new();
        KEY.get_or_init(|| generate(S::Rsa2048Sha384))
    }

    fn der_len(n: usize) -> Vec<u8> {
        match n {
            0..=0x7f => vec![n as u8],
            0x80..=0xff => vec![0x81, n as u8],
            _ => vec![0x82, (n >> 8) as u8, n as u8],
        }
    }

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend(der_len(value.len()));
        out.extend(value);
        out
    }

    const RSA_ENCRYPTION: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    const RSASSA_PSS: [u8; 13] = [
        0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
    ];

    fn spki_with(algorithm: &[u8], unused: u8, raw: &[u8]) -> Vec<u8> {
        let mut bits = vec![unused];
        bits.extend(raw);
        let mut body = algorithm.to_vec();
        body.extend(tlv(0x03, &bits));
        tlv(0x30, &body)
    }

    fn spki(raw: &[u8]) -> Vec<u8> {
        spki_with(&RSA_ENCRYPTION, 0, raw)
    }

    fn private(k: K) -> PrivateKey {
        PrivateKey::from_pkcs8_der(&unrestricted(), k, &fixture(k.modulus_bits()).pkcs8).unwrap()
    }

    fn public(k: K) -> PublicKey {
        PublicKey::from_rsa_public_key(&unrestricted(), k, &fixture(k.modulus_bits()).raw).unwrap()
    }

    #[test]
    fn round_trips_every_variant_through_every_public_constructor() {
        let u = unrestricted();
        for &k in K::ALL {
            let f = fixture(k.modulus_bits());
            let sk = private(k);
            let from_spki = PublicKey::from_spki_der(&u, k, &spki(&f.raw)).unwrap();
            for pk in [&public(k), &from_spki, sk.public_key()] {
                assert_eq!(pk.algorithm(), k);
                let ct = encrypt(&u, pk, b"transport key").unwrap();
                assert_eq!(ct.len(), k.ciphertext_len(), "{k}");
                assert_eq!(&**decrypt(&u, &sk, &ct).unwrap(), b"transport key", "{k}");
            }
            assert_eq!(sk.algorithm(), k);
        }
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let u = unrestricted();
        let k = K::RsaOaep2048Sha256;
        let ct = encrypt(&u, &public(k), b"").unwrap();
        assert!(decrypt(&u, &private(k), &ct).unwrap().is_empty());
    }

    #[test]
    fn modulus_must_match_the_variant() {
        let u = unrestricted();
        for (variant, bits) in [
            (K::RsaOaep2048Sha256, 3072),
            (K::RsaOaep3072Sha256, 2048),
            (K::RsaOaep3072Sha256, 4096),
            (K::RsaOaep4096Sha256, 3072),
        ] {
            let f = fixture(bits);
            assert_eq!(
                PrivateKey::from_pkcs8_der(&u, variant, &f.pkcs8).err(),
                Some(CryptoError::KeyTransportPrivateKey { algorithm: variant }),
                "{variant} {bits}"
            );
            assert_eq!(
                PublicKey::from_rsa_public_key(&u, variant, &f.raw).err(),
                Some(CryptoError::KeyTransportPublicKey { algorithm: variant }),
                "{variant} {bits}"
            );
            assert_eq!(
                PublicKey::from_spki_der(&u, variant, &spki(&f.raw)).err(),
                Some(CryptoError::KeyTransportPublicKey { algorithm: variant }),
                "{variant} {bits}"
            );
        }
    }

    #[test]
    fn a_key_off_by_one_bit_or_with_another_exponent_is_refused() {
        use super::super::signature::tests::{
            RSA_2049, RSA_3071, RSA_3073, RSA_4095, RSA_4097, RSA_E3, RSA_E65539, der,
        };
        use aws_lc_rs::signature::KeyPair as _;
        let u = unrestricted();
        for (variant, h) in [
            (K::RsaOaep2048Sha256, RSA_2049),
            (K::RsaOaep3072Sha256, RSA_3071),
            (K::RsaOaep3072Sha256, RSA_3073),
            (K::RsaOaep4096Sha256, RSA_4095),
            (K::RsaOaep4096Sha256, RSA_4097),
            (K::RsaOaep2048Sha256, RSA_E3),
            (K::RsaOaep2048Sha256, RSA_E65539),
        ] {
            let pkcs8 = der(h);
            let raw = sig::RsaKeyPair::from_pkcs8(&pkcs8)
                .unwrap()
                .public_key()
                .as_ref()
                .to_vec();
            assert_eq!(
                PrivateKey::from_pkcs8_der(&u, variant, &pkcs8).err(),
                Some(CryptoError::KeyTransportPrivateKey { algorithm: variant }),
                "{variant} {h:.16}"
            );
            assert_eq!(
                PublicKey::from_rsa_public_key(&u, variant, &raw).err(),
                Some(CryptoError::KeyTransportPublicKey { algorithm: variant }),
                "{variant} {h:.16}"
            );
            assert_eq!(
                PublicKey::from_spki_der(&u, variant, &spki(&raw)).err(),
                Some(CryptoError::KeyTransportPublicKey { algorithm: variant }),
                "{variant} {h:.16}"
            );
        }
    }

    #[test]
    fn pss_bound_spki_is_refused() {
        let k = K::RsaOaep2048Sha256;
        let raw = &fixture(2048).raw;
        assert_eq!(
            PublicKey::from_spki_der(&unrestricted(), k, &spki_with(&RSASSA_PSS, 0, raw)).err(),
            Some(CryptoError::KeyTransportPublicKey { algorithm: k })
        );
        assert!(PublicKey::from_spki_der(&unrestricted(), k, &spki(raw)).is_ok());
    }

    #[test]
    fn spki_must_be_exactly_one_rsa_encryption_key() {
        let k = K::RsaOaep2048Sha256;
        let raw = &fixture(2048).raw;
        let good = spki(raw);
        let mut trailing = good.clone();
        trailing.push(0);
        let mut no_params = RSA_ENCRYPTION[..13].to_vec();
        no_params[1] = 0x0b;
        let mut not_a_sequence = good.clone();
        not_a_sequence[0] = 0x31;
        let mut not_a_bit_string = good.clone();
        let bit_string = 4 + RSA_ENCRYPTION.len();
        not_a_bit_string[bit_string] = 0x04;
        assert_eq!(good[bit_string], 0x03);
        let cases = [
            ("trailing", trailing),
            ("unused bits", spki_with(&RSA_ENCRYPTION, 1, raw)),
            ("no parameters", spki_with(&no_params, 0, raw)),
            ("bare key", raw.clone()),
            ("empty", Vec::new()),
            ("truncated", good[..good.len() - 1].to_vec()),
            ("not a sequence", not_a_sequence),
            ("not a bit string", not_a_bit_string),
        ];
        for (name, der) in cases {
            assert_eq!(
                PublicKey::from_spki_der(&unrestricted(), k, &der).err(),
                Some(CryptoError::KeyTransportPublicKey { algorithm: k }),
                "{name}"
            );
        }
    }

    #[test]
    fn raw_public_key_refuses_an_spki_and_nothing() {
        let u = unrestricted();
        let k = K::RsaOaep2048Sha256;
        let raw = &fixture(2048).raw;
        assert!(PublicKey::from_rsa_public_key(&u, k, &spki(raw)).is_err());
        assert!(PublicKey::from_rsa_public_key(&u, k, &[]).is_err());
    }

    #[test]
    fn private_key_refuses_garbage() {
        let k = K::RsaOaep2048Sha256;
        let der = &fixture(2048).pkcs8;
        let mut trailing = der.to_vec();
        trailing.push(0);
        for bad in [Vec::new(), der[..der.len() - 1].to_vec(), trailing] {
            assert_eq!(
                PrivateKey::from_pkcs8_der(&unrestricted(), k, &bad).err(),
                Some(CryptoError::KeyTransportPrivateKey { algorithm: k })
            );
        }
    }

    #[test]
    fn every_decrypt_failure_is_one_error() {
        let u = unrestricted();
        let k = K::RsaOaep2048Sha256;
        let sk = private(k);
        let ct = encrypt(&u, &public(k), b"secret").unwrap();
        let wrong_key = PrivateKey::from_pkcs8_der(&u, k, &other_2048().pkcs8).unwrap();
        let mut flipped = ct.clone();
        flipped[10] ^= 1;
        let mut long = ct.clone();
        long.push(0);
        let cases = [
            ("wrong key", &wrong_key, ct.clone()),
            ("flipped byte", &sk, flipped),
            ("empty", &sk, Vec::new()),
            ("short", &sk, ct[..ct.len() - 1].to_vec()),
            ("long", &sk, long),
            ("zeros", &sk, vec![0; ct.len()]),
            ("ones", &sk, vec![0xff; ct.len()]),
        ];
        for (name, key, bad) in cases {
            assert_eq!(
                decrypt(&u, key, &bad).err(),
                Some(CryptoError::KeyTransportDecrypt),
                "{name}"
            );
        }
        assert!(decrypt(&u, &sk, &ct).is_ok());
    }

    #[test]
    fn plaintext_length_boundary() {
        let u = unrestricted();
        for &k in K::ALL {
            let max = k.max_plaintext_len();
            let (pk, sk) = (public(k), private(k));
            let plaintext = vec![0xa5; max];
            let ct = encrypt(&u, &pk, &plaintext).unwrap();
            assert_eq!(*decrypt(&u, &sk, &ct).unwrap(), plaintext, "{k}");
            assert_eq!(
                encrypt(&u, &pk, &vec![0xa5; max + 1]),
                Err(CryptoError::KeyTransportPlaintextLength {
                    algorithm: k,
                    bytes: max + 1
                }),
                "{k}"
            );
        }
    }

    #[test]
    fn the_label_is_empty() {
        let u = unrestricted();
        let k = K::RsaOaep2048Sha256;
        let sk = private(k);
        let direct = OaepPublicEncryptingKey::new(
            PublicEncryptingKey::from_der(&spki(&fixture(2048).raw)).unwrap(),
        )
        .unwrap();
        let mut out = vec![0; k.ciphertext_len()];
        let labeled = direct
            .encrypt(&OAEP_SHA256_MGF1SHA256, b"secret", &mut out, Some(b"label"))
            .unwrap()
            .to_vec();
        assert_eq!(
            decrypt(&u, &sk, &labeled).err(),
            Some(CryptoError::KeyTransportDecrypt)
        );
        let unlabeled = direct
            .encrypt(&OAEP_SHA256_MGF1SHA256, b"secret", &mut out, None)
            .unwrap()
            .to_vec();
        assert_eq!(&**decrypt(&u, &sk, &unlabeled).unwrap(), b"secret");
    }

    #[test]
    fn the_hash_is_the_variants() {
        let u = unrestricted();
        let sk = private(K::RsaOaep2048Sha256);
        let other = public(K::RsaOaep2048Sha384);
        let ct = encrypt(&u, &other, b"secret").unwrap();
        assert_eq!(
            decrypt(&u, &sk, &ct).err(),
            Some(CryptoError::KeyTransportDecrypt)
        );
    }

    #[test]
    fn refusal_order() {
        let u = unrestricted();
        let k = K::RsaOaep2048Sha1;
        let (pk, sk) = (public(k), private(k));
        let ct = encrypt(&u, &pk, b"x").unwrap();
        let preferred = admit(Profile::Preferred, Options::default());
        let outside = CryptoError::NotInProfile {
            profile: Profile::Preferred,
            algorithm: Algorithm::KeyTransport(k),
        };
        let long = vec![0; k.max_plaintext_len() + 1];
        assert_eq!(encrypt(&preferred, &pk, &long), Err(outside.clone()));
        assert_eq!(
            decrypt(&preferred, &sk, &ct[1..]).err(),
            Some(outside.clone())
        );
        assert_eq!(decrypt(&preferred, &sk, &ct).err(), Some(outside.clone()));
        assert_eq!(
            PublicKey::from_rsa_public_key(&preferred, k, &fixture(2048).raw).err(),
            Some(outside.clone())
        );
        assert_eq!(
            PublicKey::from_spki_der(&preferred, k, &[]).err(),
            Some(outside.clone())
        );
        assert_eq!(
            PrivateKey::from_pkcs8_der(&preferred, k, &[]).err(),
            Some(outside)
        );
        assert_eq!(
            encrypt(&u, &pk, &long),
            Err(CryptoError::KeyTransportPlaintextLength {
                algorithm: k,
                bytes: long.len()
            })
        );
    }

    #[test]
    fn debug_prints_no_key_material() {
        let k = K::RsaOaep2048Sha256;
        assert_eq!(
            format!("{:?}", public(k)),
            "PublicKey(rsa-oaep-2048-sha256, ..)"
        );
        assert_eq!(
            format!("{:?}", private(k)),
            "PrivateKey(rsa-oaep-2048-sha256, ..)"
        );
    }
}
