//! The algorithms the crate names: signature keys, TLS signature schemes, key-exchange groups,
//! cipher suites, hashes, TLS versions, MACs, KDFs, key agreements and AEADs.
use std::fmt;
use std::str::FromStr;

/// A signature key algorithm: what a key is generated as, and what its CSR is signed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// ML-DSA-87 (FIPS 204).
    MlDsa87,
    /// ECDSA on P-256 with SHA-256.
    EcdsaP256Sha256,
    /// ECDSA on P-384 with SHA-384.
    EcdsaP384Sha384,
    /// ECDSA on P-521 with SHA-384.
    EcdsaP521Sha384,
    /// ECDSA on P-521 with SHA-512.
    EcdsaP521Sha512,
    /// Ed25519 (FIPS 186-5 EdDSA).
    Ed25519,
    /// A 2048-bit RSA key; its CSR is signed RSASSA-PKCS1-v1_5 with SHA-384.
    Rsa2048Sha384,
    /// A 3072-bit RSA key; its CSR is signed RSASSA-PKCS1-v1_5 with SHA-384.
    Rsa3072Sha384,
    /// A 4096-bit RSA key; its CSR is signed RSASSA-PKCS1-v1_5 with SHA-384.
    Rsa4096Sha384,
    /// A 2048-bit RSA key that signs RSASSA-PSS with SHA-384, MGF1 with SHA-384 and a 48-byte
    /// salt (RFC 8017 §8.1). Outside TLS only: no TLS key list or certificate request takes it.
    Rsa2048Sha384Pss,
    /// A 3072-bit RSA key that signs RSASSA-PSS with SHA-384, MGF1 with SHA-384 and a 48-byte
    /// salt (RFC 8017 §8.1). Outside TLS only: no TLS key list or certificate request takes it.
    Rsa3072Sha384Pss,
    /// A 4096-bit RSA key that signs RSASSA-PSS with SHA-384, MGF1 with SHA-384 and a 48-byte
    /// salt (RFC 8017 §8.1). Outside TLS only: no TLS key list or certificate request takes it.
    Rsa4096Sha384Pss,
}

impl SignatureAlgorithm {
    /// Whether the key is on a 256-bit elliptic curve: P-256 or Ed25519.
    /// See [`Options::refuse_256_bit_curves`](crate::Options::refuse_256_bit_curves).
    pub const fn is_256_bit_curve(self) -> bool {
        match self {
            SignatureAlgorithm::EcdsaP256Sha256 | SignatureAlgorithm::Ed25519 => true,
            SignatureAlgorithm::MlDsa87
            | SignatureAlgorithm::EcdsaP384Sha384
            | SignatureAlgorithm::EcdsaP521Sha384
            | SignatureAlgorithm::EcdsaP521Sha512
            | SignatureAlgorithm::Rsa2048Sha384
            | SignatureAlgorithm::Rsa3072Sha384
            | SignatureAlgorithm::Rsa4096Sha384
            | SignatureAlgorithm::Rsa2048Sha384Pss
            | SignatureAlgorithm::Rsa3072Sha384Pss
            | SignatureAlgorithm::Rsa4096Sha384Pss => false,
        }
    }

    /// Every signature key algorithm.
    pub const ALL: &'static [SignatureAlgorithm] = &[
        SignatureAlgorithm::MlDsa87,
        SignatureAlgorithm::EcdsaP256Sha256,
        SignatureAlgorithm::EcdsaP384Sha384,
        SignatureAlgorithm::EcdsaP521Sha384,
        SignatureAlgorithm::EcdsaP521Sha512,
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::Rsa2048Sha384,
        SignatureAlgorithm::Rsa3072Sha384,
        SignatureAlgorithm::Rsa4096Sha384,
        SignatureAlgorithm::Rsa2048Sha384Pss,
        SignatureAlgorithm::Rsa3072Sha384Pss,
        SignatureAlgorithm::Rsa4096Sha384Pss,
    ];

    /// The position of `self` in [`Self::ALL`].
    #[cfg(test)]
    pub(crate) const fn ordinal(self) -> usize {
        match self {
            SignatureAlgorithm::MlDsa87 => 0,
            SignatureAlgorithm::EcdsaP256Sha256 => 1,
            SignatureAlgorithm::EcdsaP384Sha384 => 2,
            SignatureAlgorithm::EcdsaP521Sha384 => 3,
            SignatureAlgorithm::EcdsaP521Sha512 => 4,
            SignatureAlgorithm::Ed25519 => 5,
            SignatureAlgorithm::Rsa2048Sha384 => 6,
            SignatureAlgorithm::Rsa3072Sha384 => 7,
            SignatureAlgorithm::Rsa4096Sha384 => 8,
            SignatureAlgorithm::Rsa2048Sha384Pss => 9,
            SignatureAlgorithm::Rsa3072Sha384Pss => 10,
            SignatureAlgorithm::Rsa4096Sha384Pss => 11,
        }
    }

    /// The algorithm's stable configuration name.
    pub const fn as_str(self) -> &'static str {
        match self {
            SignatureAlgorithm::MlDsa87 => "ml-dsa-87",
            SignatureAlgorithm::EcdsaP256Sha256 => "ecdsa-p256-sha256",
            SignatureAlgorithm::EcdsaP384Sha384 => "ecdsa-p384-sha384",
            SignatureAlgorithm::EcdsaP521Sha384 => "ecdsa-p521-sha384",
            SignatureAlgorithm::EcdsaP521Sha512 => "ecdsa-p521-sha512",
            SignatureAlgorithm::Ed25519 => "ed25519",
            SignatureAlgorithm::Rsa2048Sha384 => "rsa2048-sha384",
            SignatureAlgorithm::Rsa3072Sha384 => "rsa3072-sha384",
            SignatureAlgorithm::Rsa4096Sha384 => "rsa4096-sha384",
            SignatureAlgorithm::Rsa2048Sha384Pss => "rsa2048-sha384-pss",
            SignatureAlgorithm::Rsa3072Sha384Pss => "rsa3072-sha384-pss",
            SignatureAlgorithm::Rsa4096Sha384Pss => "rsa4096-sha384-pss",
        }
    }

    /// The X.509 signature-algorithm OID a CSR or certificate signed by this key carries
    /// (RFC 5758, RFC 8410, RFC 4055, and draft-ietf-lamps-dilithium-certificates for ML-DSA).
    /// For an RSA-PSS variant it is `id-RSASSA-PSS` (RFC 4055 §3.1), whose parameters name the
    /// hash, MGF1 hash and salt length.
    pub const fn signature_oid(self) -> &'static str {
        match self {
            SignatureAlgorithm::MlDsa87 => "2.16.840.1.101.3.4.3.19",
            SignatureAlgorithm::EcdsaP256Sha256 => "1.2.840.10045.4.3.2",
            SignatureAlgorithm::EcdsaP384Sha384 | SignatureAlgorithm::EcdsaP521Sha384 => {
                "1.2.840.10045.4.3.3"
            }
            SignatureAlgorithm::EcdsaP521Sha512 => "1.2.840.10045.4.3.4",
            SignatureAlgorithm::Ed25519 => "1.3.101.112",
            SignatureAlgorithm::Rsa2048Sha384
            | SignatureAlgorithm::Rsa3072Sha384
            | SignatureAlgorithm::Rsa4096Sha384 => "1.2.840.113549.1.1.12",
            SignatureAlgorithm::Rsa2048Sha384Pss
            | SignatureAlgorithm::Rsa3072Sha384Pss
            | SignatureAlgorithm::Rsa4096Sha384Pss => "1.2.840.113549.1.1.10",
        }
    }

    /// The TLS signature scheme this crate pairs with a key of this algorithm: the scheme the key
    /// signs a handshake with when the peer offers this scheme alone. `None` for an algorithm that
    /// is not a TLS key algorithm: the RSA-PSS variants, which sign outside TLS only.
    ///
    /// An ECDSA, Ed25519 or ML-DSA key has no other scheme. An RSA key's scheme comes from the
    /// peer's offer, whatever the key's CSR was signed with: rustls signs with the first of RSA-PSS
    /// with SHA-512, SHA-384 and SHA-256, then PKCS#1 v1.5 with SHA-512, SHA-384 and SHA-256, that
    /// the peer offers (`RSA_SCHEMES` in `crypto-profile/src/provider/sign.rs`, the order rustls
    /// 0.23.49 uses), and TLS 1.3 admits only the RSA-PSS ones (`src/enums.rs:554-579`). So an RSA
    /// key signs with RSA-PSS with SHA-384 only when the peer offers it and does not offer RSA-PSS
    /// with SHA-512.
    pub const fn tls_scheme(self) -> Option<TlsSignatureScheme> {
        match self {
            SignatureAlgorithm::MlDsa87 => Some(TlsSignatureScheme::MlDsa87),
            SignatureAlgorithm::EcdsaP256Sha256 => Some(TlsSignatureScheme::EcdsaNistp256Sha256),
            SignatureAlgorithm::EcdsaP384Sha384 => Some(TlsSignatureScheme::EcdsaNistp384Sha384),
            SignatureAlgorithm::EcdsaP521Sha384 | SignatureAlgorithm::EcdsaP521Sha512 => {
                Some(TlsSignatureScheme::EcdsaNistp521Sha512)
            }
            SignatureAlgorithm::Ed25519 => Some(TlsSignatureScheme::Ed25519),
            SignatureAlgorithm::Rsa2048Sha384
            | SignatureAlgorithm::Rsa3072Sha384
            | SignatureAlgorithm::Rsa4096Sha384 => Some(TlsSignatureScheme::RsaPssSha384),
            SignatureAlgorithm::Rsa2048Sha384Pss
            | SignatureAlgorithm::Rsa3072Sha384Pss
            | SignatureAlgorithm::Rsa4096Sha384Pss => None,
        }
    }
}

/// A name that is not one of the crate's algorithms of the type parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParseAlgorithmError(pub String);

impl fmt::Display for ParseAlgorithmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown algorithm name {:?}", self.0)
    }
}

impl std::error::Error for ParseAlgorithmError {}

impl FromStr for SignatureAlgorithm {
    type Err = ParseAlgorithmError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        SignatureAlgorithm::ALL
            .iter()
            .copied()
            .find(|a| a.as_str() == s)
            .ok_or_else(|| ParseAlgorithmError(s.to_string()))
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A TLS handshake signature scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsSignatureScheme {
    /// `ecdsa_secp256r1_sha256`.
    EcdsaNistp256Sha256,
    /// `ecdsa_secp384r1_sha384`.
    EcdsaNistp384Sha384,
    /// `ecdsa_secp521r1_sha512`.
    EcdsaNistp521Sha512,
    /// `ed25519`.
    Ed25519,
    /// `rsa_pss_rsae_sha256`.
    RsaPssSha256,
    /// `rsa_pss_rsae_sha384`.
    RsaPssSha384,
    /// `rsa_pss_rsae_sha512`.
    RsaPssSha512,
    /// `rsa_pkcs1_sha256`.
    RsaPkcs1Sha256,
    /// `rsa_pkcs1_sha384`.
    RsaPkcs1Sha384,
    /// `rsa_pkcs1_sha512`.
    RsaPkcs1Sha512,
    /// `mldsa87`.
    MlDsa87,
}

impl TlsSignatureScheme {
    /// Whether the scheme names a 256-bit elliptic curve: P-256 or Ed25519.
    /// See [`Options::refuse_256_bit_curves`](crate::Options::refuse_256_bit_curves).
    pub const fn is_256_bit_curve(self) -> bool {
        match self {
            TlsSignatureScheme::EcdsaNistp256Sha256 | TlsSignatureScheme::Ed25519 => true,
            TlsSignatureScheme::EcdsaNistp384Sha384
            | TlsSignatureScheme::EcdsaNistp521Sha512
            | TlsSignatureScheme::RsaPssSha256
            | TlsSignatureScheme::RsaPssSha384
            | TlsSignatureScheme::RsaPssSha512
            | TlsSignatureScheme::RsaPkcs1Sha256
            | TlsSignatureScheme::RsaPkcs1Sha384
            | TlsSignatureScheme::RsaPkcs1Sha512
            | TlsSignatureScheme::MlDsa87 => false,
        }
    }

    /// Whether a handshake at `v` can sign with this scheme. RFC 8446 §4.2.3 excludes RSA
    /// PKCS#1 v1.5 from TLS 1.3 handshake signatures; ML-DSA is defined for TLS 1.3 only.
    pub const fn usable_in(self, v: TlsVersion) -> bool {
        match self {
            TlsSignatureScheme::RsaPkcs1Sha256
            | TlsSignatureScheme::RsaPkcs1Sha384
            | TlsSignatureScheme::RsaPkcs1Sha512 => matches!(v, TlsVersion::Tls12),
            TlsSignatureScheme::MlDsa87 => matches!(v, TlsVersion::Tls13),
            TlsSignatureScheme::EcdsaNistp256Sha256
            | TlsSignatureScheme::EcdsaNistp384Sha384
            | TlsSignatureScheme::EcdsaNistp521Sha512
            | TlsSignatureScheme::Ed25519
            | TlsSignatureScheme::RsaPssSha256
            | TlsSignatureScheme::RsaPssSha384
            | TlsSignatureScheme::RsaPssSha512 => true,
        }
    }

    /// The IANA TLS SignatureScheme codepoint.
    pub const fn iana(self) -> u16 {
        match self {
            TlsSignatureScheme::EcdsaNistp256Sha256 => 0x0403,
            TlsSignatureScheme::EcdsaNistp384Sha384 => 0x0503,
            TlsSignatureScheme::EcdsaNistp521Sha512 => 0x0603,
            TlsSignatureScheme::Ed25519 => 0x0807,
            TlsSignatureScheme::RsaPssSha256 => 0x0804,
            TlsSignatureScheme::RsaPssSha384 => 0x0805,
            TlsSignatureScheme::RsaPssSha512 => 0x0806,
            TlsSignatureScheme::RsaPkcs1Sha256 => 0x0401,
            TlsSignatureScheme::RsaPkcs1Sha384 => 0x0501,
            TlsSignatureScheme::RsaPkcs1Sha512 => 0x0601,
            TlsSignatureScheme::MlDsa87 => 0x0906,
        }
    }

    /// The scheme's rank in the canonical order every profile lists its schemes in, and in which a
    /// backend carries a policy's schemes: 0 first, one rank per scheme.
    pub const fn preference(self) -> u8 {
        match self {
            TlsSignatureScheme::MlDsa87 => 0,
            TlsSignatureScheme::EcdsaNistp384Sha384 => 1,
            TlsSignatureScheme::EcdsaNistp256Sha256 => 2,
            TlsSignatureScheme::EcdsaNistp521Sha512 => 3,
            TlsSignatureScheme::Ed25519 => 4,
            TlsSignatureScheme::RsaPssSha384 => 5,
            TlsSignatureScheme::RsaPssSha512 => 6,
            TlsSignatureScheme::RsaPssSha256 => 7,
            TlsSignatureScheme::RsaPkcs1Sha384 => 8,
            TlsSignatureScheme::RsaPkcs1Sha512 => 9,
            TlsSignatureScheme::RsaPkcs1Sha256 => 10,
        }
    }

    /// Every TLS signature scheme.
    pub const ALL: &'static [TlsSignatureScheme] = &[
        TlsSignatureScheme::EcdsaNistp256Sha256,
        TlsSignatureScheme::EcdsaNistp384Sha384,
        TlsSignatureScheme::EcdsaNistp521Sha512,
        TlsSignatureScheme::Ed25519,
        TlsSignatureScheme::RsaPssSha256,
        TlsSignatureScheme::RsaPssSha384,
        TlsSignatureScheme::RsaPssSha512,
        TlsSignatureScheme::RsaPkcs1Sha256,
        TlsSignatureScheme::RsaPkcs1Sha384,
        TlsSignatureScheme::RsaPkcs1Sha512,
        TlsSignatureScheme::MlDsa87,
    ];

    /// The position of `self` in [`Self::ALL`].
    #[cfg(test)]
    pub(crate) const fn ordinal(self) -> usize {
        match self {
            TlsSignatureScheme::EcdsaNistp256Sha256 => 0,
            TlsSignatureScheme::EcdsaNistp384Sha384 => 1,
            TlsSignatureScheme::EcdsaNistp521Sha512 => 2,
            TlsSignatureScheme::Ed25519 => 3,
            TlsSignatureScheme::RsaPssSha256 => 4,
            TlsSignatureScheme::RsaPssSha384 => 5,
            TlsSignatureScheme::RsaPssSha512 => 6,
            TlsSignatureScheme::RsaPkcs1Sha256 => 7,
            TlsSignatureScheme::RsaPkcs1Sha384 => 8,
            TlsSignatureScheme::RsaPkcs1Sha512 => 9,
            TlsSignatureScheme::MlDsa87 => 10,
        }
    }
}

// `PeerVerifierIdentity::Owned::handshake_schemes` is a u64 with bit `preference()` per scheme,
// and the preferences are exactly `0..ALL.len()`.
const _: () = assert!(TlsSignatureScheme::ALL.len() <= u64::BITS as usize);

/// A TLS cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CipherSuite {
    /// `TLS_AES_256_GCM_SHA384`.
    Tls13Aes256GcmSha384,
    /// `TLS_AES_128_GCM_SHA256`.
    Tls13Aes128GcmSha256,
    /// `TLS_CHACHA20_POLY1305_SHA256`.
    Tls13Chacha20Poly1305Sha256,
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`.
    Tls12EcdheEcdsaAes256GcmSha384,
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`.
    Tls12EcdheEcdsaAes128GcmSha256,
    /// `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`.
    Tls12EcdheEcdsaChacha20Poly1305Sha256,
    /// `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`.
    Tls12EcdheRsaAes256GcmSha384,
    /// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`.
    Tls12EcdheRsaAes128GcmSha256,
    /// `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`.
    Tls12EcdheRsaChacha20Poly1305Sha256,
}

impl CipherSuite {
    /// Whether a handshake under this suite can sign with `t`. A TLS 1.2 suite fixes the
    /// authentication algorithm (ECDSA or EdDSA for `EcdheEcdsa`, RSA for `EcdheRsa`); a TLS 1.3
    /// suite does not.
    pub const fn signs_with(self, t: TlsSignatureScheme) -> bool {
        use TlsSignatureScheme as T;
        match self {
            CipherSuite::Tls13Aes256GcmSha384
            | CipherSuite::Tls13Aes128GcmSha256
            | CipherSuite::Tls13Chacha20Poly1305Sha256 => t.usable_in(TlsVersion::Tls13),
            CipherSuite::Tls12EcdheEcdsaAes256GcmSha384
            | CipherSuite::Tls12EcdheEcdsaAes128GcmSha256
            | CipherSuite::Tls12EcdheEcdsaChacha20Poly1305Sha256 => matches!(
                t,
                T::EcdsaNistp256Sha256
                    | T::EcdsaNistp384Sha384
                    | T::EcdsaNistp521Sha512
                    | T::Ed25519
            ),
            CipherSuite::Tls12EcdheRsaAes256GcmSha384
            | CipherSuite::Tls12EcdheRsaAes128GcmSha256
            | CipherSuite::Tls12EcdheRsaChacha20Poly1305Sha256 => matches!(
                t,
                T::RsaPssSha256
                    | T::RsaPssSha384
                    | T::RsaPssSha512
                    | T::RsaPkcs1Sha256
                    | T::RsaPkcs1Sha384
                    | T::RsaPkcs1Sha512
            ),
        }
    }

    /// Every cipher suite.
    pub const ALL: &'static [CipherSuite] = &[
        CipherSuite::Tls13Aes256GcmSha384,
        CipherSuite::Tls13Aes128GcmSha256,
        CipherSuite::Tls13Chacha20Poly1305Sha256,
        CipherSuite::Tls12EcdheEcdsaAes256GcmSha384,
        CipherSuite::Tls12EcdheEcdsaAes128GcmSha256,
        CipherSuite::Tls12EcdheEcdsaChacha20Poly1305Sha256,
        CipherSuite::Tls12EcdheRsaAes256GcmSha384,
        CipherSuite::Tls12EcdheRsaAes128GcmSha256,
        CipherSuite::Tls12EcdheRsaChacha20Poly1305Sha256,
    ];

    /// The position of `self` in [`Self::ALL`].
    #[cfg(test)]
    pub(crate) const fn ordinal(self) -> usize {
        match self {
            CipherSuite::Tls13Aes256GcmSha384 => 0,
            CipherSuite::Tls13Aes128GcmSha256 => 1,
            CipherSuite::Tls13Chacha20Poly1305Sha256 => 2,
            CipherSuite::Tls12EcdheEcdsaAes256GcmSha384 => 3,
            CipherSuite::Tls12EcdheEcdsaAes128GcmSha256 => 4,
            CipherSuite::Tls12EcdheEcdsaChacha20Poly1305Sha256 => 5,
            CipherSuite::Tls12EcdheRsaAes256GcmSha384 => 6,
            CipherSuite::Tls12EcdheRsaAes128GcmSha256 => 7,
            CipherSuite::Tls12EcdheRsaChacha20Poly1305Sha256 => 8,
        }
    }

    /// The IANA TLS Cipher Suite codepoint.
    pub const fn iana(self) -> u16 {
        match self {
            CipherSuite::Tls13Aes256GcmSha384 => 0x1302,
            CipherSuite::Tls13Aes128GcmSha256 => 0x1301,
            CipherSuite::Tls13Chacha20Poly1305Sha256 => 0x1303,
            CipherSuite::Tls12EcdheEcdsaAes256GcmSha384 => 0xC02C,
            CipherSuite::Tls12EcdheEcdsaAes128GcmSha256 => 0xC02B,
            CipherSuite::Tls12EcdheEcdsaChacha20Poly1305Sha256 => 0xCCA9,
            CipherSuite::Tls12EcdheRsaAes256GcmSha384 => 0xC030,
            CipherSuite::Tls12EcdheRsaAes128GcmSha256 => 0xC02F,
            CipherSuite::Tls12EcdheRsaChacha20Poly1305Sha256 => 0xCCA8,
        }
    }

    /// The TLS version the suite belongs to.
    pub const fn version(self) -> TlsVersion {
        match self {
            CipherSuite::Tls13Aes256GcmSha384
            | CipherSuite::Tls13Aes128GcmSha256
            | CipherSuite::Tls13Chacha20Poly1305Sha256 => TlsVersion::Tls13,
            CipherSuite::Tls12EcdheEcdsaAes256GcmSha384
            | CipherSuite::Tls12EcdheEcdsaAes128GcmSha256
            | CipherSuite::Tls12EcdheEcdsaChacha20Poly1305Sha256
            | CipherSuite::Tls12EcdheRsaAes256GcmSha384
            | CipherSuite::Tls12EcdheRsaAes128GcmSha256
            | CipherSuite::Tls12EcdheRsaChacha20Poly1305Sha256 => TlsVersion::Tls12,
        }
    }
}

/// A TLS key-exchange group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KxGroup {
    /// ML-KEM-1024 (FIPS 203).
    MlKem1024,
    /// The P-384 + ML-KEM-1024 hybrid (RFC 10024 §4.1-4.3; codepoint §7.3).
    Secp384r1MlKem1024,
    /// The X25519 + ML-KEM-768 hybrid.
    X25519MlKem768,
    /// The P-256 + ML-KEM-768 hybrid.
    Secp256r1MlKem768,
    /// ECDH on P-384.
    Secp384r1,
    /// ECDH on P-256.
    Secp256r1,
    /// X25519.
    X25519,
}

impl KxGroup {
    /// Whether the group is ECDH on a 256-bit elliptic curve alone: P-256 or X25519. False for a
    /// hybrid with either, which ML-KEM protects too.
    /// See [`Options::refuse_256_bit_curves`](crate::Options::refuse_256_bit_curves).
    pub const fn is_256_bit_curve(self) -> bool {
        match self {
            KxGroup::Secp256r1 | KxGroup::X25519 => true,
            KxGroup::MlKem1024
            | KxGroup::Secp384r1MlKem1024
            | KxGroup::X25519MlKem768
            | KxGroup::Secp256r1MlKem768
            | KxGroup::Secp384r1 => false,
        }
    }

    /// Whether a handshake at `v` can use this group. TLS 1.2 has no ML-KEM or hybrid key
    /// exchange.
    pub const fn usable_in(self, v: TlsVersion) -> bool {
        match v {
            TlsVersion::Tls13 => true,
            TlsVersion::Tls12 => match self {
                KxGroup::Secp384r1 | KxGroup::Secp256r1 | KxGroup::X25519 => true,
                KxGroup::MlKem1024
                | KxGroup::Secp384r1MlKem1024
                | KxGroup::X25519MlKem768
                | KxGroup::Secp256r1MlKem768 => false,
            },
        }
    }

    /// Whether the group's key exchange includes ML-KEM: pure ML-KEM or a hybrid.
    pub const fn is_post_quantum(self) -> bool {
        match self {
            KxGroup::MlKem1024
            | KxGroup::Secp384r1MlKem1024
            | KxGroup::X25519MlKem768
            | KxGroup::Secp256r1MlKem768 => true,
            KxGroup::Secp384r1 | KxGroup::Secp256r1 | KxGroup::X25519 => false,
        }
    }

    /// The IANA TLS Supported Groups codepoint.
    pub const fn iana(self) -> u16 {
        match self {
            KxGroup::MlKem1024 => 0x0202,
            KxGroup::Secp384r1MlKem1024 => 0x11ED,
            KxGroup::X25519MlKem768 => 0x11EC,
            KxGroup::Secp256r1MlKem768 => 0x11EB,
            KxGroup::Secp384r1 => 0x0018,
            KxGroup::Secp256r1 => 0x0017,
            KxGroup::X25519 => 0x001D,
        }
    }

    /// Every key-exchange group.
    pub const ALL: &'static [KxGroup] = &[
        KxGroup::MlKem1024,
        KxGroup::Secp384r1MlKem1024,
        KxGroup::X25519MlKem768,
        KxGroup::Secp256r1MlKem768,
        KxGroup::Secp384r1,
        KxGroup::Secp256r1,
        KxGroup::X25519,
    ];

    /// The position of `self` in [`Self::ALL`].
    #[cfg(test)]
    pub(crate) const fn ordinal(self) -> usize {
        match self {
            KxGroup::MlKem1024 => 0,
            KxGroup::Secp384r1MlKem1024 => 1,
            KxGroup::X25519MlKem768 => 2,
            KxGroup::Secp256r1MlKem768 => 3,
            KxGroup::Secp384r1 => 4,
            KxGroup::Secp256r1 => 5,
            KxGroup::X25519 => 6,
        }
    }
}

/// A hash function: SHA-2 (FIPS 180-4) or SHA-3 (FIPS 202), with its full-length output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlgorithm {
    /// SHA-256 (FIPS 180-4).
    Sha256,
    /// SHA-384 (FIPS 180-4).
    Sha384,
    /// SHA-512 (FIPS 180-4).
    Sha512,
    /// SHA3-256 (FIPS 202).
    Sha3_256,
    /// SHA3-384 (FIPS 202).
    Sha3_384,
    /// SHA3-512 (FIPS 202).
    Sha3_512,
}

impl HashAlgorithm {
    /// Every hash function.
    pub const ALL: &'static [HashAlgorithm] = &[
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha384,
        HashAlgorithm::Sha512,
        HashAlgorithm::Sha3_256,
        HashAlgorithm::Sha3_384,
        HashAlgorithm::Sha3_512,
    ];

    /// The position of `self` in [`Self::ALL`].
    #[cfg(test)]
    pub(crate) const fn ordinal(self) -> usize {
        match self {
            HashAlgorithm::Sha256 => 0,
            HashAlgorithm::Sha384 => 1,
            HashAlgorithm::Sha512 => 2,
            HashAlgorithm::Sha3_256 => 3,
            HashAlgorithm::Sha3_384 => 4,
            HashAlgorithm::Sha3_512 => 5,
        }
    }

    /// The algorithm's stable configuration name.
    pub const fn as_str(self) -> &'static str {
        match self {
            HashAlgorithm::Sha256 => "sha256",
            HashAlgorithm::Sha384 => "sha384",
            HashAlgorithm::Sha512 => "sha512",
            HashAlgorithm::Sha3_256 => "sha3-256",
            HashAlgorithm::Sha3_384 => "sha3-384",
            HashAlgorithm::Sha3_512 => "sha3-512",
        }
    }

    /// The digest length in bytes.
    pub const fn output_len(self) -> usize {
        match self {
            HashAlgorithm::Sha256 | HashAlgorithm::Sha3_256 => 32,
            HashAlgorithm::Sha384 | HashAlgorithm::Sha3_384 => 48,
            HashAlgorithm::Sha512 | HashAlgorithm::Sha3_512 => 64,
        }
    }
}

impl FromStr for HashAlgorithm {
    type Err = ParseAlgorithmError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        HashAlgorithm::ALL
            .iter()
            .copied()
            .find(|a| a.as_str() == s)
            .ok_or_else(|| ParseAlgorithmError(s.to_string()))
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A message authentication code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MacAlgorithm {
    /// HMAC with SHA-256 (FIPS 198-1).
    HmacSha256,
    /// HMAC with SHA-384 (FIPS 198-1).
    HmacSha384,
    /// HMAC with SHA-512 (FIPS 198-1).
    HmacSha512,
}

impl MacAlgorithm {
    /// Every message authentication code.
    pub const ALL: &'static [MacAlgorithm] = &[
        MacAlgorithm::HmacSha256,
        MacAlgorithm::HmacSha384,
        MacAlgorithm::HmacSha512,
    ];

    /// The position of `self` in [`Self::ALL`].
    #[cfg(test)]
    pub(crate) const fn ordinal(self) -> usize {
        match self {
            MacAlgorithm::HmacSha256 => 0,
            MacAlgorithm::HmacSha384 => 1,
            MacAlgorithm::HmacSha512 => 2,
        }
    }

    /// The hash function the MAC is built on.
    pub const fn hash(self) -> HashAlgorithm {
        match self {
            MacAlgorithm::HmacSha256 => HashAlgorithm::Sha256,
            MacAlgorithm::HmacSha384 => HashAlgorithm::Sha384,
            MacAlgorithm::HmacSha512 => HashAlgorithm::Sha512,
        }
    }

    /// The full tag length in bytes.
    pub const fn tag_len(self) -> usize {
        self.hash().output_len()
    }
}

/// A key-derivation function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KdfAlgorithm {
    /// HKDF with SHA-256 (RFC 5869; SP 800-56C Rev. 2 §5).
    HkdfSha256,
    /// HKDF with SHA-384 (RFC 5869; SP 800-56C Rev. 2 §5).
    HkdfSha384,
    /// HKDF with SHA-512 (RFC 5869; SP 800-56C Rev. 2 §5).
    HkdfSha512,
    /// The one-step KDF with SHA-256 as its auxiliary function (SP 800-56C Rev. 2 §4.1, option 1).
    OneStepSha256,
    /// The one-step KDF with SHA-384 as its auxiliary function (SP 800-56C Rev. 2 §4.1, option 1).
    OneStepSha384,
    /// The one-step KDF with SHA-512 as its auxiliary function (SP 800-56C Rev. 2 §4.1, option 1).
    OneStepSha512,
}

impl KdfAlgorithm {
    /// Every key-derivation function.
    pub const ALL: &'static [KdfAlgorithm] = &[
        KdfAlgorithm::HkdfSha256,
        KdfAlgorithm::HkdfSha384,
        KdfAlgorithm::HkdfSha512,
        KdfAlgorithm::OneStepSha256,
        KdfAlgorithm::OneStepSha384,
        KdfAlgorithm::OneStepSha512,
    ];

    /// The position of `self` in [`Self::ALL`].
    #[cfg(test)]
    pub(crate) const fn ordinal(self) -> usize {
        match self {
            KdfAlgorithm::HkdfSha256 => 0,
            KdfAlgorithm::HkdfSha384 => 1,
            KdfAlgorithm::HkdfSha512 => 2,
            KdfAlgorithm::OneStepSha256 => 3,
            KdfAlgorithm::OneStepSha384 => 4,
            KdfAlgorithm::OneStepSha512 => 5,
        }
    }

    /// The hash function the KDF is built on: HKDF's HMAC, or the one-step KDF's auxiliary
    /// function.
    pub const fn hash(self) -> HashAlgorithm {
        match self {
            KdfAlgorithm::HkdfSha256 | KdfAlgorithm::OneStepSha256 => HashAlgorithm::Sha256,
            KdfAlgorithm::HkdfSha384 | KdfAlgorithm::OneStepSha384 => HashAlgorithm::Sha384,
            KdfAlgorithm::HkdfSha512 | KdfAlgorithm::OneStepSha512 => HashAlgorithm::Sha512,
        }
    }

    /// The longest output in bytes. HKDF: 255 times the hash length (RFC 5869 §2.3). The one-step
    /// KDF: 2^30 bytes, the bound AWS-LC's `SSKDF` enforces on both module lines
    /// (`SSKDF_MAX_INPUT_LEN`, `crypto/fipsmodule/kdf/sskdf.c`), inside SP 800-56C Rev. 2 §4.1's
    /// (2^32 − 1) × HashLen bits.
    pub const fn max_output_len(self) -> usize {
        match self {
            KdfAlgorithm::HkdfSha256 | KdfAlgorithm::HkdfSha384 | KdfAlgorithm::HkdfSha512 => {
                255 * self.hash().output_len()
            }
            KdfAlgorithm::OneStepSha256
            | KdfAlgorithm::OneStepSha384
            | KdfAlgorithm::OneStepSha512 => 1 << 30,
        }
    }
}

/// A key-agreement algorithm outside TLS: Diffie-Hellman on a curve (SP 800-56A Rev. 3; RFC
/// 7748). TLS key exchange is [`KxGroup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyAgreementAlgorithm {
    /// ECDH on P-256 (SP 800-56A Rev. 3, SP 800-186).
    EcdhP256,
    /// ECDH on P-384 (SP 800-56A Rev. 3, SP 800-186).
    EcdhP384,
    /// ECDH on P-521 (SP 800-56A Rev. 3, SP 800-186).
    EcdhP521,
    /// X25519 (RFC 7748).
    X25519,
}

impl KeyAgreementAlgorithm {
    /// Whether the algorithm is ECDH on a 256-bit elliptic curve: P-256 or X25519.
    /// See [`Options::refuse_256_bit_curves`](crate::Options::refuse_256_bit_curves).
    pub const fn is_256_bit_curve(self) -> bool {
        match self {
            KeyAgreementAlgorithm::EcdhP256 | KeyAgreementAlgorithm::X25519 => true,
            KeyAgreementAlgorithm::EcdhP384 | KeyAgreementAlgorithm::EcdhP521 => false,
        }
    }

    /// Every key-agreement algorithm.
    pub const ALL: &'static [KeyAgreementAlgorithm] = &[
        KeyAgreementAlgorithm::EcdhP256,
        KeyAgreementAlgorithm::EcdhP384,
        KeyAgreementAlgorithm::EcdhP521,
        KeyAgreementAlgorithm::X25519,
    ];

    /// The position of `self` in [`Self::ALL`].
    #[cfg(test)]
    pub(crate) const fn ordinal(self) -> usize {
        match self {
            KeyAgreementAlgorithm::EcdhP256 => 0,
            KeyAgreementAlgorithm::EcdhP384 => 1,
            KeyAgreementAlgorithm::EcdhP521 => 2,
            KeyAgreementAlgorithm::X25519 => 3,
        }
    }

    /// The algorithm's stable configuration name.
    pub const fn as_str(self) -> &'static str {
        match self {
            KeyAgreementAlgorithm::EcdhP256 => "ecdh-p256",
            KeyAgreementAlgorithm::EcdhP384 => "ecdh-p384",
            KeyAgreementAlgorithm::EcdhP521 => "ecdh-p521",
            KeyAgreementAlgorithm::X25519 => "x25519",
        }
    }
}

impl FromStr for KeyAgreementAlgorithm {
    type Err = ParseAlgorithmError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        KeyAgreementAlgorithm::ALL
            .iter()
            .copied()
            .find(|a| a.as_str() == s)
            .ok_or_else(|| ParseAlgorithmError(s.to_string()))
    }
}

impl fmt::Display for KeyAgreementAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A key-encapsulation algorithm outside TLS: ML-KEM (FIPS 203). TLS key exchange is [`KxGroup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KemAlgorithm {
    /// ML-KEM-512 (FIPS 203).
    MlKem512,
    /// ML-KEM-768 (FIPS 203).
    MlKem768,
    /// ML-KEM-1024 (FIPS 203).
    MlKem1024,
}

impl KemAlgorithm {
    /// The shared key length in bytes, the same for every parameter set (FIPS 203 Table 3).
    pub const SHARED_KEY_LEN: usize = 32;

    /// Every KEM algorithm.
    pub const ALL: &'static [KemAlgorithm] = &[
        KemAlgorithm::MlKem512,
        KemAlgorithm::MlKem768,
        KemAlgorithm::MlKem1024,
    ];

    /// The position of `self` in [`Self::ALL`].
    #[cfg(test)]
    pub(crate) const fn ordinal(self) -> usize {
        match self {
            KemAlgorithm::MlKem512 => 0,
            KemAlgorithm::MlKem768 => 1,
            KemAlgorithm::MlKem1024 => 2,
        }
    }

    /// The algorithm's stable configuration name.
    pub const fn as_str(self) -> &'static str {
        match self {
            KemAlgorithm::MlKem512 => "ml-kem-512",
            KemAlgorithm::MlKem768 => "ml-kem-768",
            KemAlgorithm::MlKem1024 => "ml-kem-1024",
        }
    }

    /// The encapsulation key length in bytes (FIPS 203 Table 3).
    pub const fn encapsulation_key_len(self) -> usize {
        match self {
            KemAlgorithm::MlKem512 => 800,
            KemAlgorithm::MlKem768 => 1184,
            KemAlgorithm::MlKem1024 => 1568,
        }
    }

    /// The decapsulation key length in bytes (FIPS 203 Table 3).
    pub const fn decapsulation_key_len(self) -> usize {
        match self {
            KemAlgorithm::MlKem512 => 1632,
            KemAlgorithm::MlKem768 => 2400,
            KemAlgorithm::MlKem1024 => 3168,
        }
    }

    /// The ciphertext length in bytes (FIPS 203 Table 3).
    pub const fn ciphertext_len(self) -> usize {
        match self {
            KemAlgorithm::MlKem512 => 768,
            KemAlgorithm::MlKem768 => 1088,
            KemAlgorithm::MlKem1024 => 1568,
        }
    }
}

impl FromStr for KemAlgorithm {
    type Err = ParseAlgorithmError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        KemAlgorithm::ALL
            .iter()
            .copied()
            .find(|a| a.as_str() == s)
            .ok_or_else(|| ParseAlgorithmError(s.to_string()))
    }
}

impl fmt::Display for KemAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An RSA-OAEP key-transport algorithm outside TLS: a modulus size and the hash that OAEP and its
/// MGF1 both use (RFC 8017 §7.1, SP 800-56B Rev. 2).
///
/// SHA-1 variants exist for interoperability with deployed key-access services, such as OpenTDF's.
/// SHA-1 is used only inside the OAEP padding and is never offered as a [`HashAlgorithm`]. Every
/// RSA-OAEP cell, SHA-1 or not, is `NotApproved` on every module, and the profiles `preferred`,
/// `bsi`, `cnsa1` and `cnsa2` refuse SHA-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyTransportAlgorithm {
    /// RSA-OAEP with a 2048-bit modulus, SHA-1 and MGF1 with SHA-1 (RFC 8017 §7.1).
    RsaOaep2048Sha1,
    /// RSA-OAEP with a 2048-bit modulus, SHA-256 and MGF1 with SHA-256 (RFC 8017 §7.1).
    RsaOaep2048Sha256,
    /// RSA-OAEP with a 2048-bit modulus, SHA-384 and MGF1 with SHA-384 (RFC 8017 §7.1).
    RsaOaep2048Sha384,
    /// RSA-OAEP with a 2048-bit modulus, SHA-512 and MGF1 with SHA-512 (RFC 8017 §7.1).
    RsaOaep2048Sha512,
    /// RSA-OAEP with a 3072-bit modulus, SHA-1 and MGF1 with SHA-1 (RFC 8017 §7.1).
    RsaOaep3072Sha1,
    /// RSA-OAEP with a 3072-bit modulus, SHA-256 and MGF1 with SHA-256 (RFC 8017 §7.1).
    RsaOaep3072Sha256,
    /// RSA-OAEP with a 3072-bit modulus, SHA-384 and MGF1 with SHA-384 (RFC 8017 §7.1).
    RsaOaep3072Sha384,
    /// RSA-OAEP with a 3072-bit modulus, SHA-512 and MGF1 with SHA-512 (RFC 8017 §7.1).
    RsaOaep3072Sha512,
    /// RSA-OAEP with a 4096-bit modulus, SHA-1 and MGF1 with SHA-1 (RFC 8017 §7.1).
    RsaOaep4096Sha1,
    /// RSA-OAEP with a 4096-bit modulus, SHA-256 and MGF1 with SHA-256 (RFC 8017 §7.1).
    RsaOaep4096Sha256,
    /// RSA-OAEP with a 4096-bit modulus, SHA-384 and MGF1 with SHA-384 (RFC 8017 §7.1).
    RsaOaep4096Sha384,
    /// RSA-OAEP with a 4096-bit modulus, SHA-512 and MGF1 with SHA-512 (RFC 8017 §7.1).
    RsaOaep4096Sha512,
}

impl KeyTransportAlgorithm {
    /// Every key-transport algorithm.
    pub const ALL: &'static [KeyTransportAlgorithm] = &[
        KeyTransportAlgorithm::RsaOaep2048Sha1,
        KeyTransportAlgorithm::RsaOaep2048Sha256,
        KeyTransportAlgorithm::RsaOaep2048Sha384,
        KeyTransportAlgorithm::RsaOaep2048Sha512,
        KeyTransportAlgorithm::RsaOaep3072Sha1,
        KeyTransportAlgorithm::RsaOaep3072Sha256,
        KeyTransportAlgorithm::RsaOaep3072Sha384,
        KeyTransportAlgorithm::RsaOaep3072Sha512,
        KeyTransportAlgorithm::RsaOaep4096Sha1,
        KeyTransportAlgorithm::RsaOaep4096Sha256,
        KeyTransportAlgorithm::RsaOaep4096Sha384,
        KeyTransportAlgorithm::RsaOaep4096Sha512,
    ];

    /// The position of `self` in [`Self::ALL`].
    #[cfg(test)]
    pub(crate) const fn ordinal(self) -> usize {
        match self {
            KeyTransportAlgorithm::RsaOaep2048Sha1 => 0,
            KeyTransportAlgorithm::RsaOaep2048Sha256 => 1,
            KeyTransportAlgorithm::RsaOaep2048Sha384 => 2,
            KeyTransportAlgorithm::RsaOaep2048Sha512 => 3,
            KeyTransportAlgorithm::RsaOaep3072Sha1 => 4,
            KeyTransportAlgorithm::RsaOaep3072Sha256 => 5,
            KeyTransportAlgorithm::RsaOaep3072Sha384 => 6,
            KeyTransportAlgorithm::RsaOaep3072Sha512 => 7,
            KeyTransportAlgorithm::RsaOaep4096Sha1 => 8,
            KeyTransportAlgorithm::RsaOaep4096Sha256 => 9,
            KeyTransportAlgorithm::RsaOaep4096Sha384 => 10,
            KeyTransportAlgorithm::RsaOaep4096Sha512 => 11,
        }
    }

    /// The algorithm's stable configuration name.
    pub const fn as_str(self) -> &'static str {
        match self {
            KeyTransportAlgorithm::RsaOaep2048Sha1 => "rsa-oaep-2048-sha1",
            KeyTransportAlgorithm::RsaOaep2048Sha256 => "rsa-oaep-2048-sha256",
            KeyTransportAlgorithm::RsaOaep2048Sha384 => "rsa-oaep-2048-sha384",
            KeyTransportAlgorithm::RsaOaep2048Sha512 => "rsa-oaep-2048-sha512",
            KeyTransportAlgorithm::RsaOaep3072Sha1 => "rsa-oaep-3072-sha1",
            KeyTransportAlgorithm::RsaOaep3072Sha256 => "rsa-oaep-3072-sha256",
            KeyTransportAlgorithm::RsaOaep3072Sha384 => "rsa-oaep-3072-sha384",
            KeyTransportAlgorithm::RsaOaep3072Sha512 => "rsa-oaep-3072-sha512",
            KeyTransportAlgorithm::RsaOaep4096Sha1 => "rsa-oaep-4096-sha1",
            KeyTransportAlgorithm::RsaOaep4096Sha256 => "rsa-oaep-4096-sha256",
            KeyTransportAlgorithm::RsaOaep4096Sha384 => "rsa-oaep-4096-sha384",
            KeyTransportAlgorithm::RsaOaep4096Sha512 => "rsa-oaep-4096-sha512",
        }
    }

    /// The RSA modulus size in bits.
    pub const fn modulus_bits(self) -> usize {
        match self {
            KeyTransportAlgorithm::RsaOaep2048Sha1
            | KeyTransportAlgorithm::RsaOaep2048Sha256
            | KeyTransportAlgorithm::RsaOaep2048Sha384
            | KeyTransportAlgorithm::RsaOaep2048Sha512 => 2048,
            KeyTransportAlgorithm::RsaOaep3072Sha1
            | KeyTransportAlgorithm::RsaOaep3072Sha256
            | KeyTransportAlgorithm::RsaOaep3072Sha384
            | KeyTransportAlgorithm::RsaOaep3072Sha512 => 3072,
            KeyTransportAlgorithm::RsaOaep4096Sha1
            | KeyTransportAlgorithm::RsaOaep4096Sha256
            | KeyTransportAlgorithm::RsaOaep4096Sha384
            | KeyTransportAlgorithm::RsaOaep4096Sha512 => 4096,
        }
    }

    /// The name of the hash OAEP and its MGF1 use: `"sha1"`, `"sha256"`, `"sha384"` or `"sha512"`.
    pub const fn hash(self) -> &'static str {
        match self {
            KeyTransportAlgorithm::RsaOaep2048Sha1
            | KeyTransportAlgorithm::RsaOaep3072Sha1
            | KeyTransportAlgorithm::RsaOaep4096Sha1 => "sha1",
            KeyTransportAlgorithm::RsaOaep2048Sha256
            | KeyTransportAlgorithm::RsaOaep3072Sha256
            | KeyTransportAlgorithm::RsaOaep4096Sha256 => "sha256",
            KeyTransportAlgorithm::RsaOaep2048Sha384
            | KeyTransportAlgorithm::RsaOaep3072Sha384
            | KeyTransportAlgorithm::RsaOaep4096Sha384 => "sha384",
            KeyTransportAlgorithm::RsaOaep2048Sha512
            | KeyTransportAlgorithm::RsaOaep3072Sha512
            | KeyTransportAlgorithm::RsaOaep4096Sha512 => "sha512",
        }
    }

    /// The ciphertext length in bytes: the modulus length.
    pub const fn ciphertext_len(self) -> usize {
        self.modulus_bits() / 8
    }

    /// The longest plaintext in bytes: the modulus length less twice the hash length and 2
    /// (RFC 8017 §7.1.1).
    pub const fn max_plaintext_len(self) -> usize {
        let hash_len = match self {
            KeyTransportAlgorithm::RsaOaep2048Sha1
            | KeyTransportAlgorithm::RsaOaep3072Sha1
            | KeyTransportAlgorithm::RsaOaep4096Sha1 => 20,
            KeyTransportAlgorithm::RsaOaep2048Sha256
            | KeyTransportAlgorithm::RsaOaep3072Sha256
            | KeyTransportAlgorithm::RsaOaep4096Sha256 => 32,
            KeyTransportAlgorithm::RsaOaep2048Sha384
            | KeyTransportAlgorithm::RsaOaep3072Sha384
            | KeyTransportAlgorithm::RsaOaep4096Sha384 => 48,
            KeyTransportAlgorithm::RsaOaep2048Sha512
            | KeyTransportAlgorithm::RsaOaep3072Sha512
            | KeyTransportAlgorithm::RsaOaep4096Sha512 => 64,
        };
        self.ciphertext_len() - 2 * hash_len - 2
    }
}

impl FromStr for KeyTransportAlgorithm {
    type Err = ParseAlgorithmError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        KeyTransportAlgorithm::ALL
            .iter()
            .copied()
            .find(|a| a.as_str() == s)
            .ok_or_else(|| ParseAlgorithmError(s.to_string()))
    }
}

impl fmt::Display for KeyTransportAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An authenticated-encryption algorithm outside TLS (RFC 5116), with a 96-bit nonce and a 128-bit
/// tag. TLS record protection is [`CipherSuite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AeadAlgorithm {
    /// AES-128 in Galois/Counter Mode (FIPS 197, SP 800-38D).
    Aes128Gcm,
    /// AES-256 in Galois/Counter Mode (FIPS 197, SP 800-38D).
    Aes256Gcm,
    /// ChaCha20-Poly1305 (RFC 8439).
    Chacha20Poly1305,
}

impl AeadAlgorithm {
    /// Every AEAD algorithm.
    pub const ALL: &'static [AeadAlgorithm] = &[
        AeadAlgorithm::Aes128Gcm,
        AeadAlgorithm::Aes256Gcm,
        AeadAlgorithm::Chacha20Poly1305,
    ];

    /// The position of `self` in [`Self::ALL`].
    #[cfg(test)]
    pub(crate) const fn ordinal(self) -> usize {
        match self {
            AeadAlgorithm::Aes128Gcm => 0,
            AeadAlgorithm::Aes256Gcm => 1,
            AeadAlgorithm::Chacha20Poly1305 => 2,
        }
    }

    /// The algorithm's stable configuration name.
    pub const fn as_str(self) -> &'static str {
        match self {
            AeadAlgorithm::Aes128Gcm => "aes-128-gcm",
            AeadAlgorithm::Aes256Gcm => "aes-256-gcm",
            AeadAlgorithm::Chacha20Poly1305 => "chacha20-poly1305",
        }
    }

    /// The key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            AeadAlgorithm::Aes128Gcm => 16,
            AeadAlgorithm::Aes256Gcm | AeadAlgorithm::Chacha20Poly1305 => 32,
        }
    }

    /// The longest plaintext one seal takes, in bytes. AES-GCM: 2^36 − 32, SP 800-38D §5.2.1.1
    /// (p. 8), len(P) ≤ 2^39 − 256 bits. ChaCha20-Poly1305: RFC 8439 §2.8 gives 274,877,906,880
    /// and the module refuses that length, so the bound is one byte below it.
    pub const fn max_plaintext_len(self) -> u64 {
        match self {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => (1 << 36) - 32,
            AeadAlgorithm::Chacha20Poly1305 => 274_877_906_879,
        }
    }
}

impl FromStr for AeadAlgorithm {
    type Err = ParseAlgorithmError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        AeadAlgorithm::ALL
            .iter()
            .copied()
            .find(|a| a.as_str() == s)
            .ok_or_else(|| ParseAlgorithmError(s.to_string()))
    }
}

impl fmt::Display for AeadAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A TLS protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsVersion {
    /// TLS 1.2.
    Tls12,
    /// TLS 1.3.
    Tls13,
}

impl TlsVersion {
    /// The TLS ProtocolVersion codepoint.
    pub const fn iana(self) -> u16 {
        match self {
            TlsVersion::Tls12 => 0x0303,
            TlsVersion::Tls13 => 0x0304,
        }
    }

    /// Every TLS version.
    pub const ALL: &'static [TlsVersion] = &[TlsVersion::Tls12, TlsVersion::Tls13];

    /// The position of `self` in [`Self::ALL`].
    #[cfg(test)]
    pub(crate) const fn ordinal(self) -> usize {
        match self {
            TlsVersion::Tls12 => 0,
            TlsVersion::Tls13 => 1,
        }
    }
}

/// Any algorithm the capability table has a cell for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// A signature key algorithm.
    Signature(SignatureAlgorithm),
    /// A TLS signature scheme.
    Scheme(TlsSignatureScheme),
    /// A key-exchange group.
    Kx(KxGroup),
    /// A cipher suite.
    Cipher(CipherSuite),
    /// A hash function.
    Hash(HashAlgorithm),
    /// A TLS version.
    Protocol(TlsVersion),
    /// A message authentication code.
    Mac(MacAlgorithm),
    /// A key-derivation function.
    Kdf(KdfAlgorithm),
    /// A key-agreement algorithm outside TLS.
    KeyAgreement(KeyAgreementAlgorithm),
    /// An AEAD algorithm outside TLS.
    Aead(AeadAlgorithm),
    /// A key-encapsulation algorithm outside TLS, as a key pair and its encapsulation.
    Kem(KemAlgorithm),
    /// A key-encapsulation algorithm whose shared key leaves through a key-derivation function.
    KemDerive(KemAlgorithm),
    /// A key-encapsulation algorithm whose shared key is used directly as an AEAD key.
    KemDirect(KemAlgorithm),
    /// An RSA-OAEP key-transport algorithm outside TLS.
    KeyTransport(KeyTransportAlgorithm),
}

impl Algorithm {
    /// Every algorithm, in family order.
    pub fn all() -> Vec<Algorithm> {
        let mut v = Vec::new();
        v.extend(
            SignatureAlgorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::Signature)
                .collect::<Vec<_>>(),
        );
        v.extend(
            TlsSignatureScheme::ALL
                .iter()
                .copied()
                .map(Algorithm::Scheme)
                .collect::<Vec<_>>(),
        );
        v.extend(
            KxGroup::ALL
                .iter()
                .copied()
                .map(Algorithm::Kx)
                .collect::<Vec<_>>(),
        );
        v.extend(
            CipherSuite::ALL
                .iter()
                .copied()
                .map(Algorithm::Cipher)
                .collect::<Vec<_>>(),
        );
        v.extend(
            HashAlgorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::Hash)
                .collect::<Vec<_>>(),
        );
        v.extend(
            TlsVersion::ALL
                .iter()
                .copied()
                .map(Algorithm::Protocol)
                .collect::<Vec<_>>(),
        );
        v.extend(
            MacAlgorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::Mac)
                .collect::<Vec<_>>(),
        );
        v.extend(
            KdfAlgorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::Kdf)
                .collect::<Vec<_>>(),
        );
        v.extend(
            KeyAgreementAlgorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::KeyAgreement)
                .collect::<Vec<_>>(),
        );
        v.extend(
            AeadAlgorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::Aead)
                .collect::<Vec<_>>(),
        );
        v.extend(KemAlgorithm::ALL.iter().copied().map(Algorithm::Kem));
        v.extend(KemAlgorithm::ALL.iter().copied().map(Algorithm::KemDerive));
        v.extend(KemAlgorithm::ALL.iter().copied().map(Algorithm::KemDirect));
        v.extend(
            KeyTransportAlgorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::KeyTransport),
        );
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_256_bit_curves_are_p256_x25519_and_ed25519() {
        fn on<X: Copy>(all: &[X], is: fn(X) -> bool) -> Vec<X> {
            all.iter().copied().filter(|x| is(*x)).collect()
        }
        assert_eq!(
            on(
                SignatureAlgorithm::ALL,
                SignatureAlgorithm::is_256_bit_curve
            ),
            [
                SignatureAlgorithm::EcdsaP256Sha256,
                SignatureAlgorithm::Ed25519
            ]
        );
        assert_eq!(
            on(
                TlsSignatureScheme::ALL,
                TlsSignatureScheme::is_256_bit_curve
            ),
            [
                TlsSignatureScheme::EcdsaNistp256Sha256,
                TlsSignatureScheme::Ed25519
            ]
        );
        assert_eq!(
            on(KxGroup::ALL, KxGroup::is_256_bit_curve),
            [KxGroup::Secp256r1, KxGroup::X25519]
        );
        assert_eq!(
            on(
                KeyAgreementAlgorithm::ALL,
                KeyAgreementAlgorithm::is_256_bit_curve
            ),
            [
                KeyAgreementAlgorithm::EcdhP256,
                KeyAgreementAlgorithm::X25519
            ]
        );
    }

    #[test]
    fn usability_helpers_decide_per_version() {
        use TlsSignatureScheme as T;
        assert!(KxGroup::Secp384r1.usable_in(TlsVersion::Tls12));
        assert!(!KxGroup::MlKem1024.usable_in(TlsVersion::Tls12));
        assert!(KxGroup::MlKem1024.usable_in(TlsVersion::Tls13));
        assert!(T::RsaPkcs1Sha256.usable_in(TlsVersion::Tls12));
        assert!(!T::RsaPkcs1Sha256.usable_in(TlsVersion::Tls13));
        assert!(T::MlDsa87.usable_in(TlsVersion::Tls13));
        assert!(!T::MlDsa87.usable_in(TlsVersion::Tls12));
        assert!(T::Ed25519.usable_in(TlsVersion::Tls12));
        let c = CipherSuite::Tls12EcdheEcdsaAes256GcmSha384;
        assert!(c.signs_with(T::EcdsaNistp384Sha384));
        assert!(!c.signs_with(T::RsaPssSha384));
        let r = CipherSuite::Tls12EcdheRsaAes256GcmSha384;
        assert!(r.signs_with(T::RsaPkcs1Sha384));
        assert!(!r.signs_with(T::Ed25519));
        let t13 = CipherSuite::Tls13Aes256GcmSha384;
        assert!(t13.signs_with(T::MlDsa87));
        assert!(!t13.signs_with(T::RsaPkcs1Sha384));
    }

    #[test]
    fn preference_is_the_canonical_order() {
        let mut all = TlsSignatureScheme::ALL.to_vec();
        all.sort_by_key(|t| t.preference());
        assert_eq!(
            all.into_iter()
                .map(TlsSignatureScheme::iana)
                .collect::<Vec<_>>(),
            [
                0x0906, 0x0503, 0x0403, 0x0603, 0x0807, 0x0805, 0x0806, 0x0804, 0x0501, 0x0601,
                0x0401
            ]
        );
        let mut ranks = TlsSignatureScheme::ALL
            .iter()
            .copied()
            .map(TlsSignatureScheme::preference)
            .collect::<Vec<_>>();
        ranks.sort_unstable();
        assert_eq!(ranks, std::array::from_fn::<u8, 11, _>(|i| i as u8));
    }

    #[test]
    fn every_preference_is_a_bit_of_the_handshake_scheme_mask() {
        for &t in TlsSignatureScheme::ALL {
            assert!(u32::from(t.preference()) < u64::BITS, "{t:?}");
            assert!(
                usize::from(t.preference()) < TlsSignatureScheme::ALL.len(),
                "{t:?}"
            );
        }
    }

    #[test]
    fn post_quantum_groups_are_the_ml_kem_ones() {
        assert_eq!(
            KxGroup::ALL
                .iter()
                .copied()
                .map(KxGroup::is_post_quantum)
                .collect::<Vec<_>>(),
            [true, true, true, true, false, false, false]
        );
    }

    #[test]
    fn signature_names_are_stable_and_round_trip() {
        assert_eq!(
            SignatureAlgorithm::ALL
                .iter()
                .copied()
                .map(SignatureAlgorithm::as_str)
                .collect::<Vec<_>>(),
            [
                "ml-dsa-87",
                "ecdsa-p256-sha256",
                "ecdsa-p384-sha384",
                "ecdsa-p521-sha384",
                "ecdsa-p521-sha512",
                "ed25519",
                "rsa2048-sha384",
                "rsa3072-sha384",
                "rsa4096-sha384",
                "rsa2048-sha384-pss",
                "rsa3072-sha384-pss",
                "rsa4096-sha384-pss",
            ]
        );
        for &a in SignatureAlgorithm::ALL {
            assert_eq!(a.as_str().parse::<SignatureAlgorithm>().unwrap(), a);
            assert_eq!(a.to_string(), a.as_str());
        }
        assert_eq!(
            ParseAlgorithmError("p384".to_string()).to_string(),
            "unknown algorithm name \"p384\""
        );
        for bad in [
            "",
            "p384",
            "ML-DSA-87",
            "ml-dsa-65",
            "rsa-2048",
            "ecdsa-p256-sha384",
            "rsa3072-pss",
            "rsa3072-sha256-pss",
            "RSA3072-SHA384-PSS",
            "rsa3072-sha384-pss ",
        ] {
            assert_eq!(
                bad.parse::<SignatureAlgorithm>(),
                Err(ParseAlgorithmError(bad.to_string())),
                "{bad}"
            );
        }
    }

    #[test]
    fn every_key_algorithm_has_its_tls_scheme() {
        use SignatureAlgorithm as S;
        use TlsSignatureScheme as T;
        let table = [
            (S::MlDsa87, Some(T::MlDsa87)),
            (S::EcdsaP256Sha256, Some(T::EcdsaNistp256Sha256)),
            (S::EcdsaP384Sha384, Some(T::EcdsaNistp384Sha384)),
            (S::EcdsaP521Sha384, Some(T::EcdsaNistp521Sha512)),
            (S::EcdsaP521Sha512, Some(T::EcdsaNistp521Sha512)),
            (S::Ed25519, Some(T::Ed25519)),
            (S::Rsa2048Sha384, Some(T::RsaPssSha384)),
            (S::Rsa3072Sha384, Some(T::RsaPssSha384)),
            (S::Rsa4096Sha384, Some(T::RsaPssSha384)),
            (S::Rsa2048Sha384Pss, None),
            (S::Rsa3072Sha384Pss, None),
            (S::Rsa4096Sha384Pss, None),
        ];
        assert_eq!(table.len(), SignatureAlgorithm::ALL.len());
        for (s, t) in table {
            assert_eq!(s.tls_scheme(), t, "{s}");
        }
    }

    #[test]
    fn cipher_suites_know_their_version() {
        use TlsVersion::{Tls12, Tls13};
        assert_eq!(
            CipherSuite::ALL
                .iter()
                .copied()
                .map(CipherSuite::version)
                .collect::<Vec<_>>(),
            [
                Tls13, Tls13, Tls13, Tls12, Tls12, Tls12, Tls12, Tls12, Tls12
            ]
        );
    }

    #[test]
    fn iana_codepoints_are_the_registry_values() {
        use CipherSuite as C;
        use KxGroup as K;
        use TlsSignatureScheme as T;
        assert_eq!(
            C::ALL.iter().copied().map(C::iana).collect::<Vec<_>>(),
            [
                0x1302, 0x1301, 0x1303, 0xC02C, 0xC02B, 0xCCA9, 0xC030, 0xC02F, 0xCCA8
            ]
        );
        assert_eq!(
            K::ALL.iter().copied().map(K::iana).collect::<Vec<_>>(),
            [0x0202, 0x11ED, 0x11EC, 0x11EB, 0x0018, 0x0017, 0x001D]
        );
        assert_eq!(
            T::ALL.iter().copied().map(T::iana).collect::<Vec<_>>(),
            [
                0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
                0x0906
            ]
        );
        assert_eq!(
            TlsVersion::ALL
                .iter()
                .copied()
                .map(TlsVersion::iana)
                .collect::<Vec<_>>(),
            [0x0303, 0x0304]
        );
    }

    #[test]
    fn signature_oids_are_the_registry_values() {
        use SignatureAlgorithm as S;
        assert_eq!(
            S::ALL
                .iter()
                .copied()
                .map(S::signature_oid)
                .collect::<Vec<_>>(),
            [
                "2.16.840.1.101.3.4.3.19",
                "1.2.840.10045.4.3.2",
                "1.2.840.10045.4.3.3",
                "1.2.840.10045.4.3.3",
                "1.2.840.10045.4.3.4",
                "1.3.101.112",
                "1.2.840.113549.1.1.12",
                "1.2.840.113549.1.1.12",
                "1.2.840.113549.1.1.12",
                "1.2.840.113549.1.1.10",
                "1.2.840.113549.1.1.10",
                "1.2.840.113549.1.1.10",
            ]
        );
    }

    #[test]
    fn hash_lengths() {
        assert_eq!(
            HashAlgorithm::ALL
                .iter()
                .copied()
                .map(HashAlgorithm::output_len)
                .collect::<Vec<_>>(),
            [32, 48, 64, 32, 48, 64]
        );
    }

    #[test]
    fn hash_names_are_stable_and_round_trip() {
        assert_eq!(
            HashAlgorithm::ALL
                .iter()
                .copied()
                .map(HashAlgorithm::as_str)
                .collect::<Vec<_>>(),
            [
                "sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512"
            ]
        );
        for &h in HashAlgorithm::ALL {
            assert_eq!(h.as_str().parse::<HashAlgorithm>(), Ok(h));
            assert_eq!(h.to_string(), h.as_str());
        }
        for bad in [
            "", "SHA256", "sha-256", "sha256 ", "sha3_256", "sha3256", "sha224", "sha3-224",
            "shake256",
        ] {
            assert_eq!(
                bad.parse::<HashAlgorithm>(),
                Err(ParseAlgorithmError(bad.to_string())),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn algorithm_all_is_every_variant_once() {
        let all = Algorithm::all();
        let expected = SignatureAlgorithm::ALL.len()
            + TlsSignatureScheme::ALL.len()
            + KxGroup::ALL.len()
            + CipherSuite::ALL.len()
            + HashAlgorithm::ALL.len()
            + TlsVersion::ALL.len()
            + MacAlgorithm::ALL.len()
            + KdfAlgorithm::ALL.len()
            + KeyAgreementAlgorithm::ALL.len()
            + AeadAlgorithm::ALL.len()
            + 3 * KemAlgorithm::ALL.len()
            + KeyTransportAlgorithm::ALL.len();
        assert_eq!(all.len(), expected);
        assert_eq!(expected, 12 + 11 + 7 + 9 + 6 + 2 + 3 + 6 + 4 + 3 + 9 + 12);
        for (i, a) in all.iter().enumerate() {
            assert!(!all[i + 1..].contains(a), "{a:?} twice");
        }
        assert_eq!(
            all[all.len() - 37..all.len() - 34],
            MacAlgorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::Mac)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            all[all.len() - 34..all.len() - 28],
            KdfAlgorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::Kdf)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            all[all.len() - 28..all.len() - 24],
            KeyAgreementAlgorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::KeyAgreement)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            all[all.len() - 24..all.len() - 21],
            AeadAlgorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::Aead)
                .collect::<Vec<_>>()
        );
        let kems = [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
        ];
        let mut tail = Vec::new();
        tail.extend(kems.map(Algorithm::Kem));
        tail.extend(kems.map(Algorithm::KemDerive));
        tail.extend(kems.map(Algorithm::KemDirect));
        assert_eq!(all[all.len() - 21..all.len() - 12], tail);
        assert_eq!(
            all[all.len() - 12..],
            KeyTransportAlgorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::KeyTransport)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn key_transport_names_round_trip() {
        assert_eq!(
            KeyTransportAlgorithm::RsaOaep3072Sha384.as_str(),
            "rsa-oaep-3072-sha384"
        );
        assert_eq!(
            KeyTransportAlgorithm::ALL
                .iter()
                .copied()
                .map(KeyTransportAlgorithm::as_str)
                .collect::<Vec<_>>(),
            [
                "rsa-oaep-2048-sha1",
                "rsa-oaep-2048-sha256",
                "rsa-oaep-2048-sha384",
                "rsa-oaep-2048-sha512",
                "rsa-oaep-3072-sha1",
                "rsa-oaep-3072-sha256",
                "rsa-oaep-3072-sha384",
                "rsa-oaep-3072-sha512",
                "rsa-oaep-4096-sha1",
                "rsa-oaep-4096-sha256",
                "rsa-oaep-4096-sha384",
                "rsa-oaep-4096-sha512",
            ]
        );
        for &a in KeyTransportAlgorithm::ALL {
            assert_eq!(a.as_str().parse::<KeyTransportAlgorithm>(), Ok(a));
            assert_eq!(a.to_string(), a.as_str());
        }
        for bad in [
            "",
            "rsa-oaep",
            "rsa-oaep-2048",
            "RSA-OAEP-2048-SHA256",
            "rsa-oaep-2048-sha256 ",
            "rsa-oaep-1024-sha256",
            "rsa-oaep-2048-sha224",
            "rsa-oaep-2048-sha3-256",
            "rsa-2048-sha256",
        ] {
            assert_eq!(
                bad.parse::<KeyTransportAlgorithm>(),
                Err(ParseAlgorithmError(bad.to_string())),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn key_transport_algorithm_all_lists_every_variant_in_ordinal_order() {
        assert_eq!(KeyTransportAlgorithm::ALL.len(), 12);
        assert_eq!(
            KeyTransportAlgorithm::ALL
                .iter()
                .copied()
                .map(KeyTransportAlgorithm::ordinal)
                .collect::<Vec<_>>(),
            std::array::from_fn::<usize, 12, _>(|i| i)
        );
    }

    #[test]
    fn key_transport_modulus_and_hash_cover_the_grid() {
        use KeyTransportAlgorithm as K;
        assert_eq!(
            KeyTransportAlgorithm::ALL
                .iter()
                .map(|a| (a.modulus_bits(), a.hash()))
                .collect::<Vec<_>>(),
            [
                (2048, "sha1"),
                (2048, "sha256"),
                (2048, "sha384"),
                (2048, "sha512"),
                (3072, "sha1"),
                (3072, "sha256"),
                (3072, "sha384"),
                (3072, "sha512"),
                (4096, "sha1"),
                (4096, "sha256"),
                (4096, "sha384"),
                (4096, "sha512"),
            ]
        );
        assert_eq!(K::RsaOaep2048Sha1.modulus_bits(), 2048);
        assert_eq!(K::RsaOaep4096Sha512.hash(), "sha512");
    }

    #[test]
    fn key_transport_lengths_follow_rfc_8017() {
        assert_eq!(
            KeyTransportAlgorithm::ALL
                .iter()
                .map(|a| (a.ciphertext_len(), a.max_plaintext_len()))
                .collect::<Vec<_>>(),
            [
                (256, 214),
                (256, 190),
                (256, 158),
                (256, 126),
                (384, 342),
                (384, 318),
                (384, 286),
                (384, 254),
                (512, 470),
                (512, 446),
                (512, 414),
                (512, 382),
            ]
        );
    }

    #[test]
    fn kem_names_round_trip() {
        assert_eq!(KemAlgorithm::MlKem768.as_str(), "ml-kem-768");
        assert_eq!(
            KemAlgorithm::ALL
                .iter()
                .copied()
                .map(KemAlgorithm::as_str)
                .collect::<Vec<_>>(),
            ["ml-kem-512", "ml-kem-768", "ml-kem-1024"]
        );
        for &a in KemAlgorithm::ALL {
            assert_eq!(a.as_str().parse::<KemAlgorithm>(), Ok(a));
            assert_eq!(a.to_string(), a.as_str());
        }
        for bad in [
            "",
            "ml-kem",
            "ML-KEM-768",
            "ml-kem-768 ",
            "mlkem768",
            "kyber768",
        ] {
            assert_eq!(
                bad.parse::<KemAlgorithm>(),
                Err(ParseAlgorithmError(bad.to_string())),
                "{bad:?}"
            );
        }
        assert_eq!(
            KemAlgorithm::ALL
                .iter()
                .copied()
                .map(KemAlgorithm::ordinal)
                .collect::<Vec<_>>(),
            [0, 1, 2]
        );
    }

    #[test]
    fn kem_lengths_are_fips_203_table_3() {
        assert_eq!(
            KemAlgorithm::ALL
                .iter()
                .map(|a| (
                    a.encapsulation_key_len(),
                    a.decapsulation_key_len(),
                    a.ciphertext_len()
                ))
                .collect::<Vec<_>>(),
            [(800, 1632, 768), (1184, 2400, 1088), (1568, 3168, 1568)]
        );
        assert_eq!(KemAlgorithm::SHARED_KEY_LEN, 32);
    }

    #[test]
    fn aead_algorithm_all_lists_every_variant_in_ordinal_order() {
        assert_eq!(
            AeadAlgorithm::ALL,
            [
                AeadAlgorithm::Aes128Gcm,
                AeadAlgorithm::Aes256Gcm,
                AeadAlgorithm::Chacha20Poly1305,
            ]
        );
        assert_eq!(
            AeadAlgorithm::ALL
                .iter()
                .copied()
                .map(AeadAlgorithm::ordinal)
                .collect::<Vec<_>>(),
            std::array::from_fn::<usize, 3, _>(|i| i)
        );
    }

    #[test]
    fn aead_names_are_stable_and_round_trip() {
        assert_eq!(
            AeadAlgorithm::ALL
                .iter()
                .copied()
                .map(AeadAlgorithm::as_str)
                .collect::<Vec<_>>(),
            ["aes-128-gcm", "aes-256-gcm", "chacha20-poly1305"]
        );
        for &a in AeadAlgorithm::ALL {
            assert_eq!(a.as_str().parse::<AeadAlgorithm>(), Ok(a));
            assert_eq!(a.to_string(), a.as_str());
        }
        for bad in [
            "",
            "aes256gcm",
            "AES-256-GCM",
            "aes-256-gcm ",
            "aes-192-gcm",
            "chacha20",
        ] {
            assert_eq!(
                bad.parse::<AeadAlgorithm>(),
                Err(ParseAlgorithmError(bad.to_string())),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn each_aead_knows_its_key_and_plaintext_limits() {
        assert_eq!(
            AeadAlgorithm::ALL
                .iter()
                .map(|a| (a.key_len(), a.max_plaintext_len()))
                .collect::<Vec<_>>(),
            [
                (16, 68_719_476_704),
                (32, 68_719_476_704),
                (32, 274_877_906_879)
            ]
        );
        assert_eq!(
            AeadAlgorithm::Aes256Gcm.max_plaintext_len(),
            ((1 << 39) - 256) / 8
        );
        assert_eq!(
            AeadAlgorithm::Chacha20Poly1305.max_plaintext_len(),
            64 * ((1 << 32) - 1) - 1
        );
    }

    #[test]
    fn mac_algorithm_all_lists_every_variant_in_ordinal_order() {
        assert_eq!(
            MacAlgorithm::ALL,
            [
                MacAlgorithm::HmacSha256,
                MacAlgorithm::HmacSha384,
                MacAlgorithm::HmacSha512
            ]
        );
        assert_eq!(
            MacAlgorithm::ALL
                .iter()
                .copied()
                .map(MacAlgorithm::ordinal)
                .collect::<Vec<_>>(),
            [0, 1, 2]
        );
    }

    #[test]
    fn each_mac_names_its_hash_and_a_full_length_tag() {
        assert_eq!(
            MacAlgorithm::ALL
                .iter()
                .copied()
                .map(MacAlgorithm::hash)
                .collect::<Vec<_>>(),
            [
                HashAlgorithm::Sha256,
                HashAlgorithm::Sha384,
                HashAlgorithm::Sha512
            ]
        );
        assert_eq!(
            MacAlgorithm::ALL
                .iter()
                .copied()
                .map(MacAlgorithm::tag_len)
                .collect::<Vec<_>>(),
            [32, 48, 64]
        );
    }

    #[test]
    fn kdf_algorithm_all_lists_every_variant_in_ordinal_order() {
        assert_eq!(
            KdfAlgorithm::ALL,
            [
                KdfAlgorithm::HkdfSha256,
                KdfAlgorithm::HkdfSha384,
                KdfAlgorithm::HkdfSha512,
                KdfAlgorithm::OneStepSha256,
                KdfAlgorithm::OneStepSha384,
                KdfAlgorithm::OneStepSha512,
            ]
        );
        assert_eq!(
            KdfAlgorithm::ALL
                .iter()
                .copied()
                .map(KdfAlgorithm::ordinal)
                .collect::<Vec<_>>(),
            std::array::from_fn::<usize, 6, _>(|i| i)
        );
    }

    #[test]
    fn each_kdf_names_its_hash_and_its_output_limit() {
        use HashAlgorithm::{Sha256, Sha384, Sha512};
        assert_eq!(
            KdfAlgorithm::ALL
                .iter()
                .copied()
                .map(KdfAlgorithm::hash)
                .collect::<Vec<_>>(),
            [Sha256, Sha384, Sha512, Sha256, Sha384, Sha512]
        );
        assert_eq!(
            KdfAlgorithm::ALL
                .iter()
                .copied()
                .map(KdfAlgorithm::max_output_len)
                .collect::<Vec<_>>(),
            [
                8160,
                12240,
                16320,
                1_073_741_824,
                1_073_741_824,
                1_073_741_824
            ]
        );
    }

    #[test]
    fn key_agreement_algorithm_all_lists_every_variant_in_ordinal_order() {
        assert_eq!(
            KeyAgreementAlgorithm::ALL,
            [
                KeyAgreementAlgorithm::EcdhP256,
                KeyAgreementAlgorithm::EcdhP384,
                KeyAgreementAlgorithm::EcdhP521,
                KeyAgreementAlgorithm::X25519,
            ]
        );
        assert_eq!(
            KeyAgreementAlgorithm::ALL
                .iter()
                .copied()
                .map(KeyAgreementAlgorithm::ordinal)
                .collect::<Vec<_>>(),
            std::array::from_fn::<usize, 4, _>(|i| i)
        );
    }

    #[test]
    fn key_agreement_names_are_stable_and_round_trip() {
        assert_eq!(
            KeyAgreementAlgorithm::ALL
                .iter()
                .copied()
                .map(KeyAgreementAlgorithm::as_str)
                .collect::<Vec<_>>(),
            ["ecdh-p256", "ecdh-p384", "ecdh-p521", "x25519"]
        );
        for &a in KeyAgreementAlgorithm::ALL {
            assert_eq!(a.as_str().parse::<KeyAgreementAlgorithm>(), Ok(a));
            assert_eq!(a.to_string(), a.as_str());
        }
        for bad in ["", "p384", "ECDH-P384", "ecdh-p384 ", "x448", "secp384r1"] {
            assert_eq!(
                bad.parse::<KeyAgreementAlgorithm>(),
                Err(ParseAlgorithmError(bad.to_string())),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn signature_algorithm_all_lists_every_variant_in_ordinal_order() {
        assert_eq!(
            SignatureAlgorithm::ALL[9..],
            [
                SignatureAlgorithm::Rsa2048Sha384Pss,
                SignatureAlgorithm::Rsa3072Sha384Pss,
                SignatureAlgorithm::Rsa4096Sha384Pss,
            ]
        );
        assert_eq!(
            SignatureAlgorithm::ALL
                .iter()
                .copied()
                .map(SignatureAlgorithm::ordinal)
                .collect::<Vec<_>>(),
            std::array::from_fn::<usize, 12, _>(|i| i)
        );
    }

    #[test]
    fn tls_signature_scheme_all_lists_every_variant_in_ordinal_order() {
        assert_eq!(
            TlsSignatureScheme::ALL
                .iter()
                .copied()
                .map(TlsSignatureScheme::ordinal)
                .collect::<Vec<_>>(),
            std::array::from_fn::<usize, 11, _>(|i| i)
        );
    }

    #[test]
    fn cipher_suite_all_lists_every_variant_in_ordinal_order() {
        assert_eq!(
            CipherSuite::ALL
                .iter()
                .copied()
                .map(CipherSuite::ordinal)
                .collect::<Vec<_>>(),
            std::array::from_fn::<usize, 9, _>(|i| i)
        );
    }

    #[test]
    fn kx_group_all_lists_every_variant_in_ordinal_order() {
        assert_eq!(
            KxGroup::ALL
                .iter()
                .copied()
                .map(KxGroup::ordinal)
                .collect::<Vec<_>>(),
            std::array::from_fn::<usize, 7, _>(|i| i)
        );
    }

    #[test]
    fn hash_algorithm_all_lists_every_variant_in_ordinal_order() {
        assert_eq!(
            HashAlgorithm::ALL,
            [
                HashAlgorithm::Sha256,
                HashAlgorithm::Sha384,
                HashAlgorithm::Sha512,
                HashAlgorithm::Sha3_256,
                HashAlgorithm::Sha3_384,
                HashAlgorithm::Sha3_512,
            ]
        );
        assert_eq!(
            HashAlgorithm::ALL
                .iter()
                .copied()
                .map(HashAlgorithm::ordinal)
                .collect::<Vec<_>>(),
            std::array::from_fn::<usize, 6, _>(|i| i)
        );
    }

    #[test]
    fn tls_version_all_lists_every_variant_in_ordinal_order() {
        assert_eq!(
            TlsVersion::ALL
                .iter()
                .copied()
                .map(TlsVersion::ordinal)
                .collect::<Vec<_>>(),
            std::array::from_fn::<usize, 2, _>(|i| i)
        );
    }
}
