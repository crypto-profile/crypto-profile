//! What each AWS-LC FIPS module can do and what its security policy says about each algorithm,
//! cited by table and page for every sourced cell, and the conditions that policy places on the
//! application calling the module, which the crate meets through its own APIs.
use crate::algorithm::*;
use crate::error::CryptoError;

/// An AWS-LC FIPS module line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ModuleLine {
    /// AWS-LC FIPS 3.x (aws-lc-rs 1.17).
    AwsLcFips3,
    /// AWS-LC FIPS 4.x (aws-lc-rs 1.18 and later).
    AwsLcFips4,
}

/// How the FIPS module is linked; each linkage is a separate module, with its own certificate or
/// submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Linkage {
    /// Linked into the binary.
    Static,
    /// Loaded as a shared library.
    Dynamic,
}

/// An AWS-LC FIPS module: a line and a linkage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Module {
    /// The module line.
    pub line: ModuleLine,
    /// The linkage.
    pub linkage: Linkage,
}

/// A certificate's CMVP status as recorded when this crate version was released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertStatus {
    /// On the CMVP validated list.
    Validated,
    /// Submitted and in CMVP review, on the CMVP Modules In Process list; not validated.
    InProcess,
    /// Moved to the CMVP historical list.
    Historical,
}

/// The certificate a module carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Certificate {
    /// The module's name, with its certified release.
    pub module_name: &'static str,
    /// The certificate number, absent while in review.
    pub number: Option<u32>,
    /// The status when this crate version was released; the CMVP list is authoritative.
    pub status: CertStatus,
    /// The security policy URL, absent while none is published.
    pub policy: Option<&'static str>,
}

/// A module's approval status for one algorithm, as its published evidence settles it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    /// Listed as approved; `source` cites the table.
    Approved {
        /// The security-policy citation.
        source: &'static str,
    },
    /// Not approved; `source` cites where the policy says so or omits it.
    NotApproved {
        /// The security-policy citation.
        source: &'static str,
    },
    /// One published CAVP certificate for this module shows every operation the cell needs, with
    /// the parameters `cavp` names, but no security policy lists it as approved. Never approved.
    /// No cell uses it since every supported module has a published security policy
    /// (decision 0020); it is kept for a module that has none.
    AlgorithmTested {
        /// The certificate, and the capabilities and parameters it shows.
        cavp: &'static str,
    },
    /// The module's evidence does not settle it: the policy neither approves it nor rules it out,
    /// or it is a composition the module does not claim. Treated as not approved; an integrator
    /// may assess the composition itself.
    Unverified,
}

impl Approval {
    /// Whether the cell is approved. Only `Approved` is; `AlgorithmTested` and `Unverified` are not.
    pub const fn is_approved(self) -> bool {
        matches!(self, Approval::Approved { .. })
    }
}

/// One cell of the capability table. A cipher suite cell speaks only to the suite's algorithms;
/// whether its protocol version is approved is the `Protocol` cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    /// The backend for this module implements the algorithm.
    pub available: bool,
    /// The module's approval status for it.
    pub approval: Approval,
}

/// A condition a security policy places on the application that calls the module. The crate
/// meets it only when the module is used through the crate's own APIs (decision 0020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Condition {
    /// The module is used by an application that implements the TLS protocol: the crate's
    /// provider in a rustls handshake. A group called outside a handshake is not.
    TlsApplication,
    /// ECDH ephemeral keys come from the module's key pair generation service.
    ModuleEphemeralKeyPairs,
    /// The TLS 1.2 KDF runs with the extended master secret (RFC 7627), which rustls requires of a
    /// FIPS-classified configuration.
    ExtendedMasterSecret,
    /// TLS 1.2 records are sealed by the module's TLS 1.2 GCM implementation (IG C.H Scenario 1).
    GcmTls12Records,
    /// TLS 1.3 records are sealed by the module's TLS 1.3 GCM implementation (IG C.H Scenario 5).
    /// QUIC packet protection is not, and is outside this condition.
    GcmTls13Records,
    /// The module draws each AES-GCM IV from its DRBG inside the seal (IG C.H Scenario 2).
    GcmRandomIv,
    /// An ephemeral ML-KEM key pair is used for one key establishment only and destroyed as soon
    /// as possible (SP 800-227).
    KemEphemeralSingleUse,
}

/// A condition on one cell, with the security-policy text that imposes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Handling {
    /// The condition.
    pub condition: Condition,
    /// The security-policy citation.
    pub source: &'static str,
}

const POLICY_5314: &str = "https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5314.pdf";
const POLICY_5298: &str = "https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5298.pdf";
const POLICY_5596: &str = "https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5596.pdf";
const POLICY_5595: &str = "https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5595.pdf";

/// The certificate for a module.
pub const fn certificate(m: Module) -> Certificate {
    match (m.line, m.linkage) {
        (ModuleLine::AwsLcFips3, Linkage::Static) => Certificate {
            module_name: "AWS-LC 3 Cryptographic Module (static), AWS-LC FIPS 3.1.0",
            number: Some(5314),
            status: CertStatus::Validated,
            policy: Some(POLICY_5314),
        },
        (ModuleLine::AwsLcFips3, Linkage::Dynamic) => Certificate {
            module_name: "AWS-LC 3 Cryptographic Module (dynamic), AWS-LC FIPS 3.1.0",
            number: Some(5298),
            status: CertStatus::Validated,
            policy: Some(POLICY_5298),
        },
        (ModuleLine::AwsLcFips4, Linkage::Static) => Certificate {
            module_name: "AWS-LC 4 Cryptographic Module (static), AWS-LC FIPS 4.0.0",
            number: Some(5596),
            status: CertStatus::Validated,
            policy: Some(POLICY_5596),
        },
        (ModuleLine::AwsLcFips4, Linkage::Dynamic) => Certificate {
            module_name: "AWS-LC 4 Cryptographic Module (dynamic), AWS-LC FIPS 4.0.0",
            number: Some(5595),
            status: CertStatus::Validated,
            policy: Some(POLICY_5595),
        },
    }
}

/// One security policy's citations, each with that policy's own pages.
struct Policy {
    table5: &'static str,
    absent: &'static str,
    x25519: &'static str,
    ecdh_outside_tls: &'static str,
    gcm_tls12: &'static str,
    gcm_tls13: &'static str,
    gcm_random_iv: &'static str,
    tls12_ems: &'static str,
    one_step: &'static str,
    kem: &'static str,
    kem_derive: Approval,
    rsa_oaep: &'static str,
    ecdh_in_tls: &'static [Handling],
    ems: &'static [Handling],
    tls12_records: &'static [Handling],
    tls13_records: &'static [Handling],
    random_iv: &'static [Handling],
    kem_ephemeral: &'static [Handling],
}

const P5314: Policy = Policy {
    table5: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), Table 5, pp. 8-11",
    absent: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static): not listed in Tables 5-8",
    x25519: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static): not listed in Tables 5-8; FIPS 140-3 IG C.K Resolution 5 (August 19, 2026 edition, p. 160)",
    ecdh_outside_tls: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), p. 20: the SP 800-56Ar3 assurances hold only with an application that implements the TLS protocol, for ephemeral keys from the module's key pair generation; \"The module does not support static keys\"",
    gcm_tls12: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), Table 5, p. 8 (AES-GCM); §2.7 GCM IV, Scenario 1, TLS 1.2, p. 18",
    gcm_tls13: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), Table 5, p. 8 (AES-GCM); §2.7 GCM IV, Scenario 5, TLS 1.3, p. 19 (TLS records)",
    gcm_random_iv: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), Table 5, p. 8 (AES-GCM: IV Generation Internal, IV Generation Mode 8.2.2, Key Length 128, 256); §2.7 GCM IV, Scenario 2, pp. 18-19 (EVP_aead_aes_128_gcm_randnonce, EVP_aead_aes_256_gcm_randnonce)",
    tls12_ems: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), Table 5, p. 10 (KDF TLS (CVL), SP 800-135: TLS v1.0/1.1, v1.2, no TLS v1.2 KDF RFC7627) and Table 8, p. 12 (TLS KDF using non-extended master secret: not allowed), though Table 12 (Approved Services), p. 25, lists Key Derivation with TLS KDF; FIPS 140-3 IG D.Q (April 9, 2026 edition, p. 205): the TLS 1.2 KDF shall use the extended master secret (RFC 7627), and a version not tested by the CAVP shall not be used in the approved mode; IG 2.4.B item 6 (p. 31) denotes that test separately, as TLS v1.2 KDF RFC7627",
    one_step: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), Table 5, p. 10 (KDA OneStep SP800-56Cr2; the row names no hash); its first certificate, A6288, lists SHA2-256, SHA2-384 and SHA2-512 among the auxiliary functions",
    kem: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), Table 5, p. 10 (ML-KEM KeyGen and EncapDecap: ML-KEM-512, ML-KEM-768, ML-KEM-1024); Table 9, pp. 14-15 (Key Generation with ML-KEM; Encapsulation/Decapsulation with ML-KEM, FIPS 203 Sections 7.2 and 7.3, IG D.S Scenario 1); Table 12 (Approved Services), pp. 24 and 26",
    kem_derive: Approval::Unverified,
    rsa_oaep: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), Table 8, p. 12: 'RSA encryption primitive with PKCS#1 v1.5 and OAEP padding' (Encryption) and 'RSA' (Key Encapsulation/Un-encapsulation, not compliant with SP 800-56BRev2), both Non-Approved Not Allowed; Table 13 (Non-Approved Services), pp. 29-30; §2.7, p. 20: the module does not establish SSPs using an approved KTS",
    ecdh_in_tls: &[
        Handling {
            condition: Condition::TlsApplication,
            source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), §2.7, p. 20: the module shall be used together with an application that implements the TLS protocol",
        },
        Handling {
            condition: Condition::ModuleEphemeralKeyPairs,
            source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), §2.7, p. 20: ECDH ephemeral keys from the module's Key Pair Generation service",
        },
    ],
    ems: &[Handling {
        condition: Condition::ExtendedMasterSecret,
        source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), Table 8, p. 12: TLS KDF using non-extended master secret is not allowed",
    }],
    tls12_records: &[Handling {
        condition: Condition::GcmTls12Records,
        source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), §2.7 GCM IV, p. 18: \"The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs\"",
    }],
    tls13_records: &[Handling {
        condition: Condition::GcmTls13Records,
        source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), §2.7 GCM IV, p. 18: \"The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs\"",
    }],
    random_iv: &[Handling {
        condition: Condition::GcmRandomIv,
        source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), §2.7 GCM IV, p. 18: \"The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs\"",
    }],
    kem_ephemeral: &[],
};

const P5298: Policy = Policy {
    table5: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), Table 5, pp. 8-11",
    absent: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic): not listed in Tables 5-8",
    x25519: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic): not listed in Tables 5-8; FIPS 140-3 IG C.K Resolution 5 (August 19, 2026 edition, p. 160)",
    ecdh_outside_tls: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), p. 20: the SP 800-56Ar3 assurances hold only with an application that implements the TLS protocol, for ephemeral keys from the module's key pair generation; \"The module does not support static keys\"",
    gcm_tls12: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), Table 5, p. 8 (AES-GCM); §2.7 GCM IV, Scenario 1, TLS 1.2, p. 18",
    gcm_tls13: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), Table 5, p. 8 (AES-GCM); §2.7 GCM IV, Scenario 5, TLS 1.3, p. 19 (TLS records)",
    gcm_random_iv: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), Table 5, p. 8 (AES-GCM: IV Generation Internal, IV Generation Mode 8.2.2, Key Length 128, 256); §2.7 GCM IV, Scenario 2, p. 19 (EVP_aead_aes_128_gcm_randnonce, EVP_aead_aes_256_gcm_randnonce)",
    tls12_ems: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), Table 5, p. 10 (KDF TLS (CVL), SP 800-135: TLS v1.0/1.1, v1.2, no TLS v1.2 KDF RFC7627) and Table 8, p. 12 (TLS KDF using non-extended master secret: not allowed), though Table 12 (Approved Services), p. 26, lists Key Derivation with TLS KDF; FIPS 140-3 IG D.Q (April 9, 2026 edition, p. 205): the TLS 1.2 KDF shall use the extended master secret (RFC 7627), and a version not tested by the CAVP shall not be used in the approved mode; IG 2.4.B item 6 (p. 31) denotes that test separately, as TLS v1.2 KDF RFC7627",
    one_step: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), Table 5, p. 10 (KDA OneStep SP800-56Cr2; the row names no hash); its first certificate, A6176, lists SHA2-256, SHA2-384 and SHA2-512 among the auxiliary functions",
    kem: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), Table 5, p. 10 (ML-KEM KeyGen and EncapDecap: ML-KEM-512, ML-KEM-768, ML-KEM-1024); Table 9, pp. 14-15 (Key Generation with ML-KEM; Encapsulation/Decapsulation with ML-KEM, FIPS 203 Sections 7.2 and 7.3, IG D.S Scenario 1); Table 12 (Approved Services), pp. 25 and 27",
    kem_derive: Approval::Unverified,
    rsa_oaep: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), Table 8, p. 12: 'RSA encryption primitive with PKCS#1 v1.5 and OAEP padding' (Encryption) and 'RSA' (Key Encapsulation/Un-encapsulation, not compliant with SP 800-56BRev2), both Non-Approved Not Allowed; Table 13 (Non-Approved Services), p. 31; §2.7, p. 20: the module does not establish SSPs using an approved KTS",
    ecdh_in_tls: &[
        Handling {
            condition: Condition::TlsApplication,
            source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), §2.7, p. 20: the module shall be used together with an application that implements the TLS protocol",
        },
        Handling {
            condition: Condition::ModuleEphemeralKeyPairs,
            source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), §2.7, p. 20: ECDH ephemeral keys from the module's Key Pair Generation service",
        },
    ],
    ems: &[Handling {
        condition: Condition::ExtendedMasterSecret,
        source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), Table 8, p. 12: TLS KDF using non-extended master secret is not allowed",
    }],
    tls12_records: &[Handling {
        condition: Condition::GcmTls12Records,
        source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), §2.7 GCM IV, p. 18: \"The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs\"",
    }],
    tls13_records: &[Handling {
        condition: Condition::GcmTls13Records,
        source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), §2.7 GCM IV, p. 18: \"The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs\"",
    }],
    random_iv: &[Handling {
        condition: Condition::GcmRandomIv,
        source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic), §2.7 GCM IV, p. 18: \"The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs\"",
    }],
    kem_ephemeral: &[],
};

const P5596: Policy = Policy {
    table5: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), Table 5, pp. 8-13",
    absent: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static): not listed in Tables 5-8",
    x25519: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static): not listed in Tables 5-8; FIPS 140-3 IG C.K Resolution 5 (August 19, 2026 edition, p. 160)",
    ecdh_outside_tls: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), p. 22: the SP 800-56Ar3 assurances hold only with an application that implements the TLS protocol, for ephemeral keys from the module's key pair generation; \"The module does not support static keys\"",
    gcm_tls12: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), Table 5, p. 8 (AES-GCM); §2.7 GCM IV, Scenario 1, TLS 1.2, pp. 20-21",
    gcm_tls13: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), Table 5, p. 8 (AES-GCM); §2.7 GCM IV, Scenario 5, TLS 1.3, pp. 20-21 (TLS records)",
    gcm_random_iv: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), Table 5, p. 8 (AES-GCM: IV Generation Internal, IV Generation Mode 8.2.2, Key Length 128, 256); §2.7 GCM IV, Scenario 2, pp. 20-21 (EVP_aead_aes_128_gcm_randnonce, EVP_aead_aes_256_gcm_randnonce)",
    tls12_ems: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), Table 5, p. 10 (KDF TLS (CVL), SP 800-135: TLS v1.0/1.1, v1.2, no TLS v1.2 KDF RFC7627) and Table 8, p. 14 (TLS KDF using non extended master secret: not allowed), though Table 14 (Approved Services), p. 32, lists TLS KDF Key Derivation; FIPS 140-3 IG D.Q (August 19, 2026 edition, p. 220): the TLS 1.2 KDF shall use the extended master secret (RFC 7627), and a version not tested by the CAVP shall not be used in the approved mode; IG 2.4.B item 6 (p. 45) denotes that test separately, as TLS v1.2 KDF RFC7627",
    one_step: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), Table 5, p. 10 (KDA OneStep SP800-56Cr2; the rows name no hash); A7903, which the second row lists first, lists SHA2-256, SHA2-384 and SHA2-512 among the auxiliary functions",
    kem: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), Table 5, p. 11 (ML-KEM KeyGen and EncapDecap: ML-KEM-512, ML-KEM-768, ML-KEM-1024, with Encapsulation Key Check and Decapsulation Key Check); Table 9, pp. 15-16 (Key Generation, Key Encapsulation and Key Decapsulation with ML-KEM, IG D.S Scenario 1); Table 14 (Approved Services), pp. 27-28",
    kem_derive: Approval::Approved {
        source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), Table 19 (SSP Table 1), p. 49: the ML-KEM Shared Secret Key is used by HKDF Key Derivation and Key Derivation with KDA OneStep",
    },
    rsa_oaep: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), Table 8, p. 13; Table 15 (Non-Approved Services), p. 39; §2.7, p. 22",
    ecdh_in_tls: &[
        Handling {
            condition: Condition::TlsApplication,
            source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), §2.7, p. 22: the module shall be used together with an application that implements the TLS protocol",
        },
        Handling {
            condition: Condition::ModuleEphemeralKeyPairs,
            source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), §2.7, p. 22: ECDH ephemeral keys from the module's Key Pair Generation service",
        },
    ],
    ems: &[Handling {
        condition: Condition::ExtendedMasterSecret,
        source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), Table 8, p. 14: TLS KDF using non extended master secret is not allowed",
    }],
    tls12_records: &[Handling {
        condition: Condition::GcmTls12Records,
        source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), §2.7 GCM IV, p. 20: \"The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs\"",
    }],
    tls13_records: &[Handling {
        condition: Condition::GcmTls13Records,
        source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), §2.7 GCM IV, p. 20: \"The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs\"",
    }],
    random_iv: &[Handling {
        condition: Condition::GcmRandomIv,
        source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), §2.7 GCM IV, p. 20: \"The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs\"",
    }],
    kem_ephemeral: &[Handling {
        condition: Condition::KemEphemeralSingleUse,
        source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static), §2.7, p. 23, [SP 800-227 RS6]: if an application uses an ephemeral key pair, it uses the key pair for only one execution of key-establishment via a KEM and destroys it as soon as possible",
    }],
};

const P5595: Policy = Policy {
    table5: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), Table 5, pp. 10-16",
    absent: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic): not listed in Tables 5-8",
    x25519: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic): not listed in Tables 5-8; FIPS 140-3 IG C.K Resolution 5 (August 19, 2026 edition, p. 160)",
    ecdh_outside_tls: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), pp. 29-30: the SP 800-56Ar3 assurances hold only with an application that implements the TLS protocol, for ephemeral keys from the module's key pair generation; \"The module does not support static keys\"",
    gcm_tls12: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), Table 5, p. 10 (AES-GCM); §2.7 GCM IV, Scenario 1, TLS 1.2, p. 28",
    gcm_tls13: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), Table 5, p. 10 (AES-GCM); §2.7 GCM IV, Scenario 5, TLS 1.3, p. 28 (TLS records)",
    gcm_random_iv: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), Table 5, p. 10 (AES-GCM: IV Generation Internal, IV Generation Mode 8.2.2, Key Length 128, 256); §2.7 GCM IV, Scenario 2, p. 28 (EVP_aead_aes_128_gcm_randnonce, EVP_aead_aes_256_gcm_randnonce)",
    tls12_ems: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), Table 5, p. 14 (KDF TLS (CVL), SP 800-135: TLS v1.0/1.1, v1.2, no TLS v1.2 KDF RFC7627) and Table 8, p. 18 (TLS KDF using non extended master secret: not allowed), though Table 14 (Approved Services), p. 40, lists TLS KDF Key Derivation; FIPS 140-3 IG D.Q (August 19, 2026 edition, p. 220): the TLS 1.2 KDF shall use the extended master secret (RFC 7627), and a version not tested by the CAVP shall not be used in the approved mode; IG 2.4.B item 6 (p. 45) denotes that test separately, as TLS v1.2 KDF RFC7627",
    one_step: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), Table 5, p. 13 (KDA OneStep SP800-56Cr2, the row whose first certificate is A7856: Auxiliary Function Name lists SHA2-256, SHA2-384 and SHA2-512)",
    kem: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), Table 5, p. 14 (ML-KEM KeyGen and EncapDecap: ML-KEM-512, ML-KEM-768, ML-KEM-1024, with Encapsulation Key Check and Decapsulation Key Check); Table 9, pp. 20-21 (Key Generation, Key Encapsulation and Key Decapsulation with ML-KEM, IG D.S Scenario 1); Table 14 (Approved Services), pp. 34-35",
    kem_derive: Approval::Approved {
        source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), Table 19 (SSP Table 1), p. 59: the ML-KEM Shared Secret Key is used by HKDF Key Derivation and Key Derivation with KDA OneStep",
    },
    rsa_oaep: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), Table 8, pp. 17-18; Non-Approved Services, p. 48; §2.7, p. 30",
    ecdh_in_tls: &[
        Handling {
            condition: Condition::TlsApplication,
            source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), §2.7, p. 29: the module shall be used together with an application that implements the TLS protocol",
        },
        Handling {
            condition: Condition::ModuleEphemeralKeyPairs,
            source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), §2.7, p. 29: ECDH ephemeral keys from the module's Key Pair Generation service",
        },
    ],
    ems: &[Handling {
        condition: Condition::ExtendedMasterSecret,
        source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), Table 8, p. 18: TLS KDF using non extended master secret is not allowed",
    }],
    tls12_records: &[Handling {
        condition: Condition::GcmTls12Records,
        source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), §2.7 GCM IV, p. 28: \"The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs\"",
    }],
    tls13_records: &[Handling {
        condition: Condition::GcmTls13Records,
        source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), §2.7 GCM IV, p. 28: \"The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs\"",
    }],
    random_iv: &[Handling {
        condition: Condition::GcmRandomIv,
        source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), §2.7 GCM IV, p. 28: \"The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs\"",
    }],
    kem_ephemeral: &[Handling {
        condition: Condition::KemEphemeralSingleUse,
        source: "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic), §2.7, p. 31, [SP 800-227 RS6]: if an application uses an ephemeral key pair, it uses the key pair for only one execution of key-establishment via a KEM and destroys it as soon as possible",
    }],
};

const fn policy(m: Module) -> &'static Policy {
    match (m.line, m.linkage) {
        (ModuleLine::AwsLcFips3, Linkage::Static) => &P5314,
        (ModuleLine::AwsLcFips3, Linkage::Dynamic) => &P5298,
        (ModuleLine::AwsLcFips4, Linkage::Static) => &P5596,
        (ModuleLine::AwsLcFips4, Linkage::Dynamic) => &P5595,
    }
}

const ED25519_5314: Approval = Approval::NotApproved {
    source: "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static), Table 12 (Approved Services), pp. 24-25: Signature Generation and Signature Verification list RSA and ECDSA, not EdDSA",
};

const fn ed25519(m: Module) -> Approval {
    match (m.line, m.linkage) {
        (ModuleLine::AwsLcFips3, Linkage::Static) => ED25519_5314,
        (ModuleLine::AwsLcFips3, Linkage::Dynamic)
        | (ModuleLine::AwsLcFips4, Linkage::Static | Linkage::Dynamic) => Approval::Approved {
            source: policy(m).table5,
        },
    }
}

const fn ml_dsa_available(l: ModuleLine) -> bool {
    match l {
        ModuleLine::AwsLcFips3 => false,
        ModuleLine::AwsLcFips4 => true,
    }
}

/// What the backend for `m` can do for `a`, and what that module's security policy says about it.
pub const fn capability(m: Module, a: Algorithm) -> Capability {
    let p = policy(m);
    let yes = Approval::Approved { source: p.table5 };
    let no = Approval::NotApproved { source: p.absent };
    let ml_dsa = if ml_dsa_available(m.line) {
        (true, yes)
    } else {
        (false, no)
    };
    let (available, approval) = match a {
        Algorithm::Signature(s) => match s {
            SignatureAlgorithm::MlDsa87 => ml_dsa,
            SignatureAlgorithm::Ed25519 => (true, ed25519(m)),
            SignatureAlgorithm::EcdsaP256Sha256
            | SignatureAlgorithm::EcdsaP384Sha384
            | SignatureAlgorithm::EcdsaP521Sha384
            | SignatureAlgorithm::EcdsaP521Sha512
            | SignatureAlgorithm::Rsa2048Sha384
            | SignatureAlgorithm::Rsa3072Sha384
            | SignatureAlgorithm::Rsa4096Sha384
            | SignatureAlgorithm::Rsa2048Sha384Pss
            | SignatureAlgorithm::Rsa3072Sha384Pss
            | SignatureAlgorithm::Rsa4096Sha384Pss => (true, yes),
        },
        Algorithm::Scheme(s) => match s {
            TlsSignatureScheme::MlDsa87 => ml_dsa,
            TlsSignatureScheme::Ed25519 => (true, ed25519(m)),
            TlsSignatureScheme::EcdsaNistp256Sha256
            | TlsSignatureScheme::EcdsaNistp384Sha384
            | TlsSignatureScheme::EcdsaNistp521Sha512
            | TlsSignatureScheme::RsaPssSha256
            | TlsSignatureScheme::RsaPssSha384
            | TlsSignatureScheme::RsaPssSha512
            | TlsSignatureScheme::RsaPkcs1Sha256
            | TlsSignatureScheme::RsaPkcs1Sha384
            | TlsSignatureScheme::RsaPkcs1Sha512 => (true, yes),
        },
        Algorithm::Kx(k) => match k {
            KxGroup::MlKem1024 | KxGroup::Secp384r1 | KxGroup::Secp256r1 => (true, yes),
            KxGroup::X25519 => (true, Approval::NotApproved { source: p.x25519 }),
            KxGroup::X25519MlKem768 | KxGroup::Secp256r1MlKem768 | KxGroup::Secp384r1MlKem1024 => {
                (true, Approval::Unverified)
            }
        },
        Algorithm::Cipher(c) => match c {
            CipherSuite::Tls13Aes256GcmSha384 | CipherSuite::Tls13Aes128GcmSha256 => (
                true,
                Approval::Approved {
                    source: p.gcm_tls13,
                },
            ),
            CipherSuite::Tls12EcdheEcdsaAes256GcmSha384
            | CipherSuite::Tls12EcdheEcdsaAes128GcmSha256
            | CipherSuite::Tls12EcdheRsaAes256GcmSha384
            | CipherSuite::Tls12EcdheRsaAes128GcmSha256 => (
                true,
                Approval::Approved {
                    source: p.gcm_tls12,
                },
            ),
            CipherSuite::Tls13Chacha20Poly1305Sha256
            | CipherSuite::Tls12EcdheEcdsaChacha20Poly1305Sha256
            | CipherSuite::Tls12EcdheRsaChacha20Poly1305Sha256 => (true, no),
        },
        Algorithm::Hash(h) => match h {
            HashAlgorithm::Sha256
            | HashAlgorithm::Sha384
            | HashAlgorithm::Sha512
            | HashAlgorithm::Sha3_256
            | HashAlgorithm::Sha3_384
            | HashAlgorithm::Sha3_512 => (true, yes),
        },
        Algorithm::Protocol(v) => match v {
            TlsVersion::Tls12 => (
                true,
                Approval::NotApproved {
                    source: p.tls12_ems,
                },
            ),
            TlsVersion::Tls13 => (true, Approval::Unverified),
        },
        Algorithm::Mac(m) => match m {
            MacAlgorithm::HmacSha256 | MacAlgorithm::HmacSha384 | MacAlgorithm::HmacSha512 => {
                (true, yes)
            }
        },
        Algorithm::Kdf(k) => match k {
            KdfAlgorithm::HkdfSha256 | KdfAlgorithm::HkdfSha384 | KdfAlgorithm::HkdfSha512 => {
                (true, yes)
            }
            KdfAlgorithm::OneStepSha256
            | KdfAlgorithm::OneStepSha384
            | KdfAlgorithm::OneStepSha512 => (true, Approval::Approved { source: p.one_step }),
        },
        Algorithm::KeyAgreement(k) => match k {
            KeyAgreementAlgorithm::EcdhP256
            | KeyAgreementAlgorithm::EcdhP384
            | KeyAgreementAlgorithm::EcdhP521 => (
                true,
                Approval::NotApproved {
                    source: p.ecdh_outside_tls,
                },
            ),
            KeyAgreementAlgorithm::X25519 => (true, Approval::NotApproved { source: p.x25519 }),
        },
        Algorithm::Aead(d) => match d {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => (
                true,
                Approval::Approved {
                    source: p.gcm_random_iv,
                },
            ),
            AeadAlgorithm::Chacha20Poly1305 => (true, no),
        },
        Algorithm::Kem(_) => (true, Approval::Approved { source: p.kem }),
        Algorithm::KemDerive(_) => (true, p.kem_derive),
        Algorithm::KemDirect(_) => (true, Approval::Unverified),
        Algorithm::KeyTransport(_) => (true, Approval::NotApproved { source: p.rsa_oaep }),
    };
    Capability {
        available,
        approval,
    }
}

/// The conditions `m`'s security policy places on the application for `a` that the crate
/// enforces when `a` is used through its own APIs. Conditions the crate leaves to rustls's design
/// or the integrator are not listed (decision 0020 §7).
pub const fn handling(m: Module, a: Algorithm) -> &'static [Handling] {
    let p = policy(m);
    match a {
        Algorithm::Kx(k) => match k {
            KxGroup::Secp384r1 | KxGroup::Secp256r1 => p.ecdh_in_tls,
            KxGroup::MlKem1024
            | KxGroup::X25519
            | KxGroup::X25519MlKem768
            | KxGroup::Secp256r1MlKem768
            | KxGroup::Secp384r1MlKem1024 => &[],
        },
        Algorithm::Cipher(c) => match c {
            CipherSuite::Tls13Aes256GcmSha384 | CipherSuite::Tls13Aes128GcmSha256 => {
                p.tls13_records
            }
            CipherSuite::Tls12EcdheEcdsaAes256GcmSha384
            | CipherSuite::Tls12EcdheEcdsaAes128GcmSha256
            | CipherSuite::Tls12EcdheRsaAes256GcmSha384
            | CipherSuite::Tls12EcdheRsaAes128GcmSha256 => p.tls12_records,
            CipherSuite::Tls13Chacha20Poly1305Sha256
            | CipherSuite::Tls12EcdheEcdsaChacha20Poly1305Sha256
            | CipherSuite::Tls12EcdheRsaChacha20Poly1305Sha256 => &[],
        },
        Algorithm::Protocol(v) => match v {
            TlsVersion::Tls12 => p.ems,
            TlsVersion::Tls13 => &[],
        },
        Algorithm::Aead(d) => match d {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => p.random_iv,
            AeadAlgorithm::Chacha20Poly1305 => &[],
        },
        Algorithm::Kem(_) => p.kem_ephemeral,
        Algorithm::Signature(_)
        | Algorithm::Scheme(_)
        | Algorithm::Hash(_)
        | Algorithm::Mac(_)
        | Algorithm::Kdf(_)
        | Algorithm::KeyAgreement(_)
        | Algorithm::KemDerive(_)
        | Algorithm::KemDirect(_)
        | Algorithm::KeyTransport(_) => &[],
    }
}

/// Refuses an algorithm the module's backend does not implement.
pub fn ensure_available(m: Module, a: Algorithm) -> Result<(), CryptoError> {
    if capability(m, a).available {
        Ok(())
    } else {
        Err(CryptoError::Unavailable(a))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const M3S: Module = Module {
        line: ModuleLine::AwsLcFips3,
        linkage: Linkage::Static,
    };
    const M3D: Module = Module {
        line: ModuleLine::AwsLcFips3,
        linkage: Linkage::Dynamic,
    };
    const M4S: Module = Module {
        line: ModuleLine::AwsLcFips4,
        linkage: Linkage::Static,
    };
    const M4D: Module = Module {
        line: ModuleLine::AwsLcFips4,
        linkage: Linkage::Dynamic,
    };

    fn modules() -> [Module; 4] {
        [M3S, M3D, M4S, M4D]
    }

    fn cert(m: Module) -> &'static str {
        match (m.line, m.linkage) {
            (ModuleLine::AwsLcFips3, Linkage::Static) => {
                "AWS-LC FIPS 3.1.0 Security Policy, cert #5314 (static)"
            }
            (ModuleLine::AwsLcFips3, Linkage::Dynamic) => {
                "AWS-LC FIPS 3.1.0 Security Policy, cert #5298 (dynamic)"
            }
            (ModuleLine::AwsLcFips4, Linkage::Static) => {
                "AWS-LC FIPS 4.0.0 Security Policy, cert #5596 (static)"
            }
            (ModuleLine::AwsLcFips4, Linkage::Dynamic) => {
                "AWS-LC FIPS 4.0.0 Security Policy, cert #5595 (dynamic)"
            }
        }
    }

    const X25519: Algorithm = Algorithm::KeyAgreement(KeyAgreementAlgorithm::X25519);
    const KX_X25519: Algorithm = Algorithm::Kx(KxGroup::X25519);

    #[test]
    fn certificates_name_their_module() {
        for (m, number, name, pdf) in [
            (
                M3S,
                5314,
                "AWS-LC 3 Cryptographic Module (static), AWS-LC FIPS 3.1.0",
                "140sp5314.pdf",
            ),
            (
                M3D,
                5298,
                "AWS-LC 3 Cryptographic Module (dynamic), AWS-LC FIPS 3.1.0",
                "140sp5298.pdf",
            ),
            (
                M4S,
                5596,
                "AWS-LC 4 Cryptographic Module (static), AWS-LC FIPS 4.0.0",
                "140sp5596.pdf",
            ),
            (
                M4D,
                5595,
                "AWS-LC 4 Cryptographic Module (dynamic), AWS-LC FIPS 4.0.0",
                "140sp5595.pdf",
            ),
        ] {
            let c = certificate(m);
            assert_eq!(
                (c.module_name, c.number, c.status),
                (name, Some(number), CertStatus::Validated),
                "{m:?}"
            );
            assert!(c.policy.unwrap().ends_with(pdf), "{m:?}");
        }
    }

    #[test]
    fn every_sourced_cell_cites_its_own_certificate_and_none_is_cavp_only() {
        for m in modules() {
            for a in Algorithm::all() {
                match capability(m, a).approval {
                    Approval::Approved { source } | Approval::NotApproved { source } => {
                        assert!(source.starts_with(cert(m)), "{m:?} {a:?} cites {source}");
                    }
                    Approval::AlgorithmTested { cavp } => panic!("{m:?} {a:?} cites {cavp}"),
                    Approval::Unverified => {}
                }
            }
        }
    }

    #[test]
    fn x25519_is_not_approved_on_any_module() {
        for m in modules() {
            for a in [X25519, KX_X25519] {
                let c = capability(m, a);
                assert!(c.available, "{m:?} {a:?}");
                let Approval::NotApproved { source } = c.approval else {
                    panic!("{m:?} {a:?}: {:?}", c.approval)
                };
                for want in [
                    "not listed in Tables 5-8",
                    "IG C.K Resolution 5 (August 19, 2026 edition, p. 160)",
                ] {
                    assert!(source.contains(want), "{m:?} {a:?}: {want}");
                }
            }
        }
    }

    #[test]
    fn aes_gcm_outside_tls_is_approved_on_scenario_2() {
        for (m, table5, scenario) in [
            (M3S, "Table 5, p. 8", "Scenario 2, pp. 18-19"),
            (M3D, "Table 5, p. 8", "Scenario 2, p. 19"),
            (M4S, "Table 5, p. 8", "Scenario 2, pp. 20-21"),
            (M4D, "Table 5, p. 10", "Scenario 2, p. 28"),
        ] {
            for d in [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::Aes256Gcm] {
                let c = capability(m, Algorithm::Aead(d));
                let Capability {
                    available: true,
                    approval: Approval::Approved { source },
                } = c
                else {
                    panic!("{m:?} {d:?}: {c:?}")
                };
                for want in [
                    table5,
                    "IV Generation Internal, IV Generation Mode 8.2.2",
                    scenario,
                    "EVP_aead_aes_128_gcm_randnonce, EVP_aead_aes_256_gcm_randnonce",
                ] {
                    assert!(source.contains(want), "{m:?} {want}");
                }
            }
            assert_eq!(
                capability(m, Algorithm::Aead(AeadAlgorithm::Chacha20Poly1305)).approval,
                Approval::NotApproved {
                    source: policy(m).absent
                },
                "{m:?}"
            );
        }
    }

    #[test]
    fn each_gcm_suite_cites_the_scenario_its_records_are_sealed_under() {
        use CipherSuite as C;
        for (m, tls12, tls13) in [
            (
                M3S,
                "Scenario 1, TLS 1.2, p. 18",
                "Scenario 5, TLS 1.3, p. 19 (TLS records)",
            ),
            (
                M3D,
                "Scenario 1, TLS 1.2, p. 18",
                "Scenario 5, TLS 1.3, p. 19 (TLS records)",
            ),
            (
                M4S,
                "Scenario 1, TLS 1.2, pp. 20-21",
                "Scenario 5, TLS 1.3, pp. 20-21 (TLS records)",
            ),
            (
                M4D,
                "Scenario 1, TLS 1.2, p. 28",
                "Scenario 5, TLS 1.3, p. 28 (TLS records)",
            ),
        ] {
            for (c, want) in [
                (C::Tls12EcdheEcdsaAes256GcmSha384, tls12),
                (C::Tls12EcdheEcdsaAes128GcmSha256, tls12),
                (C::Tls12EcdheRsaAes256GcmSha384, tls12),
                (C::Tls12EcdheRsaAes128GcmSha256, tls12),
                (C::Tls13Aes256GcmSha384, tls13),
                (C::Tls13Aes128GcmSha256, tls13),
            ] {
                let Approval::Approved { source } = capability(m, Algorithm::Cipher(c)).approval
                else {
                    panic!("{m:?} {c:?}")
                };
                assert!(source.contains(want), "{m:?} {c:?} cites {source}");
                assert!(source.contains("(AES-GCM)"), "{m:?} {c:?}");
            }
        }
    }

    #[test]
    fn every_hash_cell_is_pinned_to_table_5() {
        for (m, pages) in [
            (M3S, "Table 5, pp. 8-11"),
            (M3D, "Table 5, pp. 8-11"),
            (M4S, "Table 5, pp. 8-13"),
            (M4D, "Table 5, pp. 10-16"),
        ] {
            assert_eq!(policy(m).table5, format!("{}, {pages}", cert(m)));
            for &h in HashAlgorithm::ALL {
                assert_eq!(
                    capability(m, Algorithm::Hash(h)),
                    Capability {
                        available: true,
                        approval: Approval::Approved {
                            source: policy(m).table5
                        }
                    },
                    "{m:?} {h:?}"
                );
            }
        }
    }

    #[test]
    fn one_step_cites_the_source_that_names_its_hashes() {
        for (m, parts) in [
            (M3S, &["Table 5, p. 10", "names no hash", "A6288"][..]),
            (M3D, &["Table 5, p. 10", "names no hash", "A6176"][..]),
            (M4S, &["Table 5, p. 10", "name no hash", "A7903"][..]),
            (
                M4D,
                &["Table 5, p. 13", "A7856", "Auxiliary Function Name lists"][..],
            ),
        ] {
            for k in [
                KdfAlgorithm::OneStepSha256,
                KdfAlgorithm::OneStepSha384,
                KdfAlgorithm::OneStepSha512,
            ] {
                let Approval::Approved { source } = capability(m, Algorithm::Kdf(k)).approval
                else {
                    panic!("{m:?} {k:?}")
                };
                for want in parts.iter().chain(&["SHA2-256, SHA2-384 and SHA2-512"]) {
                    assert!(source.contains(want), "{m:?} {k:?}: {want}");
                }
            }
        }
        assert!(!policy(M4D).one_step.contains("no hash"));
    }

    #[test]
    fn every_other_approved_cell_cites_table_5() {
        for m in modules() {
            let p = policy(m);
            for a in Algorithm::all() {
                let Approval::Approved { source } = capability(m, a).approval else {
                    continue;
                };
                let want = match a {
                    Algorithm::Cipher(
                        CipherSuite::Tls13Aes256GcmSha384 | CipherSuite::Tls13Aes128GcmSha256,
                    ) => p.gcm_tls13,
                    Algorithm::Cipher(_) => p.gcm_tls12,
                    Algorithm::Aead(_) => p.gcm_random_iv,
                    Algorithm::Kem(_) => p.kem,
                    Algorithm::KemDerive(_) => {
                        let Approval::Approved { source } = p.kem_derive else {
                            panic!("{m:?} {a:?}")
                        };
                        source
                    }
                    Algorithm::Kdf(
                        KdfAlgorithm::OneStepSha256
                        | KdfAlgorithm::OneStepSha384
                        | KdfAlgorithm::OneStepSha512,
                    ) => p.one_step,
                    _ => p.table5,
                };
                assert_eq!(source, want, "{m:?} {a:?}");
            }
        }
    }

    #[test]
    fn ecdh_outside_tls_is_not_approved_on_any_module() {
        for (m, page) in [
            (M3S, "p. 20"),
            (M3D, "p. 20"),
            (M4S, "p. 22"),
            (M4D, "pp. 29-30"),
        ] {
            for k in [
                KeyAgreementAlgorithm::EcdhP256,
                KeyAgreementAlgorithm::EcdhP384,
                KeyAgreementAlgorithm::EcdhP521,
            ] {
                let c = capability(m, Algorithm::KeyAgreement(k));
                let Capability {
                    available: true,
                    approval: Approval::NotApproved { source },
                } = c
                else {
                    panic!("{m:?} {k:?}: {c:?}")
                };
                assert!(source.contains(page), "{m:?} {source}");
                assert!(source.contains("does not support static keys"), "{source}");
            }
        }
    }

    #[test]
    fn ed25519_is_approved_everywhere_but_the_3x_static_module() {
        for a in [
            Algorithm::Signature(SignatureAlgorithm::Ed25519),
            Algorithm::Scheme(TlsSignatureScheme::Ed25519),
        ] {
            assert_eq!(capability(M3S, a).approval, ED25519_5314, "{a:?}");
            for m in [M3D, M4S, M4D] {
                assert_eq!(
                    capability(m, a),
                    Capability {
                        available: true,
                        approval: Approval::Approved {
                            source: policy(m).table5
                        }
                    },
                    "{m:?} {a:?}"
                );
            }
        }
        let Approval::NotApproved { source } = ED25519_5314 else {
            panic!("{ED25519_5314:?}")
        };
        for want in [
            "#5314 (static)",
            "Table 12",
            "pp. 24-25",
            "RSA and ECDSA",
            "not EdDSA",
        ] {
            assert!(source.contains(want), "{want}");
        }
    }

    #[test]
    fn tls12_is_not_approved_without_an_ems_kdf_test() {
        for (m, parts) in [
            (
                M3S,
                [
                    "Table 5, p. 10",
                    "Table 8, p. 12",
                    "Table 12 (Approved Services), p. 25",
                    "IG D.Q (April 9, 2026 edition, p. 205)",
                    "IG 2.4.B item 6 (p. 31)",
                ],
            ),
            (
                M3D,
                [
                    "Table 5, p. 10",
                    "Table 8, p. 12",
                    "Table 12 (Approved Services), p. 26",
                    "IG D.Q (April 9, 2026 edition, p. 205)",
                    "IG 2.4.B item 6 (p. 31)",
                ],
            ),
            (
                M4S,
                [
                    "Table 5, p. 10",
                    "Table 8, p. 14",
                    "Table 14 (Approved Services), p. 32",
                    "IG D.Q (August 19, 2026 edition, p. 220)",
                    "IG 2.4.B item 6 (p. 45)",
                ],
            ),
            (
                M4D,
                [
                    "Table 5, p. 14",
                    "Table 8, p. 18",
                    "Table 14 (Approved Services), p. 40",
                    "IG D.Q (August 19, 2026 edition, p. 220)",
                    "IG 2.4.B item 6 (p. 45)",
                ],
            ),
        ] {
            let Approval::NotApproved { source } =
                capability(m, Algorithm::Protocol(TlsVersion::Tls12)).approval
            else {
                panic!("{m:?}: TLS 1.2 is not NotApproved");
            };
            for part in parts.iter().copied().chain(["RFC 7627", "v1.0/1.1, v1.2"]) {
                assert!(source.contains(part), "{m:?}: {part} missing from {source}");
            }
        }
    }

    #[test]
    fn ml_dsa_is_unavailable_only_on_3x() {
        for m in modules() {
            for a in Algorithm::all() {
                let ml_dsa = matches!(
                    a,
                    Algorithm::Signature(SignatureAlgorithm::MlDsa87)
                        | Algorithm::Scheme(TlsSignatureScheme::MlDsa87)
                );
                let unavailable = ml_dsa && m.line == ModuleLine::AwsLcFips3;
                assert_eq!(capability(m, a).available, !unavailable, "{m:?} {a:?}");
            }
        }
    }

    #[test]
    fn kem_cell_totals() {
        for (m, want) in [
            (M4S, (55, 22, 7)),
            (M4D, (55, 22, 7)),
            (M3D, (50, 24, 10)),
            (M3S, (48, 26, 10)),
        ] {
            let mut got = (0, 0, 0);
            for a in Algorithm::all() {
                match capability(m, a).approval {
                    Approval::Approved { .. } => got.0 += 1,
                    Approval::NotApproved { .. } => got.1 += 1,
                    Approval::Unverified => got.2 += 1,
                    Approval::AlgorithmTested { cavp } => panic!("{m:?} {a:?} cites {cavp}"),
                }
            }
            assert_eq!(got, want, "{m:?}");
        }
    }

    #[test]
    fn kem_sources_name_their_policy_pages() {
        for (m, kem, ephemeral) in [
            (
                M3S,
                [
                    "Table 5, p. 10 (ML-KEM KeyGen and EncapDecap: ML-KEM-512, ML-KEM-768, ML-KEM-1024)",
                    "Table 9, pp. 14-15",
                    "Table 12 (Approved Services), pp. 24 and 26",
                    "IG D.S Scenario 1",
                ],
                None,
            ),
            (
                M3D,
                [
                    "Table 5, p. 10 (ML-KEM KeyGen and EncapDecap: ML-KEM-512, ML-KEM-768, ML-KEM-1024)",
                    "Table 9, pp. 14-15",
                    "Table 12 (Approved Services), pp. 25 and 27",
                    "IG D.S Scenario 1",
                ],
                None,
            ),
            (
                M4S,
                [
                    "Table 5, p. 11 (ML-KEM KeyGen and EncapDecap: ML-KEM-512, ML-KEM-768, ML-KEM-1024, with Encapsulation Key Check and Decapsulation Key Check)",
                    "Table 9, pp. 15-16",
                    "Table 14 (Approved Services), pp. 27-28",
                    "IG D.S Scenario 1",
                ],
                Some("§2.7, p. 23"),
            ),
            (
                M4D,
                [
                    "Table 5, p. 14 (ML-KEM KeyGen and EncapDecap: ML-KEM-512, ML-KEM-768, ML-KEM-1024, with Encapsulation Key Check and Decapsulation Key Check)",
                    "Table 9, pp. 20-21",
                    "Table 14 (Approved Services), pp. 34-35",
                    "IG D.S Scenario 1",
                ],
                Some("§2.7, p. 31"),
            ),
        ] {
            let p = policy(m);
            assert!(p.kem.starts_with(cert(m)), "{m:?}");
            for part in kem {
                assert!(p.kem.contains(part), "{m:?}: {part}");
            }
            match ephemeral {
                None => {
                    assert!(p.kem_ephemeral.is_empty(), "{m:?}");
                    assert_eq!(p.kem_derive, Approval::Unverified, "{m:?}");
                }
                Some(page) => {
                    let [h] = p.kem_ephemeral else {
                        panic!("{m:?}")
                    };
                    assert_eq!(h.condition, Condition::KemEphemeralSingleUse);
                    assert!(
                        h.source.starts_with(cert(m)) && h.source.contains(page),
                        "{m:?}"
                    );
                    assert!(h.source.contains("SP 800-227 RS6"), "{m:?}");
                    let Approval::Approved { source } = p.kem_derive else {
                        panic!("{m:?}")
                    };
                    assert!(source.starts_with(cert(m)), "{m:?}");
                    assert!(
                        source.contains("HKDF Key Derivation and Key Derivation with KDA OneStep"),
                        "{m:?}"
                    );
                    assert!(source.contains("Table 19 (SSP Table 1)"), "{m:?}");
                }
            }
        }
    }

    #[test]
    fn key_transport_sources_name_their_policy_pages() {
        let table8_rows = [
            "'RSA encryption primitive with PKCS#1 v1.5 and OAEP padding' (Encryption)",
            "'RSA' (Key Encapsulation/Un-encapsulation, not compliant with SP 800-56BRev2)",
            "both Non-Approved Not Allowed",
        ];
        for (m, parts) in [
            (
                M3S,
                &[
                    "Table 8, p. 12",
                    "Table 13 (Non-Approved Services), pp. 29-30",
                    "§2.7, p. 20: the module does not establish SSPs using an approved KTS",
                ][..],
            ),
            (
                M3D,
                &[
                    "Table 8, p. 12",
                    "Table 13 (Non-Approved Services), p. 31",
                    "§2.7, p. 20: the module does not establish SSPs using an approved KTS",
                ][..],
            ),
            (
                M4S,
                &[
                    "Table 8, p. 13",
                    "Table 15 (Non-Approved Services), p. 39",
                    "§2.7, p. 22",
                ][..],
            ),
            (
                M4D,
                &[
                    "Table 8, pp. 17-18",
                    "Non-Approved Services, p. 48",
                    "§2.7, p. 30",
                ][..],
            ),
        ] {
            let p = policy(m);
            assert!(p.rsa_oaep.starts_with(cert(m)), "{m:?}");
            for part in parts {
                assert!(p.rsa_oaep.contains(part), "{m:?}: {part}");
            }
            if m.line == ModuleLine::AwsLcFips3 {
                for part in table8_rows {
                    assert!(p.rsa_oaep.contains(part), "{m:?}: {part}");
                }
            }
            for &k in KeyTransportAlgorithm::ALL {
                assert_eq!(
                    capability(m, Algorithm::KeyTransport(k)),
                    Capability {
                        available: true,
                        approval: Approval::NotApproved { source: p.rsa_oaep }
                    },
                    "{m:?} {k:?}"
                );
                assert!(handling(m, Algorithm::KeyTransport(k)).is_empty());
            }
        }
    }

    #[test]
    fn unverified_is_never_approved() {
        assert!(!Approval::Unverified.is_approved());
        assert!(!Approval::AlgorithmTested { cavp: "A7855" }.is_approved());
        assert!(!Approval::NotApproved { source: "x" }.is_approved());
        assert!(Approval::Approved { source: "x" }.is_approved());
    }

    #[test]
    fn ensure_available_refuses_ml_dsa_on_3x() {
        let a = Algorithm::Signature(SignatureAlgorithm::MlDsa87);
        assert_eq!(ensure_available(M3S, a), Err(CryptoError::Unavailable(a)));
        assert_eq!(ensure_available(M4S, a), Ok(()));
    }

    #[test]
    fn the_table_is_pinned_cell_by_cell() {
        use Algorithm as A;
        use CipherSuite as C;
        use SignatureAlgorithm as S;
        use TlsSignatureScheme as T;
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum K {
            Approved,
            NotApproved,
            Unverified,
            /// Approved on 4.x, unavailable and NotApproved on 3.x.
            FourXOnly,
            /// NotApproved on #5314, Approved elsewhere.
            StaticThreeXNotApproved,
            /// Approved on 4.x, available and Unverified on 3.x.
            FourXApprovedThreeXUnverified,
        }
        use K::{
            Approved as Y, FourXApprovedThreeXUnverified as V, FourXOnly as F, NotApproved as N,
            StaticThreeXNotApproved as E, Unverified as U,
        };
        let expected: [(Algorithm, K); 84] = [
            (A::Signature(S::MlDsa87), F),
            (A::Signature(S::EcdsaP256Sha256), Y),
            (A::Signature(S::EcdsaP384Sha384), Y),
            (A::Signature(S::EcdsaP521Sha384), Y),
            (A::Signature(S::EcdsaP521Sha512), Y),
            (A::Signature(S::Ed25519), E),
            (A::Signature(S::Rsa2048Sha384), Y),
            (A::Signature(S::Rsa3072Sha384), Y),
            (A::Signature(S::Rsa4096Sha384), Y),
            (A::Signature(S::Rsa2048Sha384Pss), Y),
            (A::Signature(S::Rsa3072Sha384Pss), Y),
            (A::Signature(S::Rsa4096Sha384Pss), Y),
            (A::Scheme(T::EcdsaNistp256Sha256), Y),
            (A::Scheme(T::EcdsaNistp384Sha384), Y),
            (A::Scheme(T::EcdsaNistp521Sha512), Y),
            (A::Scheme(T::Ed25519), E),
            (A::Scheme(T::RsaPssSha256), Y),
            (A::Scheme(T::RsaPssSha384), Y),
            (A::Scheme(T::RsaPssSha512), Y),
            (A::Scheme(T::RsaPkcs1Sha256), Y),
            (A::Scheme(T::RsaPkcs1Sha384), Y),
            (A::Scheme(T::RsaPkcs1Sha512), Y),
            (A::Scheme(T::MlDsa87), F),
            (A::Kx(KxGroup::MlKem1024), Y),
            (A::Kx(KxGroup::Secp384r1MlKem1024), U),
            (A::Kx(KxGroup::X25519MlKem768), U),
            (A::Kx(KxGroup::Secp256r1MlKem768), U),
            (A::Kx(KxGroup::Secp384r1), Y),
            (A::Kx(KxGroup::Secp256r1), Y),
            (A::Kx(KxGroup::X25519), N),
            (A::Cipher(C::Tls13Aes256GcmSha384), Y),
            (A::Cipher(C::Tls13Aes128GcmSha256), Y),
            (A::Cipher(C::Tls13Chacha20Poly1305Sha256), N),
            (A::Cipher(C::Tls12EcdheEcdsaAes256GcmSha384), Y),
            (A::Cipher(C::Tls12EcdheEcdsaAes128GcmSha256), Y),
            (A::Cipher(C::Tls12EcdheEcdsaChacha20Poly1305Sha256), N),
            (A::Cipher(C::Tls12EcdheRsaAes256GcmSha384), Y),
            (A::Cipher(C::Tls12EcdheRsaAes128GcmSha256), Y),
            (A::Cipher(C::Tls12EcdheRsaChacha20Poly1305Sha256), N),
            (A::Hash(HashAlgorithm::Sha256), Y),
            (A::Hash(HashAlgorithm::Sha384), Y),
            (A::Hash(HashAlgorithm::Sha512), Y),
            (A::Hash(HashAlgorithm::Sha3_256), Y),
            (A::Hash(HashAlgorithm::Sha3_384), Y),
            (A::Hash(HashAlgorithm::Sha3_512), Y),
            (A::Protocol(TlsVersion::Tls12), N),
            (A::Protocol(TlsVersion::Tls13), U),
            (A::Mac(MacAlgorithm::HmacSha256), Y),
            (A::Mac(MacAlgorithm::HmacSha384), Y),
            (A::Mac(MacAlgorithm::HmacSha512), Y),
            (A::Kdf(KdfAlgorithm::HkdfSha256), Y),
            (A::Kdf(KdfAlgorithm::HkdfSha384), Y),
            (A::Kdf(KdfAlgorithm::HkdfSha512), Y),
            (A::Kdf(KdfAlgorithm::OneStepSha256), Y),
            (A::Kdf(KdfAlgorithm::OneStepSha384), Y),
            (A::Kdf(KdfAlgorithm::OneStepSha512), Y),
            (A::KeyAgreement(KeyAgreementAlgorithm::EcdhP256), N),
            (A::KeyAgreement(KeyAgreementAlgorithm::EcdhP384), N),
            (A::KeyAgreement(KeyAgreementAlgorithm::EcdhP521), N),
            (X25519, N),
            (A::Aead(AeadAlgorithm::Aes128Gcm), Y),
            (A::Aead(AeadAlgorithm::Aes256Gcm), Y),
            (A::Aead(AeadAlgorithm::Chacha20Poly1305), N),
            (A::Kem(KemAlgorithm::MlKem512), Y),
            (A::Kem(KemAlgorithm::MlKem768), Y),
            (A::Kem(KemAlgorithm::MlKem1024), Y),
            (A::KemDerive(KemAlgorithm::MlKem512), V),
            (A::KemDerive(KemAlgorithm::MlKem768), V),
            (A::KemDerive(KemAlgorithm::MlKem1024), V),
            (A::KemDirect(KemAlgorithm::MlKem512), U),
            (A::KemDirect(KemAlgorithm::MlKem768), U),
            (A::KemDirect(KemAlgorithm::MlKem1024), U),
            (A::KeyTransport(KeyTransportAlgorithm::RsaOaep2048Sha1), N),
            (A::KeyTransport(KeyTransportAlgorithm::RsaOaep2048Sha256), N),
            (A::KeyTransport(KeyTransportAlgorithm::RsaOaep2048Sha384), N),
            (A::KeyTransport(KeyTransportAlgorithm::RsaOaep2048Sha512), N),
            (A::KeyTransport(KeyTransportAlgorithm::RsaOaep3072Sha1), N),
            (A::KeyTransport(KeyTransportAlgorithm::RsaOaep3072Sha256), N),
            (A::KeyTransport(KeyTransportAlgorithm::RsaOaep3072Sha384), N),
            (A::KeyTransport(KeyTransportAlgorithm::RsaOaep3072Sha512), N),
            (A::KeyTransport(KeyTransportAlgorithm::RsaOaep4096Sha1), N),
            (A::KeyTransport(KeyTransportAlgorithm::RsaOaep4096Sha256), N),
            (A::KeyTransport(KeyTransportAlgorithm::RsaOaep4096Sha384), N),
            (A::KeyTransport(KeyTransportAlgorithm::RsaOaep4096Sha512), N),
        ];
        assert_eq!(expected.len(), Algorithm::all().len());
        assert!(
            Algorithm::all()
                .iter()
                .all(|a| expected.iter().any(|(b, _)| b == a))
        );
        for m in modules() {
            for (a, kind) in &expected {
                let c = capability(m, *a);
                let got = match c.approval {
                    Approval::Approved { .. } => K::Approved,
                    Approval::NotApproved { .. } => K::NotApproved,
                    Approval::Unverified => K::Unverified,
                    Approval::AlgorithmTested { cavp } => panic!("{m:?} {a:?} cites {cavp}"),
                };
                let want = match (kind, m.line, m.linkage) {
                    (K::FourXOnly, ModuleLine::AwsLcFips3, _) => K::NotApproved,
                    (K::FourXOnly, ModuleLine::AwsLcFips4, _) => K::Approved,
                    (K::StaticThreeXNotApproved, ModuleLine::AwsLcFips3, Linkage::Static) => {
                        K::NotApproved
                    }
                    (K::StaticThreeXNotApproved, _, _) => K::Approved,
                    (K::FourXApprovedThreeXUnverified, ModuleLine::AwsLcFips3, _) => K::Unverified,
                    (K::FourXApprovedThreeXUnverified, ModuleLine::AwsLcFips4, _) => K::Approved,
                    (other, _, _) => *other,
                };
                assert_eq!(got, want, "{m:?} {a:?}");
            }
        }
    }

    #[test]
    fn handling_names_each_policy_condition_on_its_cells() {
        use Algorithm as A;
        use CipherSuite as C;
        use Condition as D;
        let kem_ephemeral = |m: Module| -> &'static [Condition] {
            match m.line {
                ModuleLine::AwsLcFips3 => &[],
                ModuleLine::AwsLcFips4 => &[D::KemEphemeralSingleUse],
            }
        };
        let expected: [(Algorithm, &[Condition]); 10] = [
            (
                A::Kx(KxGroup::Secp256r1),
                &[D::TlsApplication, D::ModuleEphemeralKeyPairs],
            ),
            (
                A::Kx(KxGroup::Secp384r1),
                &[D::TlsApplication, D::ModuleEphemeralKeyPairs],
            ),
            (A::Protocol(TlsVersion::Tls12), &[D::ExtendedMasterSecret]),
            (
                A::Cipher(C::Tls12EcdheEcdsaAes256GcmSha384),
                &[D::GcmTls12Records],
            ),
            (
                A::Cipher(C::Tls12EcdheEcdsaAes128GcmSha256),
                &[D::GcmTls12Records],
            ),
            (
                A::Cipher(C::Tls12EcdheRsaAes256GcmSha384),
                &[D::GcmTls12Records],
            ),
            (
                A::Cipher(C::Tls12EcdheRsaAes128GcmSha256),
                &[D::GcmTls12Records],
            ),
            (A::Cipher(C::Tls13Aes256GcmSha384), &[D::GcmTls13Records]),
            (A::Cipher(C::Tls13Aes128GcmSha256), &[D::GcmTls13Records]),
            (A::Aead(AeadAlgorithm::Aes128Gcm), &[D::GcmRandomIv]),
        ];
        for m in modules() {
            for a in Algorithm::all() {
                let got: Vec<Condition> = handling(m, a).iter().map(|h| h.condition).collect();
                let want: &[Condition] = match a {
                    A::Aead(AeadAlgorithm::Aes256Gcm) => &[D::GcmRandomIv],
                    A::Kem(_) => kem_ephemeral(m),
                    _ => expected
                        .iter()
                        .find(|(b, _)| *b == a)
                        .map_or(&[], |(_, c)| *c),
                };
                assert_eq!(got, want, "{m:?} {a:?}");
                for h in handling(m, a) {
                    assert!(
                        h.source.starts_with(cert(m)),
                        "{m:?} {a:?} cites {}",
                        h.source
                    );
                }
            }
        }
    }

    #[test]
    fn each_handling_source_quotes_its_policy_page() {
        for (m, ecdh, ems, gcm) in [
            (M3S, "§2.7, p. 20", "Table 8, p. 12", "§2.7 GCM IV, p. 18"),
            (M3D, "§2.7, p. 20", "Table 8, p. 12", "§2.7 GCM IV, p. 18"),
            (M4S, "§2.7, p. 22", "Table 8, p. 14", "§2.7 GCM IV, p. 20"),
            (M4D, "§2.7, p. 29", "Table 8, p. 18", "§2.7 GCM IV, p. 28"),
        ] {
            let p = policy(m);
            let [tls, keys] = p.ecdh_in_tls else {
                panic!("{m:?}")
            };
            assert!(
                tls.source.contains(ecdh) && tls.source.contains("implements the TLS protocol")
            );
            assert!(keys.source.contains(ecdh) && keys.source.contains("Key Pair Generation"));
            assert!(p.ems[0].source.contains(ems) && p.ems[0].source.contains("master secret"));
            for h in [p.tls12_records, p.tls13_records, p.random_iv] {
                assert!(h[0].source.contains(gcm), "{m:?}");
                assert!(h[0].source.contains("using the referenced APIs"), "{m:?}");
            }
        }
    }
}
