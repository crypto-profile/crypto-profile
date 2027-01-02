// Error mapping adapted from rustls 0.23.49, Copyright (c) 2016 Joseph Birr-Pixton,
// MIT license. See LICENSE-THIRD-PARTY.
//! TLS configuration from a [`Policy`]: which versions, cipher suites, key-exchange groups and
//! handshake signature schemes a provider carries, and in what order.
use crate::signature::KeyPair;
use crate::{
    Algorithm, CipherSuite as C, CryptoError, Family, KxGroup as K, Resolved, SignatureAlgorithm,
    TlsError, TlsSignatureScheme as T, TlsVersion as V, ensure,
};
use rustls::crypto::{CryptoProvider, KeyProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{PrivateKeyDer, SubjectPublicKeyInfoDer};
use rustls::sign::{Signer, SigningKey};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};
use zeroize::Zeroizing;

/// What a TLS configuration may use: versions, suites and groups in preference order, and
/// signature schemes, a set unless `keep_scheme_order` is set. No list may name an entry twice.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct Policy {
    /// Protocol versions.
    pub versions: Vec<V>,
    /// Cipher suites; a suite whose version is not in `versions` is not offered.
    pub cipher_suites: Vec<C>,
    /// Key-exchange groups.
    pub kx_groups: Vec<K>,
    /// Handshake signature schemes: those this side accepts from its peer, and those a key loaded
    /// through this policy's provider signs with. They do not restrict certificate-chain signature
    /// algorithms: the provider verifies those with every algorithm the module does not refuse
    /// (decision 0018), less the ones `refuse_256_bit_curves` removes. A provider carries them in
    /// [`TlsSignatureScheme::preference`](T::preference) order, the order every profile lists them
    /// in, whatever order they are given in, unless `keep_scheme_order` is set.
    pub signature_schemes: Vec<T>,
    /// Canonical peer-certificate restrictions; hand-written policies default to none.
    pub peer_certificate_rule: Option<crypto_profile::PeerCertificateRuleId>,
    /// Refuse P-256, X25519 and Ed25519
    /// ([`Options::refuse_256_bit_curves`](crate::Options::refuse_256_bit_curves)). The policy may
    /// not name them, and its provider carries no verifier for a P-256 or Ed25519 key, so a peer's
    /// certification path or handshake signature that needs one is refused.
    pub refuse_256_bit_curves: bool,
    /// Carry `signature_schemes` in the order listed, not in preference order: in the provider's
    /// scheme mapping and in both verifiers built from the policy, so in a client's
    /// `signature_algorithms` and a server's CertificateRequest. Only the order changes: the
    /// schemes accepted, the refusals and the peer-certificate rule stay the same, and rustls's
    /// signer still picks the scheme this side's key signs with from the peer's offer. `resolve`
    /// sets it to `false`.
    ///
    /// Each listed order that is not preference order leaks one verifier table and one key
    /// provider for the life of the process, per peer-certificate rule and setting of
    /// `refuse_256_bit_curves`. Set it in configuration, not from per-connection values.
    pub keep_scheme_order: bool,
}

pub(crate) use crate::provider::assembly::group as rustls_group;
pub(crate) use crate::provider::assembly::suite as rustls_suite;

fn rustls_scheme(t: T) -> Result<rustls::SignatureScheme, CryptoError> {
    use rustls::SignatureScheme as R;
    Ok(match t {
        T::EcdsaNistp256Sha256 => R::ECDSA_NISTP256_SHA256,
        T::EcdsaNistp384Sha384 => R::ECDSA_NISTP384_SHA384,
        T::EcdsaNistp521Sha512 => R::ECDSA_NISTP521_SHA512,
        T::Ed25519 => R::ED25519,
        T::RsaPssSha256 => R::RSA_PSS_SHA256,
        T::RsaPssSha384 => R::RSA_PSS_SHA384,
        T::RsaPssSha512 => R::RSA_PSS_SHA512,
        T::RsaPkcs1Sha256 => R::RSA_PKCS1_SHA256,
        T::RsaPkcs1Sha384 => R::RSA_PKCS1_SHA384,
        T::RsaPkcs1Sha512 => R::RSA_PKCS1_SHA512,
        T::MlDsa87 => R::ML_DSA_87,
        _ => return Err(CryptoError::Unavailable(Algorithm::Scheme(t))),
    })
}

fn rustls_version(v: V) -> Result<&'static rustls::SupportedProtocolVersion, CryptoError> {
    match v {
        V::Tls12 => Ok(&rustls::version::TLS12),
        V::Tls13 => Ok(&rustls::version::TLS13),
        _ => Err(CryptoError::Unavailable(Algorithm::Protocol(v))),
    }
}

fn base_provider() -> CryptoProvider {
    crate::provider::assembly::full()
}

type SchemeMapping = (
    rustls::SignatureScheme,
    &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm],
);

fn select_schemes(
    base: &[SchemeMapping],
    schemes: &[T],
) -> Result<Vec<SchemeMapping>, CryptoError> {
    schemes
        .iter()
        .map(|t| {
            let scheme = rustls_scheme(*t)?;
            base.iter()
                .find(|(s, _)| *s == scheme)
                .copied()
                .ok_or(CryptoError::Unavailable(Algorithm::Scheme(*t)))
        })
        .collect()
}

#[derive(Debug)]
struct PolicyKey {
    inner: Arc<dyn SigningKey>,
    schemes: &'static [rustls::SignatureScheme],
}

impl SigningKey for PolicyKey {
    fn choose_scheme(&self, offered: &[rustls::SignatureScheme]) -> Option<Box<dyn Signer>> {
        let allowed: Vec<_> = offered
            .iter()
            .copied()
            .filter(|s| self.schemes.contains(s))
            .collect();
        self.inner.choose_scheme(&allowed)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.inner.public_key()
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.inner.algorithm()
    }
}

#[derive(Debug)]
struct PolicyKeyProvider {
    base: &'static dyn KeyProvider,
    schemes: &'static [rustls::SignatureScheme],
}

impl KeyProvider for PolicyKeyProvider {
    #[expect(clippy::disallowed_methods)]
    fn load_private_key(
        &self,
        der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        Ok(Arc::new(PolicyKey {
            inner: self.base.load_private_key(der)?,
            schemes: self.schemes,
        }))
    }

    fn fips(&self) -> bool {
        self.base.fips()
    }
}

struct SchemeSet {
    bits: u64,
    ordered: Vec<T>,
}

fn scheme_set(schemes: &[T]) -> Result<SchemeSet, CryptoError> {
    let mut bits = 0u64;
    for t in schemes {
        let bit = 1u64 << t.preference();
        if bits & bit != 0 {
            return Err(CryptoError::PolicyDuplicate(Algorithm::Scheme(*t)));
        }
        bits |= bit;
    }
    let mut ordered = schemes.to_vec();
    ordered.sort_by_key(|t| t.preference());
    Ok(SchemeSet { bits, ordered })
}

fn scheme_order(p: &Policy) -> Vec<T> {
    let mut order = p.signature_schemes.clone();
    if !p.keep_scheme_order {
        order.sort_by_key(|t| t.preference());
    }
    order
}

#[derive(Clone, Copy)]
struct Tables {
    verification: &'static WebPkiSupportedAlgorithms,
    keys: &'static PolicyKeyProvider,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct TableKey {
    scheme_bits: u64,
    rule: Option<crypto_profile::PeerCertificateRuleId>,
    refuse_256_bit_curves: bool,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct ListedKey {
    order: Vec<T>,
    rule: Option<crypto_profile::PeerCertificateRuleId>,
    refuse_256_bit_curves: bool,
}

static TABLES: OnceLock<Mutex<HashMap<TableKey, Tables>>> = OnceLock::new();
static STRICT_TABLES: OnceLock<Mutex<HashMap<TableKey, Tables>>> = OnceLock::new();
static LISTED_TABLES: OnceLock<Mutex<HashMap<ListedKey, Tables>>> = OnceLock::new();

fn tables_for_rule(
    set: &SchemeSet,
    rule: Option<crypto_profile::PeerCertificateRuleId>,
    refuse_256_bit_curves: bool,
) -> Result<Tables, CryptoError> {
    let cache = match rule {
        None => &TABLES,
        Some(_) => &STRICT_TABLES,
    };
    let mut cache = cache
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    cached_tables(
        &mut cache,
        TableKey {
            scheme_bits: set.bits,
            rule,
            refuse_256_bit_curves,
        },
        set,
    )
}

fn tables_for_policy(p: &Policy, set: &SchemeSet) -> Result<Tables, CryptoError> {
    let order = scheme_order(p);
    if order == set.ordered {
        return tables_for_rule(set, p.peer_certificate_rule, p.refuse_256_bit_curves);
    }
    let mut cache = LISTED_TABLES
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let key = ListedKey {
        order,
        rule: p.peer_certificate_rule,
        refuse_256_bit_curves: p.refuse_256_bit_curves,
    };
    if let Some(t) = cache.get(&key).copied() {
        return Ok(t);
    }
    let t = build_tables(&key.order, key.refuse_256_bit_curves)?;
    cache.insert(key, t);
    Ok(t)
}

#[cfg(test)]
fn tables(set: &SchemeSet) -> Result<Tables, CryptoError> {
    tables_for_rule(set, None, false)
}

type Verifiers = &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm];

fn without_256_bit_curves(verifiers: Verifiers) -> Verifiers {
    use rustls::pki_types::alg_id;
    let kept: Vec<_> = verifiers
        .iter()
        .copied()
        .filter(|v| ![alg_id::ECDSA_P256, alg_id::ED25519].contains(&v.public_key_alg_id()))
        .collect();
    Box::leak(kept.into_boxed_slice())
}

fn cached_tables(
    cache: &mut HashMap<TableKey, Tables>,
    key: TableKey,
    set: &SchemeSet,
) -> Result<Tables, CryptoError> {
    if set.ordered.is_empty() {
        return Err(CryptoError::PolicyEmpty(Family::SignatureScheme));
    }
    if let Some(t) = cache.get(&key).copied() {
        return Ok(t);
    }
    let t = build_tables(&set.ordered, key.refuse_256_bit_curves)?;
    cache.insert(key, t);
    Ok(t)
}

fn build_tables(order: &[T], refuse_256_bit_curves: bool) -> Result<Tables, CryptoError> {
    let base = base_provider();
    let verify = base.signature_verification_algorithms;
    let mut mapping = select_schemes(verify.mapping, order)?;
    let mut all = verify.all;
    let schemes: Vec<_> = order
        .iter()
        .map(|t| rustls_scheme(*t))
        .collect::<Result<_, _>>()?;
    if refuse_256_bit_curves {
        all = without_256_bit_curves(all);
        for (_, verifiers) in &mut mapping {
            *verifiers = without_256_bit_curves(verifiers);
        }
    }
    Ok(Tables {
        verification: Box::leak(Box::new(WebPkiSupportedAlgorithms {
            all,
            mapping: Box::leak(mapping.into_boxed_slice()),
        })),
        keys: Box::leak(Box::new(PolicyKeyProvider {
            base: base.key_provider,
            schemes: Box::leak(schemes.into_boxed_slice()),
        })),
    })
}

fn no_duplicate<X: Copy + PartialEq>(
    xs: &[X],
    algorithm: fn(X) -> Algorithm,
) -> Result<(), CryptoError> {
    for (i, x) in xs.iter().enumerate() {
        if xs[..i].contains(x) {
            return Err(CryptoError::PolicyDuplicate(algorithm(*x)));
        }
    }
    Ok(())
}

fn no_refused_curve(p: &Policy) -> Result<(), CryptoError> {
    if p.refuse_256_bit_curves {
        if let Some(k) = p.kx_groups.iter().find(|k| k.is_256_bit_curve()) {
            return Err(CryptoError::PolicyRefusesCurve(Algorithm::Kx(*k)));
        }
        if let Some(t) = p.signature_schemes.iter().find(|t| t.is_256_bit_curve()) {
            return Err(CryptoError::PolicyRefusesCurve(Algorithm::Scheme(*t)));
        }
    }
    Ok(())
}

fn validate(
    p: &Policy,
    available: impl Fn(Algorithm) -> Result<(), CryptoError>,
) -> Result<SchemeSet, CryptoError> {
    if p.versions.is_empty() {
        return Err(CryptoError::PolicyEmpty(Family::Version));
    }
    if p.kx_groups.is_empty() {
        return Err(CryptoError::PolicyEmpty(Family::KxGroup));
    }
    if p.signature_schemes.is_empty() {
        return Err(CryptoError::PolicyEmpty(Family::SignatureScheme));
    }
    no_duplicate(&p.versions, Algorithm::Protocol)?;
    no_duplicate(&p.cipher_suites, Algorithm::Cipher)?;
    no_duplicate(&p.kx_groups, Algorithm::Kx)?;
    let schemes = scheme_set(&p.signature_schemes)?;
    no_refused_curve(p)?;
    for v in &p.versions {
        available(Algorithm::Protocol(*v))?;
    }
    for c in &p.cipher_suites {
        available(Algorithm::Cipher(*c))?;
    }
    for k in &p.kx_groups {
        available(Algorithm::Kx(*k))?;
    }
    for t in &p.signature_schemes {
        available(Algorithm::Scheme(*t))?;
    }
    Ok(schemes)
}

/// A provider carrying exactly `p`. It refuses, in this order: an empty version, group or scheme
/// list; a duplicate entry in any list, naming the first one found in versions, suites, groups,
/// then schemes; a group, then a scheme, that `refuse_256_bit_curves` refuses
/// (`PolicyRefusesCurve`); an unavailable algorithm; and a suite list left empty once suites of unlisted
/// versions are dropped; then, for each listed version in policy order, a version with no suite,
/// no group usable at it, or no scheme a suite at it can sign with, checked in that order
/// (`PolicyVersionUnusable`). A key loaded through its key provider signs only with a scheme in
/// `p.signature_schemes`.
pub fn crypto_provider(p: &Policy) -> Result<CryptoProvider, CryptoError> {
    let schemes = validate(p, ensure)?;
    let suites: Vec<_> = p
        .cipher_suites
        .iter()
        .filter(|c| p.versions.contains(&c.version()))
        .map(|c| rustls_suite(*c))
        .collect::<Result<_, _>>()?;
    if suites.is_empty() {
        return Err(CryptoError::PolicyEmpty(Family::CipherSuite));
    }
    for v in &p.versions {
        let refuse = |family| CryptoError::PolicyVersionUnusable {
            version: *v,
            family,
        };
        let at_v: Vec<C> = p
            .cipher_suites
            .iter()
            .copied()
            .filter(|c| c.version() == *v)
            .collect();
        if at_v.is_empty() {
            return Err(refuse(Family::CipherSuite));
        }
        if !p.kx_groups.iter().any(|k| k.usable_in(*v)) {
            return Err(refuse(Family::KxGroup));
        }
        if !p
            .signature_schemes
            .iter()
            .any(|t| at_v.iter().any(|c| c.signs_with(*t)))
        {
            return Err(refuse(Family::SignatureScheme));
        }
    }
    let tables = tables_for_policy(p, &schemes)?;
    Ok(CryptoProvider {
        cipher_suites: suites,
        kx_groups: p
            .kx_groups
            .iter()
            .map(|k| rustls_group(*k))
            .collect::<Result<_, _>>()?,
        signature_verification_algorithms: *tables.verification,
        key_provider: tables.keys,
        ..base_provider()
    })
}

fn versions(p: &Policy) -> Result<Vec<&'static rustls::SupportedProtocolVersion>, CryptoError> {
    p.versions.iter().map(|v| rustls_version(*v)).collect()
}

/// A client configuration builder on `p`. Set the built configuration's `kx_selector` to
/// [`KEY_SHARES`]; [`assert_key_shares`] checks it.
#[expect(clippy::disallowed_methods)]
pub fn client_builder(
    p: &Policy,
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, CryptoError> {
    if p.peer_certificate_rule.is_some() {
        return Err(CryptoError::Tls(TlsError::StrictBuilderRequired {
            entry_point: "strict_client_builder",
        }));
    }
    rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider(p)?))
        .with_protocol_versions(&versions(p)?)
        .map_err(|_| CryptoError::Tls(TlsError::ProtocolVersions))
}

/// A server configuration builder on `p`.
#[expect(clippy::disallowed_methods)]
pub fn server_builder(
    p: &Policy,
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, CryptoError> {
    if p.peer_certificate_rule.is_some() {
        return Err(CryptoError::Tls(TlsError::StrictBuilderRequired {
            entry_point: "strict_server_builder",
        }));
    }
    rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider(p)?))
        .with_protocol_versions(&versions(p)?)
        .map_err(|_| CryptoError::Tls(TlsError::ProtocolVersions))
}

/// Installs a provider for `p` as the process default; refuses if one is already installed.
pub fn install_default(p: &Policy) -> Result<(), CryptoError> {
    crypto_provider(p)?
        .install_default()
        .map_err(|_| CryptoError::Tls(TlsError::DefaultProviderInstalled))
}

/// Refuses a provider that does not carry exactly the suites, groups, handshake schemes and
/// their verifiers, certificate-chain verifiers, random source and key provider that
/// `crypto_provider(p)` carries, in its order. Each is compared by identity, so a substitute
/// that reports the same codepoint or algorithm identifiers is refused.
pub fn assert_provider_matches(provider: &CryptoProvider, p: &Policy) -> Result<(), CryptoError> {
    let want = crypto_provider(p)?;
    let CryptoProvider {
        cipher_suites,
        kx_groups,
        signature_verification_algorithms: have_v,
        secure_random,
        key_provider,
    } = provider;
    let want_v = &want.signature_verification_algorithms;
    if suites(cipher_suites) == suites(&want.cipher_suites)
        && same(kx_groups, &want.kx_groups)
        && have_v.mapping.len() == want_v.mapping.len()
        && have_v
            .mapping
            .iter()
            .zip(want_v.mapping)
            .all(|((s, a), (t, b))| s == t && same(a, b))
        && same(have_v.all, want_v.all)
        && std::ptr::addr_eq(*secure_random, want.secure_random)
        && std::ptr::addr_eq(*key_provider, want.key_provider)
    {
        Ok(())
    } else {
        Err(CryptoError::PolicyDrift)
    }
}

/// The key-share selector for a client configuration built on a policy. It sends a key share for
/// rustls's `kx_hint` if the policy lists it: the group the server chose in the last TLS 1.3
/// handshake with the same server name, when the session store holds one. Otherwise it sends one
/// for the first group in policy order. It adds that group's classical component when the group
/// is a hybrid and the policy lists the component too.
/// rustls's default selector picks by its own post-quantum classification instead, so set
/// `cfg.kx_selector = tls::KEY_SHARES` on every client configuration once it is built;
/// [`assert_key_shares`] checks that it is set.
pub static KEY_SHARES: &dyn rustls::client::KeyShareSelector = &SELECTOR;

static SELECTOR: KeyShares = KeyShares { _not_zero_sized: 0 };

// A zero-sized value can sit at any address, so `assert_key_shares` checks size as well as address.
struct KeyShares {
    _not_zero_sized: u8,
}

impl fmt::Debug for KeyShares {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyShares")
    }
}

impl rustls::client::KeyShareSelector for KeyShares {
    fn select_key_shares(
        &self,
        hint: Option<usize>,
        supported: &[&'static dyn rustls::crypto::SupportedKxGroup],
    ) -> rustls::client::KeyShareSelection {
        let first = hint.unwrap_or(0);
        let selection = rustls::client::KeyShareSelection::new().with(first);
        match supported
            .get(first)
            .and_then(|g| crate::provider::kx::hybrid_classical(g.name()))
            .and_then(|c| supported.iter().position(|g| g.name() == c))
        {
            Some(component) => selection.with(component),
            None => selection,
        }
    }
}

/// Refuses a client configuration whose `kx_selector` is not [`KEY_SHARES`], with
/// `CryptoError::KeyShareSelector`. The selector must have `KEY_SHARES`'s address and size.
pub fn assert_key_shares(cfg: &rustls::ClientConfig) -> Result<(), CryptoError> {
    if std::ptr::addr_eq(cfg.kx_selector, KEY_SHARES)
        && std::mem::size_of_val(cfg.kx_selector) == std::mem::size_of::<KeyShares>()
    {
        Ok(())
    } else {
        Err(CryptoError::KeyShareSelector)
    }
}

fn suites(x: &[rustls::SupportedCipherSuite]) -> Vec<*const ()> {
    x.iter()
        .map(|s| match s {
            rustls::SupportedCipherSuite::Tls12(t) => std::ptr::from_ref(*t).cast::<()>(),
            rustls::SupportedCipherSuite::Tls13(t) => std::ptr::from_ref(*t).cast::<()>(),
        })
        .collect()
}

fn same<T: ?Sized>(a: &[&T], b: &[&T]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| std::ptr::addr_eq(*x, *y))
}

/// Loads a private key into a signing key that signs only with a scheme in
/// `p.signature_schemes`. The key's algorithm is not checked against any profile;
/// `Resolved::certified_key` checks it.
///
/// A key is taken only when it is one of these, with nothing after it (decision 0015):
/// - `Pkcs8`: an RFC 5958 PrivateKeyInfo in the structure
///   [`signature::KeyPair::from_pkcs8_der`](crate::signature::KeyPair::from_pkcs8_der) takes,
///   holding an ECDSA key on P-256, P-384 or P-521 (its scalar and point as for `Sec1`), an
///   Ed25519 key, an RSA key as below, or, on the 4.x line, an ML-DSA-87 key;
/// - `Sec1`: one RFC 5915 `ECPrivateKey` on P-256, P-384 or P-521, with its parameters, a scalar
///   of the curve's length and, if it carries a public key, an uncompressed point;
/// - `Pkcs1`: one two-prime RFC 8017 `RSAPrivateKey`.
///
/// An RSA key is 2048, 3072 or 4096 bits with public exponent 65537. Anything else is refused
/// with `CryptoError::Tls(TlsError::PrivateKey)`.
#[expect(clippy::disallowed_methods)]
pub fn load_private_key(
    p: &Policy,
    der: PrivateKeyDer<'static>,
) -> Result<Arc<dyn SigningKey>, CryptoError> {
    crypto_provider(p)?
        .key_provider
        .load_private_key(der)
        .map_err(|_| CryptoError::Tls(TlsError::PrivateKey))
}

/// A TLS certificate key: a key of one of the profile's TLS key algorithms (`Resolved::keys`),
/// for a certificate request (`csr::generate_csr`) and this side's certificate
/// (`Resolved::certified_key`). It is held once, as the module's parsed key (decision 0012), and
/// is not `Clone`; its `Debug` prints the algorithm only. It has no `sign`; it signs through the
/// TLS key provider with the policy's TLS schemes, and that signer signs whatever bytes it is
/// given (decision 0016, residual 2). Its PKCS#8 export is the private key, which imports as a
/// `signature::KeyPair` only under an `Admitted` whose signatures admit the algorithm; what else
/// takes it is decision 0016, residuals 2 and 4.
///
#[doc = concat!("```\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, SignatureAlgorithm, csr, resolve, tls};")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let r = resolve(Profile::Fips1403, Options::default())?;
/// let key = tls::CertificateKey::generate(&r, SignatureAlgorithm::EcdsaP384Sha384)?;
/// let request = csr::generate_csr(&key, &csr::CsrParams::default())?;
/// assert!(request.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
/// let der = key.to_pkcs8_der()?;
/// let again = tls::CertificateKey::from_pkcs8_der(&r, SignatureAlgorithm::EcdsaP384Sha384, &der)?;
/// assert_eq!(again.public_key(), key.public_key());
/// # Ok(())
/// # }
/// ```
pub struct CertificateKey(KeyPair);

impl fmt::Debug for CertificateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CertificateKey({}, ..)", self.0.algorithm())
    }
}

impl CertificateKey {
    /// A new key of algorithm `a`. Refuses, in this order, an algorithm not in `r.keys`
    /// (`CryptoError::KeyNotInProfile`), then one the module line lacks
    /// (`CryptoError::Unavailable`), then a failed generation (`CryptoError::KeyGeneration`).
    pub fn generate(r: &Resolved, a: SignatureAlgorithm) -> Result<CertificateKey, CryptoError> {
        admit_certificate_key(r, a)?;
        KeyPair::generated(a).map(CertificateKey)
    }

    /// Imports a DER RFC 5958 §2 OneAsymmetricKey of algorithm `a`. Refuses, in this order, an
    /// algorithm not in `r.keys` (`CryptoError::KeyNotInProfile`), then one the module line lacks
    /// (`CryptoError::Unavailable`), then any structure or key `signature::KeyPair::from_pkcs8_der`
    /// refuses (`CryptoError::SignaturePrivateKey`).
    pub fn from_pkcs8_der(
        r: &Resolved,
        a: SignatureAlgorithm,
        der: &[u8],
    ) -> Result<CertificateKey, CryptoError> {
        admit_certificate_key(r, a)?;
        KeyPair::imported(a, der).map(CertificateKey)
    }

    /// The key's algorithm.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }

    /// The raw public key: the bytes of the SubjectPublicKeyInfo `subjectPublicKey` BIT STRING.
    pub fn public_key(&self) -> &[u8] {
        self.0.public_key()
    }

    /// The key's PKCS#8 encoding, made by the module on each call into a buffer the caller owns and
    /// that is wiped on drop, as `signature::KeyPair::to_pkcs8_der` makes it.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.0.to_pkcs8_der()
    }

    pub(crate) fn key_pair(&self) -> &KeyPair {
        &self.0
    }
}

fn admit_certificate_key(r: &Resolved, a: SignatureAlgorithm) -> Result<(), CryptoError> {
    r.admit_key(a)?;
    ensure(Algorithm::Signature(a))
}

/// A `CertificateKey` does not sign, is not a `signature::KeyPair`, does not convert into one and
/// is not `Clone`, is neither an `rcgen::PublicKeyData` nor a `Borrow<signature::KeyPair>`, and
/// `csr::generate_csr` and `Resolved::certified_key` take a `CertificateKey`, not a
/// `signature::KeyPair`. This block compiles, and holds every import, path and call the
/// `compile_fail` blocks below make before their last line:
///
#[doc = concat!("```\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, SignatureAlgorithm, admit, csr, resolve, signature, tls};")]
/// use std::borrow::Borrow;
/// fn signer<T: rcgen::SigningKey>(_: &T) {}
/// fn spki<T: rcgen::PublicKeyData>(_: &T) {}
/// let r = resolve(Profile::Fips1403, Options::default()).unwrap();
/// let key = tls::CertificateKey::generate(&r, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
/// let a = admit(Profile::Fips1403, Options::default());
/// let pair = signature::KeyPair::generate(&a, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
/// signer(&pair);
/// spki(&pair);
/// let _: &signature::KeyPair = &pair;
/// let _: &signature::KeyPair = pair.borrow();
/// let request = csr::generate_csr(&key, &csr::CsrParams::default());
/// let certified = r.certified_key(Vec::new(), &key);
/// ```
///
#[doc = concat!("```compile_fail,E0599\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, SignatureAlgorithm, resolve, tls};")]
/// let r = resolve(Profile::Fips1403, Options::default()).unwrap();
/// let key = tls::CertificateKey::generate(&r, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
/// let signature = key.sign(b"message");
/// ```
///
#[doc = concat!("```compile_fail,E0277\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, SignatureAlgorithm, resolve, tls};")]
/// let r = resolve(Profile::Fips1403, Options::default()).unwrap();
/// let key = tls::CertificateKey::generate(&r, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
/// let signature = rcgen::SigningKey::sign(&key, b"message");
/// ```
///
#[doc = concat!("```compile_fail,E0308\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, SignatureAlgorithm, resolve, signature, tls};")]
/// let r = resolve(Profile::Fips1403, Options::default()).unwrap();
/// let key = tls::CertificateKey::generate(&r, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
/// let pair: &signature::KeyPair = &key;
/// ```
///
#[doc = concat!("```compile_fail,E0599\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, SignatureAlgorithm, resolve, signature, tls};")]
/// let r = resolve(Profile::Fips1403, Options::default()).unwrap();
/// let key = tls::CertificateKey::generate(&r, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
/// let pair: &signature::KeyPair = key.as_ref();
/// ```
///
#[doc = concat!("```compile_fail,E0277\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, SignatureAlgorithm, resolve, signature, tls};")]
/// let r = resolve(Profile::Fips1403, Options::default()).unwrap();
/// let key = tls::CertificateKey::generate(&r, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
/// let pair: signature::KeyPair = key.into();
/// ```
///
#[doc = concat!("```compile_fail,E0599\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, SignatureAlgorithm, resolve, tls};")]
/// let r = resolve(Profile::Fips1403, Options::default()).unwrap();
/// let key = tls::CertificateKey::generate(&r, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
/// let copy = key.clone();
/// ```
///
#[doc = concat!("```compile_fail,E0277\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, SignatureAlgorithm, resolve, tls};")]
/// fn spki<T: rcgen::PublicKeyData>(_: &T) {}
/// let r = resolve(Profile::Fips1403, Options::default()).unwrap();
/// let key = tls::CertificateKey::generate(&r, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
/// spki(&key);
/// ```
///
#[doc = concat!("```compile_fail,E0277\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, SignatureAlgorithm, resolve, signature, tls};")]
/// use std::borrow::Borrow;
/// let r = resolve(Profile::Fips1403, Options::default()).unwrap();
/// let key = tls::CertificateKey::generate(&r, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
/// let pair: &signature::KeyPair = key.borrow();
/// ```
///
#[doc = concat!("```compile_fail,E0308\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, SignatureAlgorithm, admit, csr, signature};")]
/// let a = admit(Profile::Fips1403, Options::default());
/// let key = signature::KeyPair::generate(&a, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
/// let request = csr::generate_csr(&key, &csr::CsrParams::default());
/// ```
///
#[doc = concat!("```compile_fail,E0308\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, SignatureAlgorithm, admit, resolve, signature};")]
/// let r = resolve(Profile::Fips1403, Options::default()).unwrap();
/// let a = admit(Profile::Fips1403, Options::default());
/// let key = signature::KeyPair::generate(&a, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
/// let certified = r.certified_key(Vec::new(), &key);
/// ```
mod certificate_keys_do_not_sign {}

/// `client_config` takes the crate's own server-verifier handle, not any `ServerCertVerifier`.
/// This block compiles, and holds every import, path and call the `compile_fail` block below
/// makes before its last line:
///
#[doc = concat!("```no_run\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, resolve, rustls, tls};")]
/// use std::sync::Arc;
/// let r = resolve(Profile::Fips1403, Options::default()).unwrap();
/// let roots = tls::roots_from_pem(&std::fs::read("roots.pem").unwrap()).unwrap();
/// let verifier = tls::server_cert_verifier_builder(roots, &r.tls).unwrap().build().unwrap();
/// let opaque: Arc<dyn rustls::client::danger::ServerCertVerifier> = verifier.clone();
/// let cfg = tls::client_config(&r.tls, verifier, None);
/// ```
///
#[doc = concat!("```compile_fail,E0308\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, resolve, rustls, tls};")]
/// use std::sync::Arc;
/// let r = resolve(Profile::Fips1403, Options::default()).unwrap();
/// let roots = tls::roots_from_pem(&std::fs::read("roots.pem").unwrap()).unwrap();
/// let verifier = tls::server_cert_verifier_builder(roots, &r.tls).unwrap().build().unwrap();
/// let opaque: Arc<dyn rustls::client::danger::ServerCertVerifier> = verifier.clone();
/// let cfg = tls::client_config(&r.tls, opaque, None);
/// ```
mod client_config_takes_the_crates_handle {}

use crate::{PeerCertificateRuleId, PeerVerifierIdentity};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};

#[derive(Debug, Clone)]
struct VerifierConfig {
    roots: Arc<rustls::RootCertStore>,
    crls: Vec<CertificateRevocationListDer<'static>>,
    depth: webpki::RevocationCheckDepth,
    unknown: webpki::UnknownStatusPolicy,
    expiration: webpki::ExpirationPolicy,
    algorithms: WebPkiSupportedAlgorithms,
    identity: PeerVerifierIdentity,
    refuse_256_bit_curves: bool,
    scheme_order: Vec<T>,
    peer_identity: Option<Arc<dyn PeerIdentity>>,
}

impl VerifierConfig {
    fn new(roots: Arc<rustls::RootCertStore>, p: &Policy) -> Result<Self, CryptoError> {
        let provider = crypto_provider(p)?;
        Ok(Self {
            roots,
            crls: Vec::new(),
            depth: webpki::RevocationCheckDepth::Chain,
            unknown: webpki::UnknownStatusPolicy::Deny,
            expiration: webpki::ExpirationPolicy::Ignore,
            algorithms: provider.signature_verification_algorithms,
            identity: identity(p)?,
            refuse_256_bit_curves: p.refuse_256_bit_curves,
            scheme_order: scheme_order(p),
            peer_identity: None,
        })
    }

    fn build(self) -> Result<ProfileVerifier, rustls::server::VerifierBuilderError> {
        use rustls::server::VerifierBuilderError;
        if self.roots.is_empty() {
            return Err(VerifierBuilderError::NoRootAnchors);
        }
        let crls = self
            .crls
            .iter()
            .map(|der| {
                webpki::OwnedCertRevocationList::from_der(der.as_ref())
                    .map(Into::into)
                    .map_err(|e| VerifierBuilderError::InvalidCrl(crl_error(e)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ProfileVerifier { config: self, crls })
    }
}

#[derive(Debug)]
struct ProfileVerifier {
    config: VerifierConfig,
    crls: Vec<webpki::CertRevocationList<'static>>,
}

fn identity(p: &Policy) -> Result<PeerVerifierIdentity, CryptoError> {
    let handshake_schemes = scheme_set(&p.signature_schemes)?.bits;
    no_refused_curve(p)?;
    Ok(PeerVerifierIdentity::Owned {
        rule: p.peer_certificate_rule,
        handshake_schemes,
    })
}

fn matches_verifier(
    p: &Policy,
    expected: PeerVerifierIdentity,
    verifier: &VerifierConfig,
) -> Result<(), CryptoError> {
    if expected != verifier.identity {
        return Err(CryptoError::Tls(TlsError::IncompatiblePeerVerifier {
            expected,
            actual: verifier.identity,
        }));
    }
    if p.refuse_256_bit_curves != verifier.refuse_256_bit_curves {
        return Err(CryptoError::Tls(TlsError::PeerVerifierCurves));
    }
    if scheme_order(p) != verifier.scheme_order {
        return Err(CryptoError::Tls(TlsError::PeerVerifierSchemeOrder));
    }
    Ok(())
}

fn compatible(p: &Policy, verifier: &VerifierConfig) -> Result<(), CryptoError> {
    let expected = identity(p)?;
    if p.peer_certificate_rule.is_none() {
        return Err(CryptoError::Tls(TlsError::IncompatiblePeerVerifier {
            expected,
            actual: verifier.identity,
        }));
    }
    matches_verifier(p, expected, verifier)
}

fn rule_profile(rule: PeerCertificateRuleId) -> Result<crate::Profile, rustls::Error> {
    use crate::Profile as P;
    match rule {
        PeerCertificateRuleId::Unrestricted => Ok(P::Unrestricted),
        PeerCertificateRuleId::Preferred => Ok(P::Preferred),
        PeerCertificateRuleId::Cnsa2 => Ok(P::Cnsa2),
        PeerCertificateRuleId::Cnsa1 => Ok(P::Cnsa1),
        PeerCertificateRuleId::Bsi => Ok(P::Bsi),
        PeerCertificateRuleId::Fips1403 => Ok(P::Fips1403),
        PeerCertificateRuleId::Fips1402 => Ok(P::Fips1402),
        PeerCertificateRuleId::Kcmvp => Ok(P::Kcmvp),
        _ => Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        )),
    }
}

fn certificate_error(error: impl std::error::Error + Send + Sync + 'static) -> rustls::Error {
    rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
        Arc::new(error),
    )))
}

/// The end-entity certificate after crypto-profile's own checks have passed.
pub struct PeerLeaf<'a> {
    der: &'a CertificateDer<'a>,
    cert: &'a webpki::EndEntityCert<'a>,
}

impl<'a> PeerLeaf<'a> {
    /// The certificate as received.
    pub fn der(&self) -> &CertificateDer<'a> {
        self.der
    }

    /// The subjectAltName URIs, in certificate order, as rustls-webpki parses them.
    ///
    /// Refuses with `CertificateError::BadEncoding` when the subjectAltName carries an entry
    /// rustls-webpki cannot decode (rustls-webpki stops reading there), when the crate's count of
    /// URI entries differs from rustls-webpki's list (rustls-webpki drops a URI that is not
    /// UTF-8), or when the extension cannot be read.
    pub fn uri_names(&self) -> Result<Vec<&'a str>, rustls::Error> {
        let names: Vec<&'a str> = self.cert.valid_uri_names().collect();
        match super::peer_certificates::uri_name_count(self.der) {
            Ok(count) if count == names.len() => Ok(names),
            _ => Err(rustls::CertificateError::BadEncoding.into()),
        }
    }
}

/// An application's check of the peer's identity, run after every crate check has passed.
///
/// On the client verifier it can only refuse. On the server verifier it replaces the name check,
/// so it is the only identity decision: its `Ok` admits the peer whatever server name the client
/// connected with. Its `Err` is returned unchanged. A panic inside it fails the handshake.
///
/// A resumed session does not call it again: rustls reuses the earlier decision. A check whose
/// answer can change needs a new verifier and configuration when it changes, or resumption
/// disabled.
///
/// A check for one workload's URI, which compares the whole identity and refuses a leaf that
/// carries more than one:
///
#[doc = concat!("```no_run\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, resolve, rustls, tls};")]
/// use std::sync::Arc;
///
/// #[derive(Debug)]
/// struct Workload(&'static str);
///
/// impl tls::PeerIdentity for Workload {
///     fn check(&self, leaf: &tls::PeerLeaf<'_>) -> Result<(), rustls::Error> {
///         match leaf.uri_names()?.as_slice() {
///             [one] if *one == self.0 => Ok(()),
///             _ => Err(rustls::Error::General("peer is not the expected workload".into())),
///         }
///     }
/// }
///
/// # fn roots() -> Arc<rustls::RootCertStore> { unimplemented!() }
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let policy = resolve(Profile::Fips1403, Options::default())?.tls;
/// let verifier = tls::server_cert_verifier_builder(roots(), &policy)?
///     .with_peer_identity(Arc::new(Workload("spiffe://example.org/payments")))
///     .build()?;
/// # let _ = verifier;
/// # Ok(())
/// # }
/// ```
pub trait PeerIdentity: std::fmt::Debug + Send + Sync {
    /// Refuses `leaf` unless it carries the expected identity.
    fn check(&self, leaf: &PeerLeaf<'_>) -> Result<(), rustls::Error>;
}

fn run_peer_identity(
    identity: &dyn PeerIdentity,
    leaf: &CertificateDer<'_>,
    cert: &webpki::EndEntityCert<'_>,
) -> Result<(), rustls::Error> {
    identity.check(&PeerLeaf { der: leaf, cert })
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn peer_identity_check(
    identity: &dyn PeerIdentity,
    leaf: &CertificateDer<'_>,
) -> Result<(), rustls::Error> {
    let cert = webpki::EndEntityCert::try_from(leaf).map_err(pki_error)?;
    run_peer_identity(identity, leaf, &cert)
}

impl ProfileVerifier {
    fn verify(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
        usage: webpki::KeyUsage,
        name: Option<&ServerName<'_>>,
    ) -> Result<(), rustls::Error> {
        let cert = webpki::EndEntityCert::try_from(leaf).map_err(pki_error)?;
        let crls: Vec<_> = self.crls.iter().collect();
        let revocation = webpki::RevocationOptionsBuilder::new(&crls)
            .ok()
            .map(|builder| {
                builder
                    .with_depth(self.config.depth)
                    .with_status_policy(self.config.unknown)
                    .with_expiration_policy(self.config.expiration)
                    .build()
            });
        let path = cert
            .verify_for_usage(
                self.config.algorithms.all,
                &self.config.roots.roots,
                intermediates,
                now,
                usage,
                revocation,
                None,
            )
            .map_err(pki_error)?;
        if let Some(name) = name.filter(|_| self.config.peer_identity.is_none()) {
            cert.verify_is_valid_for_subject_name(name)
                .map_err(pki_error)?;
        }
        match self.config.identity {
            PeerVerifierIdentity::Owned {
                rule: Some(rule), ..
            } => {
                super::peer_certificates::check_verified_path(rule_profile(rule)?, &path)
                    .map_err(certificate_error)?;
            }
            PeerVerifierIdentity::Owned { rule: None, .. } | PeerVerifierIdentity::Opaque => {}
        }
        if let Some(identity) = &self.config.peer_identity {
            run_peer_identity(identity.as_ref(), leaf, &cert)?;
        }
        Ok(())
    }
}

/// An owned server-certificate verifier bound to its rule, handshake schemes, their order and
/// `refuse_256_bit_curves`. [`strict_client_builder`] and [`client_config`] check all four
/// against their policy.
#[derive(Debug)]
pub struct ServerVerifierHandle {
    verifier: ProfileServerVerifier,
}

#[derive(Debug)]
struct ProfileServerVerifier(ProfileVerifier);

impl ServerCertVerifier for ServerVerifierHandle {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.verifier
            .verify_server_cert(leaf, intermediates, name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

impl ServerCertVerifier for ProfileServerVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.0.verify(
            leaf,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            Some(name),
        )?;
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.config.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.config.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.config.algorithms.supported_schemes()
    }
}

/// An owned client-certificate verifier bound to its rule, handshake schemes, their order and
/// `refuse_256_bit_curves`.
#[derive(Debug)]
pub struct ClientVerifierHandle {
    verifier: ProfileClientVerifier,
}

#[derive(Debug)]
struct ProfileClientVerifier {
    common: ProfileVerifier,
    hints: Vec<rustls::DistinguishedName>,
    mandatory: bool,
}

impl ClientVerifierHandle {
    /// The handshake signature schemes this verifier accepts, in the order its policy carries.
    pub fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

impl ClientCertVerifier for ClientVerifierHandle {
    fn client_auth_mandatory(&self) -> bool {
        self.verifier.client_auth_mandatory()
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.verifier.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.verifier.verify_client_cert(leaf, intermediates, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

impl ClientCertVerifier for ProfileClientVerifier {
    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &self.hints
    }
    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.common.verify(
            leaf,
            intermediates,
            now,
            webpki::KeyUsage::client_auth(),
            None,
        )?;
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.common.config.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.common.config.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.common.config.algorithms.supported_schemes()
    }
}

/// A server-certificate verifier builder preserving baseline revocation configuration.
#[derive(Debug, Clone)]
pub struct ServerVerifierBuilder {
    config: VerifierConfig,
}

impl ServerVerifierBuilder {
    /// Appends certificate revocation lists.
    pub fn with_crls(
        mut self,
        crls: impl IntoIterator<Item = CertificateRevocationListDer<'static>>,
    ) -> Self {
        self.config.crls.extend(crls);
        self
    }
    /// Checks only the leaf's revocation status.
    pub fn only_check_end_entity_revocation(mut self) -> Self {
        self.config.depth = webpki::RevocationCheckDepth::EndEntity;
        self
    }
    /// Allows unknown revocation status.
    pub fn allow_unknown_revocation_status(mut self) -> Self {
        self.config.unknown = webpki::UnknownStatusPolicy::Allow;
        self
    }
    /// Enforces CRL expiration.
    pub fn enforce_revocation_expiration(mut self) -> Self {
        self.config.expiration = webpki::ExpirationPolicy::Enforce;
        self
    }
    /// Replaces the server-name check with `identity`.
    ///
    /// `identity` runs after the path, EKU, revocation and the policy's peer-certificate rule
    /// pass; the name the client connects with is then not checked. A second call replaces the
    /// first.
    ///
    /// The check does not see the server name the client connected with, so a verifier handle,
    /// and the client configuration built on it, expect one identity; use one per expected peer.
    pub fn with_peer_identity(mut self, identity: Arc<dyn PeerIdentity>) -> Self {
        self.config.peer_identity = Some(identity);
        self
    }
    /// Builds an owned verifier, refusing empty roots or invalid CRLs.
    pub fn build(self) -> Result<Arc<ServerVerifierHandle>, rustls::server::VerifierBuilderError> {
        Ok(Arc::new(ServerVerifierHandle {
            verifier: ProfileServerVerifier(self.config.build()?),
        }))
    }
}

/// A client-certificate verifier builder preserving hints, authentication and revocation modes.
#[derive(Debug, Clone)]
pub struct ClientVerifierBuilder {
    config: VerifierConfig,
    hints: Vec<rustls::DistinguishedName>,
    mandatory: bool,
}

impl ClientVerifierBuilder {
    /// Appends certificate revocation lists.
    pub fn with_crls(
        mut self,
        crls: impl IntoIterator<Item = CertificateRevocationListDer<'static>>,
    ) -> Self {
        self.config.crls.extend(crls);
        self
    }
    /// Checks only the leaf's revocation status.
    pub fn only_check_end_entity_revocation(mut self) -> Self {
        self.config.depth = webpki::RevocationCheckDepth::EndEntity;
        self
    }
    /// Allows unknown revocation status.
    pub fn allow_unknown_revocation_status(mut self) -> Self {
        self.config.unknown = webpki::UnknownStatusPolicy::Allow;
        self
    }
    /// Enforces CRL expiration.
    pub fn enforce_revocation_expiration(mut self) -> Self {
        self.config.expiration = webpki::ExpirationPolicy::Enforce;
        self
    }
    /// Clears the advertised CA subjects.
    pub fn clear_root_hint_subjects(mut self) -> Self {
        self.hints.clear();
        self
    }
    /// Appends advertised CA subjects.
    pub fn add_root_hint_subjects(
        mut self,
        hints: impl IntoIterator<Item = rustls::DistinguishedName>,
    ) -> Self {
        self.hints.extend(hints);
        self
    }
    /// Offers client authentication but permits clients without a certificate.
    pub fn allow_unauthenticated(mut self) -> Self {
        self.mandatory = false;
        self
    }
    /// Adds `identity`, run after the path, EKU, revocation and the policy's peer-certificate
    /// rule pass. A second call replaces the first.
    ///
    /// rustls verifies only a certificate the client presents: with
    /// [`allow_unauthenticated`](Self::allow_unauthenticated), a client that presents none is
    /// admitted without reaching `identity`.
    pub fn with_peer_identity(mut self, identity: Arc<dyn PeerIdentity>) -> Self {
        self.config.peer_identity = Some(identity);
        self
    }
    /// Builds an owned verifier, refusing empty roots or invalid CRLs.
    pub fn build(self) -> Result<Arc<ClientVerifierHandle>, rustls::server::VerifierBuilderError> {
        Ok(Arc::new(ClientVerifierHandle {
            verifier: ProfileClientVerifier {
                common: self.config.build()?,
                hints: self.hints,
                mandatory: self.mandatory,
            },
        }))
    }
}

/// Builds a client-certificate verifier with `p`'s canonical identity.
pub fn client_cert_verifier_builder(
    roots: Arc<rustls::RootCertStore>,
    p: &Policy,
) -> Result<ClientVerifierBuilder, CryptoError> {
    Ok(ClientVerifierBuilder {
        hints: roots.subjects(),
        config: VerifierConfig::new(roots, p)?,
        mandatory: true,
    })
}

/// Builds a server-certificate verifier with `p`'s canonical identity.
pub fn server_cert_verifier_builder(
    roots: Arc<rustls::RootCertStore>,
    p: &Policy,
) -> Result<ServerVerifierBuilder, CryptoError> {
    Ok(ServerVerifierBuilder {
        config: VerifierConfig::new(roots, p)?,
    })
}

/// Input to strict client completion. Opaque verifiers are rejection-only.
#[derive(Debug)]
pub enum ServerVerifierInput {
    /// A crate-owned verifier.
    Owned(Arc<ServerVerifierHandle>),
    /// A verifier without an established policy identity.
    Opaque(Arc<dyn ServerCertVerifier>),
}
impl From<Arc<ServerVerifierHandle>> for ServerVerifierInput {
    fn from(value: Arc<ServerVerifierHandle>) -> Self {
        Self::Owned(value)
    }
}
impl From<Arc<dyn ServerCertVerifier>> for ServerVerifierInput {
    fn from(value: Arc<dyn ServerCertVerifier>) -> Self {
        Self::Opaque(value)
    }
}
impl From<Arc<rustls::client::WebPkiServerVerifier>> for ServerVerifierInput {
    fn from(value: Arc<rustls::client::WebPkiServerVerifier>) -> Self {
        Self::Opaque(value)
    }
}

/// Input to strict server completion. Opaque verifiers are rejection-only.
#[derive(Debug)]
pub enum ClientVerifierInput {
    /// A crate-owned verifier.
    Owned(Arc<ClientVerifierHandle>),
    /// A verifier without an established policy identity.
    Opaque(Arc<dyn ClientCertVerifier>),
}
impl From<Arc<ClientVerifierHandle>> for ClientVerifierInput {
    fn from(value: Arc<ClientVerifierHandle>) -> Self {
        Self::Owned(value)
    }
}
impl From<Arc<dyn ClientCertVerifier>> for ClientVerifierInput {
    fn from(value: Arc<dyn ClientCertVerifier>) -> Self {
        Self::Opaque(value)
    }
}

/// Completes a client builder with an owned verifier matching the policy's rule, scheme set,
/// `refuse_256_bit_curves` and scheme order. Set the
/// built configuration's `kx_selector` to [`KEY_SHARES`]; [`assert_key_shares`] checks it.
/// [`client_config`] checks the handle the same way, takes a policy without a rule too, and sets
/// the selector itself.
///
/// Direct-rustls bypass: callers configuring rustls directly bypass crate enforcement.
pub fn strict_client_builder(
    p: &Policy,
    verifier: impl Into<ServerVerifierInput>,
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>, CryptoError>
{
    let verifier = match verifier.into() {
        ServerVerifierInput::Owned(handle) => {
            compatible(p, &handle.verifier.0.config)?;
            handle
        }
        ServerVerifierInput::Opaque(_) => {
            return Err(CryptoError::Tls(TlsError::IncompatiblePeerVerifier {
                expected: identity(p)?,
                actual: PeerVerifierIdentity::Opaque,
            }));
        }
    };
    verified_client_builder(p, verifier)
}

#[expect(clippy::disallowed_methods)]
fn verified_client_builder(
    p: &Policy,
    verifier: Arc<ServerVerifierHandle>,
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>, CryptoError>
{
    Ok(
        rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider(p)?))
            .with_protocol_versions(&versions(p)?)
            .map_err(|_| CryptoError::Tls(TlsError::ProtocolVersions))?
            .dangerous()
            .with_custom_certificate_verifier(verifier),
    )
}

/// A client configuration on `p` that verifies the server with `verifier` and, when `identity`
/// is `Some`, authenticates with it. `p` may carry a peer-certificate rule or none. It refuses, in
/// this order: a duplicate scheme, or a group or scheme `refuse_256_bit_curves` refuses, in `p`;
/// a handle whose rule or handshake-scheme set differs from `p`'s
/// (`TlsError::IncompatiblePeerVerifier`), then one whose `refuse_256_bit_curves` setting differs
/// (`TlsError::PeerVerifierCurves`), then one that carries the schemes in another order
/// (`TlsError::PeerVerifierSchemeOrder`); anything [`crypto_provider`] refuses for `p`; and an
/// `identity` whose chain is empty or whose end-entity certificate does not carry its key, or
/// whose key has no public key (`TlsError::KeyMismatch`).
///
/// The configuration's `kx_selector` is [`KEY_SHARES`]. Every other field is as rustls builds it,
/// so ALPN is off until you set `alpn_protocols`. Revocation, unknown revocation status, CRL
/// expiration and a [`PeerIdentity`] are set on [`server_cert_verifier_builder`] before the handle
/// is built. Take `identity` from [`Resolved::certified_key`](crate::Resolved::certified_key)
/// under the same policy: the crate cannot see which policy a `CertifiedKey` was loaded under.
///
#[doc = concat!("```no_run\nuse ", env!("CARGO_CRATE_NAME"), "::{Options, Profile, resolve, tls};")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let r = resolve(Profile::Fips1403, Options::default())?;
/// let roots = tls::roots_from_pem(&std::fs::read("/etc/pki/corporate-roots.pem")?)?;
/// let verifier = tls::server_cert_verifier_builder(roots, &r.tls)?.build()?;
/// let mut cfg = tls::client_config(&r.tls, verifier, None)?;
/// cfg.alpn_protocols = vec![b"h2".to_vec()];
/// # Ok(())
/// # }
/// ```
pub fn client_config(
    p: &Policy,
    verifier: Arc<ServerVerifierHandle>,
    identity: Option<rustls::sign::CertifiedKey>,
) -> Result<rustls::ClientConfig, CryptoError> {
    matches_verifier(p, self::identity(p)?, &verifier.verifier.0.config)?;
    let builder = verified_client_builder(p, verifier)?;
    let mut cfg = match identity {
        None => builder.with_no_client_auth(),
        Some(key) => {
            key.keys_match()
                .map_err(|_| CryptoError::Tls(TlsError::KeyMismatch))?;
            builder.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key)))
        }
    };
    cfg.kx_selector = KEY_SHARES;
    Ok(cfg)
}

/// A root store holding every certificate in the PEM bundle `pem`, in order, parsed with
/// `rustls::pki_types::pem` after a check of the bundle's lines. Text outside the sections, such
/// as comments, is ignored. It refuses an input with no section with `TlsError::RootBundleEmpty`,
/// and with `TlsError::RootBundleEntry { index }`, where `index` counts sections from 0:
/// - a line holding `-----BEGIN` or `-----END` that, without its trailing spaces, is not
///   exactly `-----BEGIN CERTIFICATE-----` or `-----END CERTIFICATE-----`: any other label, a
///   private key and `TRUSTED CERTIFICATE` among them, and a marker behind a byte-order mark or
///   indentation;
/// - markers that do not alternate, BEGIN first, or a last section with no END;
/// - outside a section, a line of 60 or more base64 characters, at least one a letter or digit:
///   the body of a section whose markers are damaged or lost;
/// - a NUL byte, as in a UTF-16 file;
/// - a section that does not decode, or whose certificate `rustls::RootCertStore::add` refuses,
///   a certificate followed by other bytes among them.
///
/// Limits: a section with damaged markers whose body is wrapped below 60 columns, and a bundle cut
/// before the end of its last BEGIN line, read as text, so their certificates are not loaded. A
/// comment line that is only a 64-digit hash is refused. It does not check that a certificate is
/// a CA; rustls takes any certificate as a trust anchor.
pub fn roots_from_pem(pem: &[u8]) -> Result<Arc<rustls::RootCertStore>, CryptoError> {
    root_bundle_structure(pem)?;
    let mut roots = rustls::RootCertStore::empty();
    for (index, cert) in CertificateDer::pem_slice_iter(pem).enumerate() {
        cert.ok()
            .and_then(|c| roots.add(c).ok())
            .ok_or(CryptoError::Tls(TlsError::RootBundleEntry { index }))?;
    }
    if roots.is_empty() {
        return Err(CryptoError::Tls(TlsError::RootBundleEmpty));
    }
    Ok(Arc::new(roots))
}

fn root_bundle_structure(pem: &[u8]) -> Result<(), CryptoError> {
    let entry = |index| CryptoError::Tls(TlsError::RootBundleEntry { index });
    let (mut completed, mut open) = (0, false);
    for line in pem.split(|b| matches!(b, b'\n' | b'\r')) {
        let line = line.trim_ascii_end();
        if line.contains(&0) || (!open && orphaned_body(line)) {
            return Err(entry(completed));
        }
        if !holds(line, b"-----BEGIN") && !holds(line, b"-----END") {
            continue;
        }
        match (line, open) {
            (b"-----BEGIN CERTIFICATE-----", false) => open = true,
            (b"-----END CERTIFICATE-----", true) => {
                open = false;
                completed += 1;
            }
            _ => return Err(entry(completed)),
        }
    }
    if open {
        return Err(entry(completed));
    }
    Ok(())
}

fn holds(line: &[u8], marker: &[u8]) -> bool {
    line.windows(marker.len()).any(|w| w == marker)
}

fn orphaned_body(line: &[u8]) -> bool {
    let line = line.trim_ascii();
    line.len() >= 60
        && line.iter().all(|b| base64_symbol(*b))
        && line.iter().any(u8::is_ascii_alphanumeric)
}

fn base64_symbol(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

/// Completes a server builder with an owned verifier matching the policy's rule, scheme set,
/// `refuse_256_bit_curves` and scheme order.
///
/// Direct-rustls bypass: callers configuring rustls directly bypass crate enforcement.
#[expect(clippy::disallowed_methods)]
pub fn strict_server_builder(
    p: &Policy,
    verifier: impl Into<ClientVerifierInput>,
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert>, CryptoError>
{
    let verifier = match verifier.into() {
        ClientVerifierInput::Owned(handle) => {
            compatible(p, &handle.verifier.common.config)?;
            handle
        }
        ClientVerifierInput::Opaque(_) => {
            return Err(CryptoError::Tls(TlsError::IncompatiblePeerVerifier {
                expected: identity(p)?,
                actual: PeerVerifierIdentity::Opaque,
            }));
        }
    };
    Ok(
        rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider(p)?))
            .with_protocol_versions(&versions(p)?)
            .map_err(|_| CryptoError::Tls(TlsError::ProtocolVersions))?
            .with_client_cert_verifier(verifier),
    )
}

fn crl_error(e: webpki::Error) -> rustls::CertRevocationListError {
    use rustls::{CertRevocationListError, OtherError};
    use webpki::Error::*;
    match e {
        InvalidCrlSignatureForPublicKey => CertRevocationListError::BadSignature,
        #[allow(deprecated)]
        UnsupportedCrlSignatureAlgorithm | UnsupportedCrlSignatureAlgorithmForPublicKey => {
            CertRevocationListError::UnsupportedSignatureAlgorithm
        }
        UnsupportedCrlSignatureAlgorithmContext(cx) => {
            CertRevocationListError::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: cx.signature_algorithm_id,
                supported_algorithms: cx.supported_algorithms,
            }
        }
        UnsupportedSignatureAlgorithmForPublicKeyContext(cx) => {
            CertRevocationListError::UnsupportedSignatureAlgorithmForPublicKeyContext {
                signature_algorithm_id: cx.signature_algorithm_id,
                public_key_algorithm_id: cx.public_key_algorithm_id,
            }
        }
        InvalidCrlNumber => CertRevocationListError::InvalidCrlNumber,
        InvalidSerialNumber => CertRevocationListError::InvalidRevokedCertSerialNumber,
        IssuerNotCrlSigner => CertRevocationListError::IssuerInvalidForCrl,
        MalformedExtensions | BadDer | BadDerTime => CertRevocationListError::ParseError,
        UnsupportedCriticalExtension => CertRevocationListError::UnsupportedCriticalExtension,
        UnsupportedCrlVersion => CertRevocationListError::UnsupportedCrlVersion,
        UnsupportedDeltaCrl => CertRevocationListError::UnsupportedDeltaCrl,
        UnsupportedIndirectCrl => CertRevocationListError::UnsupportedIndirectCrl,
        UnsupportedRevocationReason => CertRevocationListError::UnsupportedRevocationReason,

        _ => CertRevocationListError::Other(OtherError(Arc::new(e))),
    }
}

fn eku(values: impl Iterator<Item = usize>) -> rustls::ExtendedKeyPurpose {
    let values: Vec<_> = values.collect();
    match values.as_slice() {
        [1, 3, 6, 1, 5, 5, 7, 3, 1] => rustls::ExtendedKeyPurpose::ServerAuth,
        [1, 3, 6, 1, 5, 5, 7, 3, 2] => rustls::ExtendedKeyPurpose::ClientAuth,
        _ => rustls::ExtendedKeyPurpose::Other(values),
    }
}

fn pki_error(error: webpki::Error) -> rustls::Error {
    use rustls::{CertRevocationListError, CertificateError, OtherError};
    use webpki::Error::*;
    use webpki::InvalidNameContext;
    match error {
        BadDer | BadDerTime | TrailingData(_) => CertificateError::BadEncoding.into(),
        CertNotValidYet { time, not_before } => {
            CertificateError::NotValidYetContext { time, not_before }.into()
        }
        CertExpired { time, not_after } => {
            CertificateError::ExpiredContext { time, not_after }.into()
        }
        InvalidCertValidity => CertificateError::Expired.into(),
        UnknownIssuer => CertificateError::UnknownIssuer.into(),
        CertNotValidForName(InvalidNameContext {
            expected,
            presented,
        }) => CertificateError::NotValidForNameContext {
            expected,
            presented,
        }
        .into(),
        CertRevoked => CertificateError::Revoked.into(),
        UnknownRevocationStatus => CertificateError::UnknownRevocationStatus.into(),
        CrlExpired { time, next_update } => {
            CertificateError::ExpiredRevocationListContext { time, next_update }.into()
        }
        IssuerNotCrlSigner => CertRevocationListError::IssuerInvalidForCrl.into(),

        InvalidSignatureForPublicKey => CertificateError::BadSignature.into(),
        #[allow(deprecated)]
        UnsupportedSignatureAlgorithm | UnsupportedSignatureAlgorithmForPublicKey => {
            CertificateError::UnsupportedSignatureAlgorithm.into()
        }
        UnsupportedSignatureAlgorithmContext(cx) => {
            CertificateError::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: cx.signature_algorithm_id,
                supported_algorithms: cx.supported_algorithms,
            }
            .into()
        }
        UnsupportedSignatureAlgorithmForPublicKeyContext(cx) => {
            CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext {
                signature_algorithm_id: cx.signature_algorithm_id,
                public_key_algorithm_id: cx.public_key_algorithm_id,
            }
            .into()
        }

        InvalidCrlSignatureForPublicKey => CertRevocationListError::BadSignature.into(),
        #[allow(deprecated)]
        UnsupportedCrlSignatureAlgorithm | UnsupportedCrlSignatureAlgorithmForPublicKey => {
            CertRevocationListError::UnsupportedSignatureAlgorithm.into()
        }
        UnsupportedCrlSignatureAlgorithmContext(cx) => {
            CertRevocationListError::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: cx.signature_algorithm_id,
                supported_algorithms: cx.supported_algorithms,
            }
            .into()
        }
        UnsupportedCrlSignatureAlgorithmForPublicKeyContext(cx) => {
            CertRevocationListError::UnsupportedSignatureAlgorithmForPublicKeyContext {
                signature_algorithm_id: cx.signature_algorithm_id,
                public_key_algorithm_id: cx.public_key_algorithm_id,
            }
            .into()
        }

        #[allow(deprecated)]
        RequiredEkuNotFound => CertificateError::InvalidPurpose.into(),
        RequiredEkuNotFoundContext(webpki::RequiredEkuNotFoundContext { required, present }) => {
            CertificateError::InvalidPurposeContext {
                required: eku(required.oid_values()),
                presented: present
                    .into_iter()
                    .map(|purpose| eku(purpose.into_iter()))
                    .collect(),
            }
            .into()
        }

        _ => CertificateError::Other(OtherError(Arc::new(error))).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Negotiated, handshake};
    use crate::{
        CipherSuite as C, KxGroup as K, SignatureAlgorithm as S, TlsSignatureScheme as T,
        TlsVersion as V,
    };
    use rustls::client::danger::ServerCertVerifier;
    use std::sync::Arc;

    fn self_signed(
        sans: Vec<rcgen::SanType>,
        extensions: Vec<rcgen::CustomExtension>,
    ) -> CertificateDer<'static> {
        let key = crate::test_support::key_pair(S::EcdsaP384Sha384).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = sans;
        params.custom_extensions = extensions;
        params.self_signed(&key).unwrap().der().clone()
    }

    fn uri(s: &str) -> rcgen::SanType {
        rcgen::SanType::URI(s.try_into().unwrap())
    }

    fn uri_names_of(der: &CertificateDer<'_>) -> Result<Vec<String>, rustls::Error> {
        let cert = webpki::EndEntityCert::try_from(der).unwrap();
        let leaf = PeerLeaf { der, cert: &cert };
        assert_eq!(leaf.der(), der);
        leaf.uri_names()
            .map(|names| names.into_iter().map(str::to_owned).collect())
    }

    #[test]
    fn uri_names_lists_the_uris_in_order_and_ignores_other_names() {
        assert_eq!(
            uri_names_of(&self_signed(vec![], vec![])).unwrap(),
            Vec::<String>::new()
        );
        let der = self_signed(
            vec![
                uri("spiffe://example.org/a"),
                rcgen::SanType::DnsName("a.example".try_into().unwrap()),
                uri("spiffe://example.org/b"),
            ],
            vec![],
        );
        assert_eq!(
            uri_names_of(&der).unwrap(),
            ["spiffe://example.org/a", "spiffe://example.org/b"]
        );
    }

    #[test]
    fn uri_names_refuses_a_uri_entry_webpki_would_skip() {
        let mut names = vec![0x86, 22];
        names.extend_from_slice(b"spiffe://example.org/a");
        names.extend_from_slice(&[0x86, 1, 0xff]);
        let mut general_names = vec![0x30, u8::try_from(names.len()).unwrap()];
        general_names.extend(names);
        let der = self_signed(
            vec![],
            vec![rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 17],
                general_names,
            )],
        );
        assert_eq!(
            uri_names_of(&der),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding
            ))
        );
    }

    #[test]
    fn uri_names_refuses_an_entry_that_stops_webpki() {
        let mut second = vec![0x16, 22];
        second.extend_from_slice(b"spiffe://example.org/b");
        let mut names = vec![0x86, 22];
        names.extend_from_slice(b"spiffe://example.org/a");
        names.extend_from_slice(&[0xa6, u8::try_from(second.len()).unwrap()]);
        names.extend(second);
        let mut general_names = vec![0x30, u8::try_from(names.len()).unwrap()];
        general_names.extend(names);
        let der = self_signed(
            vec![],
            vec![rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 17],
                general_names,
            )],
        );
        assert_eq!(
            uri_names_of(&der),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding
            ))
        );
    }

    type Seen = (Vec<u8>, Result<Vec<String>, rustls::Error>);

    #[derive(Debug)]
    struct Recorded {
        result: Result<(), rustls::Error>,
        seen: std::sync::Mutex<Vec<Seen>>,
    }

    impl Recorded {
        fn returning(result: Result<(), rustls::Error>) -> Recorded {
            Recorded {
                result,
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl PeerIdentity for Recorded {
        fn check(&self, leaf: &PeerLeaf<'_>) -> Result<(), rustls::Error> {
            let uris = leaf
                .uri_names()
                .map(|names| names.into_iter().map(str::to_owned).collect());
            self.seen.lock().unwrap().push((leaf.der().to_vec(), uris));
            self.result.clone()
        }
    }

    #[test]
    fn a_peer_identity_check_runs_on_the_parsed_leaf_and_its_answer_is_returned() {
        let der = self_signed(vec![uri("spiffe://example.org/a")], vec![]);
        let refusal = rustls::Error::General("not the workload".into());
        for result in [Ok(()), Err(refusal)] {
            let identity = Recorded::returning(result.clone());
            assert_eq!(
                crate::test_support::check_peer_identity(&identity, &der),
                result
            );
            assert_eq!(
                identity.seen.into_inner().unwrap(),
                [(der.to_vec(), Ok(vec!["spiffe://example.org/a".to_owned()]))]
            );
        }
    }

    #[test]
    fn a_peer_identity_check_is_not_run_on_a_leaf_that_does_not_parse() {
        let identity = Recorded::returning(Ok(()));
        assert_eq!(
            crate::test_support::check_peer_identity(
                &identity,
                &CertificateDer::from(vec![0x30, 0x00])
            ),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding
            ))
        );
        assert!(identity.seen.into_inner().unwrap().is_empty());
    }

    #[test]
    fn a_peer_identity_check_sees_a_uri_the_two_parsers_count_differently_refused() {
        let mut names = vec![0x86, 22];
        names.extend_from_slice(b"spiffe://example.org/a");
        names.extend_from_slice(&[0x86, 1, 0xff]);
        let mut general_names = vec![0x30, u8::try_from(names.len()).unwrap()];
        general_names.extend(names);
        let der = self_signed(
            vec![],
            vec![rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 17],
                general_names,
            )],
        );
        let identity = Recorded::returning(Ok(()));
        assert_eq!(
            crate::test_support::check_peer_identity(&identity, &der),
            Ok(())
        );
        assert_eq!(
            identity.seen.into_inner().unwrap(),
            [(
                der.to_vec(),
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadEncoding
                ))
            )]
        );
    }

    fn available_schemes() -> Vec<T> {
        T::ALL
            .iter()
            .copied()
            .filter(|s| crate::capability(crate::MODULE, Algorithm::Scheme(*s)).available)
            .collect()
    }

    fn policy(versions: &[V], suites: &[C], kx: &[K], schemes: &[T]) -> Policy {
        Policy {
            peer_certificate_rule: None,
            refuse_256_bit_curves: false,
            keep_scheme_order: false,
            versions: versions.to_vec(),
            cipher_suites: suites.to_vec(),
            kx_groups: kx.to_vec(),
            signature_schemes: schemes
                .iter()
                .copied()
                .filter(|s| crate::capability(crate::MODULE, Algorithm::Scheme(*s)).available)
                .collect(),
        }
    }

    fn one13(k: K) -> Policy {
        policy(&[V::Tls13], &[C::Tls13Aes256GcmSha384], &[k], T::ALL)
    }

    fn approved13(k: K) -> Policy {
        policy(
            &[V::Tls13],
            &[C::Tls13Aes256GcmSha384],
            &[k],
            &[T::EcdsaNistp384Sha384, T::RsaPssSha384],
        )
    }

    const STATIC_3X: crate::Module = crate::Module {
        line: crate::ModuleLine::AwsLcFips3,
        linkage: crate::Linkage::Static,
    };

    fn cp(bytes: [u8; 2]) -> u16 {
        u16::from_be_bytes(bytes)
    }

    #[test]
    fn peer_certificates_old_builders_require_strict_completion() {
        for &profile in crate::Profile::ALL {
            let mut options = crate::Options::default();
            options.peer_certificates_match_profile = true;
            let resolved = crate::resolve(profile, options);
            let Ok(resolved) = resolved else {
                assert_eq!(profile, crate::Profile::Cnsa2);
                continue;
            };
            assert_eq!(
                client_builder(&resolved.tls).err(),
                Some(CryptoError::Tls(TlsError::StrictBuilderRequired {
                    entry_point: "strict_client_builder"
                }))
            );
            assert_eq!(
                server_builder(&resolved.tls).err(),
                Some(CryptoError::Tls(TlsError::StrictBuilderRequired {
                    entry_point: "strict_server_builder"
                }))
            );
        }
    }

    #[test]
    #[allow(deprecated)]
    fn peer_certificates_baseline_error_categories_are_preserved() {
        use rustls::pki_types::UnixTime;
        use rustls::{CertRevocationListError as R, CertificateError as E};
        use webpki::Error as W;
        let time = UnixTime::since_unix_epoch(std::time::Duration::from_secs(10));
        let bound = UnixTime::since_unix_epoch(std::time::Duration::from_secs(20));
        for (input, expected) in [
            (W::BadDer, E::BadEncoding),
            (W::BadDerTime, E::BadEncoding),
            (
                W::TrailingData(webpki::DerTypeId::Certificate),
                E::BadEncoding,
            ),
            (
                W::CertNotValidYet {
                    time,
                    not_before: bound,
                },
                E::NotValidYetContext {
                    time,
                    not_before: bound,
                },
            ),
            (
                W::CertExpired {
                    time,
                    not_after: bound,
                },
                E::ExpiredContext {
                    time,
                    not_after: bound,
                },
            ),
            (W::InvalidCertValidity, E::Expired),
            (W::UnknownIssuer, E::UnknownIssuer),
            (W::CertRevoked, E::Revoked),
            (W::UnknownRevocationStatus, E::UnknownRevocationStatus),
            (
                W::CrlExpired {
                    time,
                    next_update: bound,
                },
                E::ExpiredRevocationListContext {
                    time,
                    next_update: bound,
                },
            ),
            (W::InvalidSignatureForPublicKey, E::BadSignature),
            (
                W::UnsupportedSignatureAlgorithm,
                E::UnsupportedSignatureAlgorithm,
            ),
            (
                W::UnsupportedSignatureAlgorithmForPublicKey,
                E::UnsupportedSignatureAlgorithm,
            ),
            (W::RequiredEkuNotFound, E::InvalidPurpose),
        ] {
            assert_eq!(
                pki_error(input),
                rustls::Error::InvalidCertificate(expected)
            );
        }
        for (input, expected) in [
            (W::InvalidCrlSignatureForPublicKey, R::BadSignature),
            (
                W::UnsupportedCrlSignatureAlgorithm,
                R::UnsupportedSignatureAlgorithm,
            ),
            (
                W::UnsupportedCrlSignatureAlgorithmForPublicKey,
                R::UnsupportedSignatureAlgorithm,
            ),
            (W::InvalidCrlNumber, R::InvalidCrlNumber),
            (W::InvalidSerialNumber, R::InvalidRevokedCertSerialNumber),
            (W::IssuerNotCrlSigner, R::IssuerInvalidForCrl),
            (W::MalformedExtensions, R::ParseError),
            (W::BadDer, R::ParseError),
            (W::BadDerTime, R::ParseError),
            (
                W::UnsupportedCriticalExtension,
                R::UnsupportedCriticalExtension,
            ),
            (W::UnsupportedCrlVersion, R::UnsupportedCrlVersion),
            (W::UnsupportedDeltaCrl, R::UnsupportedDeltaCrl),
            (W::UnsupportedIndirectCrl, R::UnsupportedIndirectCrl),
            (
                W::UnsupportedRevocationReason,
                R::UnsupportedRevocationReason,
            ),
        ] {
            assert_eq!(crl_error(input), expected);
        }
        for (input, expected) in [
            (W::InvalidCrlSignatureForPublicKey, R::BadSignature),
            (
                W::UnsupportedCrlSignatureAlgorithm,
                R::UnsupportedSignatureAlgorithm,
            ),
            (
                W::UnsupportedCrlSignatureAlgorithmForPublicKey,
                R::UnsupportedSignatureAlgorithm,
            ),
            (W::IssuerNotCrlSigner, R::IssuerInvalidForCrl),
        ] {
            assert_eq!(
                pki_error(input),
                rustls::Error::InvalidCertRevocationList(expected)
            );
        }
        let signature_context = webpki::UnsupportedSignatureAlgorithmContext {
            signature_algorithm_id: vec![1, 2],
            supported_algorithms: vec![],
        };
        let key_context = webpki::UnsupportedSignatureAlgorithmForPublicKeyContext {
            signature_algorithm_id: vec![3, 4],
            public_key_algorithm_id: vec![5, 6],
        };
        assert_eq!(
            pki_error(W::UnsupportedSignatureAlgorithmContext(
                signature_context.clone()
            )),
            E::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: vec![1, 2],
                supported_algorithms: vec![]
            }
            .into()
        );
        assert_eq!(
            pki_error(W::UnsupportedSignatureAlgorithmForPublicKeyContext(
                key_context.clone()
            )),
            E::UnsupportedSignatureAlgorithmForPublicKeyContext {
                signature_algorithm_id: vec![3, 4],
                public_key_algorithm_id: vec![5, 6]
            }
            .into()
        );
        let crl_signature_expected = R::UnsupportedSignatureAlgorithmContext {
            signature_algorithm_id: vec![1, 2],
            supported_algorithms: vec![],
        };
        let crl_key_expected = R::UnsupportedSignatureAlgorithmForPublicKeyContext {
            signature_algorithm_id: vec![3, 4],
            public_key_algorithm_id: vec![5, 6],
        };
        assert_eq!(
            crl_error(W::UnsupportedCrlSignatureAlgorithmContext(
                signature_context.clone()
            )),
            crl_signature_expected
        );
        assert_eq!(
            crl_error(W::UnsupportedSignatureAlgorithmForPublicKeyContext(
                key_context.clone()
            )),
            crl_key_expected
        );
        assert_eq!(
            pki_error(W::UnsupportedCrlSignatureAlgorithmContext(
                signature_context
            )),
            rustls::Error::InvalidCertRevocationList(crl_signature_expected)
        );
        assert_eq!(
            pki_error(W::UnsupportedCrlSignatureAlgorithmForPublicKeyContext(
                key_context
            )),
            rustls::Error::InvalidCertRevocationList(crl_key_expected)
        );
        let expected_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        assert_eq!(
            pki_error(W::CertNotValidForName(webpki::InvalidNameContext {
                expected: expected_name.clone(),
                presented: vec!["other.invalid".into()]
            })),
            E::NotValidForNameContext {
                expected: expected_name,
                presented: vec!["other.invalid".into()]
            }
            .into()
        );
        assert_eq!(
            pki_error(W::RequiredEkuNotFoundContext(
                webpki::RequiredEkuNotFoundContext {
                    required: webpki::KeyUsage::server_auth(),
                    present: vec![vec![1, 3, 6, 1, 5, 5, 7, 3, 2], vec![1, 2, 3]],
                }
            )),
            E::InvalidPurposeContext {
                required: rustls::ExtendedKeyPurpose::ServerAuth,
                presented: vec![
                    rustls::ExtendedKeyPurpose::ClientAuth,
                    rustls::ExtendedKeyPurpose::Other(vec![1, 2, 3])
                ]
            }
            .into()
        );
        let rustls::Error::InvalidCertificate(E::Other(rustls::OtherError(cause))) =
            pki_error(W::PathLenConstraintViolated)
        else {
            panic!("lost baseline cause");
        };
        assert_eq!(
            cause.downcast_ref::<W>(),
            Some(&W::PathLenConstraintViolated)
        );
        let R::Other(rustls::OtherError(cause)) = crl_error(W::UnknownIssuer) else {
            panic!("lost CRL cause");
        };
        assert_eq!(cause.downcast_ref::<W>(), Some(&W::UnknownIssuer));
    }

    struct Sha256<'a>(&'a crate::signature::KeyPair);
    impl rcgen::PublicKeyData for Sha256<'_> {
        fn der_bytes(&self) -> &[u8] {
            rcgen::PublicKeyData::der_bytes(self.0)
        }
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_RSA_SHA256
        }
    }
    impl rcgen::SigningKey for Sha256<'_> {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            let key = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&self.0.to_pkcs8_der().unwrap())
                .unwrap();
            let mut sig = vec![0; key.public_modulus_len()];
            key.sign(
                &aws_lc_rs::signature::RSA_PKCS1_SHA256,
                &aws_lc_rs::rand::SystemRandom::new(),
                msg,
                &mut sig,
            )
            .unwrap();
            Ok(sig)
        }
    }

    struct RawRsa(aws_lc_rs::signature::RsaKeyPair);
    impl rcgen::PublicKeyData for RawRsa {
        fn der_bytes(&self) -> &[u8] {
            aws_lc_rs::signature::KeyPair::public_key(&self.0).as_ref()
        }
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_RSA_SHA384
        }
    }
    impl rcgen::SigningKey for RawRsa {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            let mut sig = vec![0; self.0.public_modulus_len()];
            self.0
                .sign(
                    &aws_lc_rs::signature::RSA_PKCS1_SHA384,
                    &aws_lc_rs::rand::SystemRandom::new(),
                    msg,
                    &mut sig,
                )
                .unwrap();
            Ok(sig)
        }
    }

    #[test]
    fn peer_certificates_refuse_an_rsa_exponent_of_three_only_under_the_rule() {
        use crate::signature::tests::{RSA_E3, der};
        use crate::{PeerCertificateViolation as E, PeerKey, Profile};
        use rcgen::{CertificateParams, Issuer};
        use rustls::server::danger::ClientCertVerifier;
        let small = RawRsa(aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&der(RSA_E3)).unwrap());
        let sound = crate::test_support::key_pair(S::EcdsaP384Sha384).unwrap();
        let key = PeerKey::RsaExponentOutOfRange(2048);
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let leaf = CertificateParams::new(vec!["localhost".into()]).unwrap();
        let issued = [
            (
                ca.self_signed(&small).unwrap(),
                leaf.signed_by(&sound, &Issuer::new(ca.clone(), &small))
                    .unwrap(),
                E::IssuerKey(key),
            ),
            (
                ca.self_signed(&sound).unwrap(),
                leaf.signed_by(&small, &Issuer::new(ca.clone(), &sound))
                    .unwrap(),
                E::LeafKey(key),
            ),
        ];
        for (root, leaf, violation) in issued {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(root.der().clone()).unwrap();
            let roots = Arc::new(roots);
            for (rule, refused) in [
                (None, None),
                (Some(PeerCertificateRuleId::Unrestricted), None),
                (
                    Some(PeerCertificateRuleId::Fips1403),
                    Some(Profile::Fips1403),
                ),
                (
                    Some(PeerCertificateRuleId::Fips1402),
                    Some(Profile::Fips1402),
                ),
            ] {
                let policy = Policy {
                    peer_certificate_rule: rule,
                    ..one13(K::Secp384r1)
                };
                let server = server_cert_verifier_builder(roots.clone(), &policy)
                    .unwrap()
                    .build()
                    .unwrap();
                let client = client_cert_verifier_builder(roots.clone(), &policy)
                    .unwrap()
                    .build()
                    .unwrap();
                for result in [
                    server
                        .verify_server_cert(
                            leaf.der(),
                            &[],
                            &ServerName::try_from("localhost").unwrap(),
                            &[],
                            UnixTime::now(),
                        )
                        .map(|_| ()),
                    client
                        .verify_client_cert(leaf.der(), &[], UnixTime::now())
                        .map(|_| ()),
                ] {
                    let Some(profile) = refused else {
                        result.unwrap();
                        continue;
                    };
                    let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
                        rustls::OtherError(cause),
                    )) = result.unwrap_err()
                    else {
                        panic!("missing typed chain cause")
                    };
                    assert_eq!(
                        cause.downcast_ref::<TlsError>(),
                        Some(&TlsError::PeerCertificate { profile, violation })
                    );
                }
            }
        }
    }

    #[test]
    fn peer_certificates_forbidden_intermediate_edges() {
        use crate::{
            CertificateSignature as CS, HashAlgorithm as H, PeerCertificateViolation as V, Profile,
        };
        use rcgen::{CertificateParams, Issuer};
        use rustls::server::danger::ClientCertVerifier;
        for (algorithm, sha256, violation) in [
            (
                S::Rsa2048Sha384,
                false,
                V::IssuerKey(crate::PeerKey::Rsa(2048)),
            ),
            (
                S::Rsa3072Sha384,
                true,
                V::ChainSignature(CS::RsaPkcs1(H::Sha256)),
            ),
        ] {
            let root_key = crate::test_support::key_pair(S::EcdsaP384Sha384).unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let root = params.self_signed(&root_key).unwrap();
            let root_issuer = Issuer::new(params.clone(), &root_key);
            let intermediate_key = crate::test_support::key_pair(algorithm).unwrap();
            let intermediate = params.signed_by(&intermediate_key, &root_issuer).unwrap();
            let sha256_key = Sha256(&intermediate_key);
            let signing_key: &dyn rcgen::SigningKey = if sha256 {
                &sha256_key
            } else {
                &intermediate_key
            };
            let issuer = Issuer::new(params, signing_key);
            let leaf_key = crate::test_support::certificate_key(S::EcdsaP384Sha384).unwrap();
            let leaf = CertificateParams::new(vec!["localhost".into()])
                .unwrap()
                .signed_by(leaf_key.key_pair(), &issuer)
                .unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(root.der().clone()).unwrap();
            let roots = Arc::new(roots);
            let chain = [intermediate.der().clone()];
            for rule in [None, Some(PeerCertificateRuleId::Cnsa1)] {
                let policy = Policy {
                    peer_certificate_rule: rule,
                    ..one13(K::Secp384r1)
                };
                let server = server_cert_verifier_builder(roots.clone(), &policy)
                    .unwrap()
                    .build()
                    .unwrap();
                let client = client_cert_verifier_builder(roots.clone(), &policy)
                    .unwrap()
                    .build()
                    .unwrap();
                for result in [
                    server
                        .verify_server_cert(
                            leaf.der(),
                            &chain,
                            &ServerName::try_from("localhost").unwrap(),
                            &[],
                            UnixTime::now(),
                        )
                        .map(|_| ()),
                    client
                        .verify_client_cert(leaf.der(), &chain, UnixTime::now())
                        .map(|_| ()),
                ] {
                    if rule.is_none() {
                        result.unwrap();
                    } else {
                        let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
                            rustls::OtherError(cause),
                        )) = result.unwrap_err()
                        else {
                            panic!("missing intermediate-edge refusal")
                        };
                        assert_eq!(
                            cause.downcast_ref::<TlsError>(),
                            Some(&TlsError::PeerCertificate {
                                profile: Profile::Cnsa1,
                                violation
                            })
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn peer_certificates_selected_path_ignores_unused_alternatives() {
        use crate::{
            CertificateSignature, HashAlgorithm, PeerCertificateViolation, PeerCurve, Profile,
        };
        use rcgen::{CertificateParams, DistinguishedName, DnType, Issuer};
        use rustls::server::danger::ClientCertVerifier;
        let ca_params = |name: &str| {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.distinguished_name = DistinguishedName::new();
            params.distinguished_name.push(DnType::CommonName, name);
            params
        };
        let good_key = crate::test_support::key_pair(S::EcdsaP384Sha384).unwrap();
        let bad_key = crate::test_support::key_pair(S::EcdsaP256Sha256).unwrap();
        let good_params = ca_params("good root");
        let bad_params = ca_params("bad root");
        let good_root = good_params.self_signed(&good_key).unwrap();
        let bad_root = bad_params.self_signed(&bad_key).unwrap();
        let good_issuer = Issuer::new(good_params, &good_key);
        let bad_issuer = Issuer::new(bad_params, &bad_key);
        let intermediate_key = crate::test_support::key_pair(S::EcdsaP384Sha384).unwrap();
        let intermediate_params = ca_params("shared intermediate");
        let good = intermediate_params
            .signed_by(&intermediate_key, &good_issuer)
            .unwrap();
        let bad = intermediate_params
            .signed_by(&intermediate_key, &bad_issuer)
            .unwrap();
        let issuer = Issuer::new(intermediate_params, &intermediate_key);
        let crls: Vec<_> = [&good_issuer, &bad_issuer, &issuer]
            .into_iter()
            .map(|issuer| {
                rcgen::CertificateRevocationListParams {
                    this_update: rcgen::date_time_ymd(2020, 1, 1),
                    next_update: rcgen::date_time_ymd(2040, 1, 1),
                    crl_number: rcgen::SerialNumber::from(1),
                    issuing_distribution_point: None,
                    revoked_certs: vec![],
                    key_identifier_method: rcgen::KeyIdMethod::Sha256,
                }
                .signed_by(issuer)
                .unwrap()
                .der()
                .clone()
            })
            .collect();
        let parsed_crls: Vec<_> = crls
            .iter()
            .map(|crl| {
                webpki::CertRevocationList::from(
                    webpki::BorrowedCertRevocationList::from_der(crl.as_ref()).unwrap(),
                )
            })
            .collect();
        let crl_refs: Vec<_> = parsed_crls.iter().collect();
        let revocation = webpki::RevocationOptionsBuilder::new(&crl_refs)
            .unwrap()
            .with_expiration_policy(webpki::ExpirationPolicy::Enforce)
            .build();
        let leaf_key = crate::test_support::certificate_key(S::EcdsaP384Sha384).unwrap();
        let leaf = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(leaf_key.key_pair(), &issuer)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(good_root.der().clone()).unwrap();
        roots.add(bad_root.der().clone()).unwrap();
        let policy = Policy {
            peer_certificate_rule: Some(PeerCertificateRuleId::Cnsa1),
            ..one13(K::Secp384r1)
        };
        let roots = Arc::new(roots);
        for usage in [
            webpki::KeyUsage::server_auth(),
            webpki::KeyUsage::client_auth(),
        ] {
            for bad_first in [false, true] {
                let chain = if bad_first {
                    vec![bad.der().clone(), good.der().clone()]
                } else {
                    vec![good.der().clone(), bad.der().clone()]
                };
                let cert = webpki::EndEntityCert::try_from(leaf.der()).unwrap();
                let path = cert
                    .verify_for_usage(
                        base_provider().signature_verification_algorithms.all,
                        &roots.roots,
                        &chain,
                        UnixTime::now(),
                        usage,
                        Some(revocation),
                        None,
                    )
                    .unwrap();
                let selected: Vec<_> = path
                    .intermediate_certificates()
                    .map(|cert| cert.der())
                    .collect();
                assert_eq!(selected, vec![chain[0].clone()]);
                let selected_root = if bad_first {
                    bad_root.der()
                } else {
                    good_root.der()
                };
                assert_eq!(
                    path.anchor().subject_public_key_info,
                    webpki::anchor_from_trusted_cert(selected_root)
                        .unwrap()
                        .subject_public_key_info
                );
                for rule in [None, policy.peer_certificate_rule] {
                    let policy = Policy {
                        peer_certificate_rule: rule,
                        ..policy.clone()
                    };
                    let server = server_cert_verifier_builder(roots.clone(), &policy)
                        .unwrap()
                        .with_crls(crls.clone())
                        .enforce_revocation_expiration()
                        .build()
                        .unwrap();
                    let client = client_cert_verifier_builder(roots.clone(), &policy)
                        .unwrap()
                        .with_crls(crls.clone())
                        .enforce_revocation_expiration()
                        .build()
                        .unwrap();
                    for result in [
                        server
                            .verify_server_cert(
                                leaf.der(),
                                &chain,
                                &ServerName::try_from("localhost").unwrap(),
                                &[],
                                UnixTime::now(),
                            )
                            .map(|_| ()),
                        client
                            .verify_client_cert(leaf.der(), &chain, UnixTime::now())
                            .map(|_| ()),
                    ] {
                        if bad_first && rule.is_some() {
                            let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
                                rustls::OtherError(cause),
                            )) = result.unwrap_err()
                            else {
                                panic!("missing selected-path refusal")
                            };
                            assert_eq!(
                                cause.downcast_ref::<TlsError>(),
                                Some(&TlsError::PeerCertificate {
                                    profile: Profile::Cnsa1,
                                    violation: PeerCertificateViolation::ChainSignature(
                                        CertificateSignature::Ecdsa(
                                            PeerCurve::P256,
                                            HashAlgorithm::Sha256
                                        )
                                    )
                                })
                            );
                        } else {
                            result.unwrap();
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn peer_certificates_sha256_crls_stay_baseline_with_strict_sha384_paths() {
        use rcgen::{CertificateParams, CertificateRevocationListParams, SerialNumber};
        use rustls::server::danger::ClientCertVerifier;
        let key = crate::test_support::key_pair(S::Rsa3072Sha384).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = params.self_signed(&Sha256(&key)).unwrap();
        let issuer = rcgen::Issuer::new(params.clone(), &key);
        let sha256 = Sha256(&key);
        let crl_issuer = rcgen::Issuer::new(params, &sha256);
        let leaf_key = crate::test_support::certificate_key(S::EcdsaP384Sha384).unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.serial_number = Some(SerialNumber::from(42));
        let leaf = params.signed_by(leaf_key.key_pair(), &issuer).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.der().clone()).unwrap();
        let roots = Arc::new(roots);
        let strict = Policy {
            peer_certificate_rule: Some(PeerCertificateRuleId::Cnsa1),
            ..one13(K::Secp384r1)
        };
        for revoked in [false, true] {
            let crl = CertificateRevocationListParams {
                this_update: rcgen::date_time_ymd(2020, 1, 1),
                next_update: rcgen::date_time_ymd(2040, 1, 1),
                crl_number: SerialNumber::from(1),
                issuing_distribution_point: None,
                revoked_certs: if revoked {
                    vec![rcgen::RevokedCertParams {
                        serial_number: SerialNumber::from(42),
                        revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                        reason_code: None,
                        invalidity_date: None,
                    }]
                } else {
                    vec![]
                },
                key_identifier_method: rcgen::KeyIdMethod::Sha256,
            }
            .signed_by(&crl_issuer)
            .unwrap()
            .der()
            .clone();
            let server = server_cert_verifier_builder(roots.clone(), &strict)
                .unwrap()
                .with_crls([crl.clone()])
                .enforce_revocation_expiration()
                .build()
                .unwrap();
            let client = client_cert_verifier_builder(roots.clone(), &strict)
                .unwrap()
                .with_crls([crl])
                .enforce_revocation_expiration()
                .build()
                .unwrap();
            for result in [
                server
                    .verify_server_cert(
                        leaf.der(),
                        &[],
                        &ServerName::try_from("localhost").unwrap(),
                        &[],
                        UnixTime::now(),
                    )
                    .map(|_| ()),
                client
                    .verify_client_cert(leaf.der(), &[], UnixTime::now())
                    .map(|_| ()),
            ] {
                if revoked {
                    assert_eq!(
                        result,
                        Err(rustls::Error::InvalidCertificate(
                            rustls::CertificateError::Revoked
                        ))
                    );
                } else {
                    result.unwrap();
                }
            }
            assert!(strict_client_builder(&strict, server).is_ok());
            assert!(strict_server_builder(&strict, client).is_ok());
        }
    }

    #[test]
    fn peer_certificates_selected_path_chain_refusals() {
        use crate::{
            CertificateSignature as CS, HashAlgorithm as H, PeerCertificateViolation as E,
            PeerCurve as EC, Profile,
        };
        use rustls::server::danger::ClientCertVerifier;
        for (ca, violation) in [
            (
                S::EcdsaP256Sha256,
                E::ChainSignature(CS::Ecdsa(EC::P256, H::Sha256)),
            ),
            (S::Rsa2048Sha384, E::IssuerKey(crate::PeerKey::Rsa(2048))),
        ] {
            let pki = crate::test_support::pki(ca, S::EcdsaP384Sha384).unwrap();
            for rule in [None, Some(PeerCertificateRuleId::Cnsa1)] {
                let policy = Policy {
                    peer_certificate_rule: rule,
                    ..one13(K::Secp384r1)
                };
                let roots = Arc::new(pki.roots.clone());
                let server = server_cert_verifier_builder(roots.clone(), &policy)
                    .unwrap()
                    .build()
                    .unwrap();
                let client = client_cert_verifier_builder(roots, &policy)
                    .unwrap()
                    .build()
                    .unwrap();
                for result in [
                    server
                        .verify_server_cert(
                            &pki.chain[0],
                            &pki.chain[1..],
                            &ServerName::try_from("localhost").unwrap(),
                            &[],
                            UnixTime::now(),
                        )
                        .map(|_| ()),
                    client
                        .verify_client_cert(&pki.chain[0], &pki.chain[1..], UnixTime::now())
                        .map(|_| ()),
                ] {
                    if rule.is_none() {
                        result.unwrap();
                    } else {
                        let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
                            rustls::OtherError(cause),
                        )) = result.unwrap_err()
                        else {
                            panic!("missing typed chain cause")
                        };
                        assert_eq!(
                            cause.downcast_ref::<TlsError>(),
                            Some(&TlsError::PeerCertificate {
                                profile: Profile::Cnsa1,
                                violation
                            })
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn peer_certificates_revocation_modes_survive_owned_completion() {
        use rcgen::{CertificateParams, CertificateRevocationListParams, SerialNumber};
        use rustls::pki_types::{ServerName, UnixTime};
        use rustls::server::danger::ClientCertVerifier;
        let ca_key = crate::test_support::key_pair(S::EcdsaP384Sha384).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(params, &ca_key);
        let key = crate::test_support::certificate_key(S::EcdsaP384Sha384).unwrap();
        let mut leaf_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        leaf_params.serial_number = Some(SerialNumber::from(42));
        let leaf = leaf_params.signed_by(key.key_pair(), &issuer).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let roots = Arc::new(roots);
        let strict = Policy {
            peer_certificate_rule: Some(crate::PeerCertificateRuleId::Cnsa1),
            ..one13(K::Secp384r1)
        };
        let crl = |revoked: bool| {
            CertificateRevocationListParams {
                this_update: rcgen::date_time_ymd(2000, 1, 1),
                next_update: rcgen::date_time_ymd(2001, 1, 1),
                crl_number: SerialNumber::from(1),
                issuing_distribution_point: None,
                revoked_certs: if revoked {
                    vec![rcgen::RevokedCertParams {
                        serial_number: SerialNumber::from(42),
                        revocation_time: rcgen::date_time_ymd(2000, 1, 1),
                        reason_code: None,
                        invalidity_date: None,
                    }]
                } else {
                    vec![]
                },
                key_identifier_method: rcgen::KeyIdMethod::Sha256,
            }
            .signed_by(&issuer)
            .unwrap()
            .der()
            .clone()
        };
        let name = ServerName::try_from("localhost").unwrap();
        for revoked in [false, true] {
            for enforce_expiration in [false, true] {
                let mut server = server_cert_verifier_builder(roots.clone(), &strict)
                    .unwrap()
                    .with_crls([crl(revoked)])
                    .only_check_end_entity_revocation();
                let mut client = client_cert_verifier_builder(roots.clone(), &strict)
                    .unwrap()
                    .with_crls([crl(revoked)])
                    .only_check_end_entity_revocation();
                if enforce_expiration {
                    server = server.enforce_revocation_expiration();
                    client = client.enforce_revocation_expiration();
                }
                let server = server.build().unwrap();
                let client = client.build().unwrap();
                let results = [
                    server
                        .verify_server_cert(leaf.der(), &[], &name, &[], UnixTime::now())
                        .map(|_| ()),
                    client
                        .verify_client_cert(leaf.der(), &[], UnixTime::now())
                        .map(|_| ()),
                ];
                for result in results {
                    if enforce_expiration {
                        assert!(matches!(
                            result,
                            Err(rustls::Error::InvalidCertificate(
                                rustls::CertificateError::ExpiredRevocationListContext { .. }
                            ))
                        ));
                    } else if revoked {
                        assert!(matches!(
                            result,
                            Err(rustls::Error::InvalidCertificate(
                                rustls::CertificateError::Revoked
                            ))
                        ));
                    } else {
                        result.unwrap();
                    }
                }
                assert!(strict_client_builder(&strict, server).is_ok());
                assert!(strict_server_builder(&strict, client).is_ok());
            }
        }
        let unrelated = crate::test_support::pki(S::EcdsaP384Sha384, S::EcdsaP384Sha384).unwrap();
        let mut mixed_roots = roots.as_ref().clone();
        mixed_roots.add(unrelated.ca.clone()).unwrap();
        let mixed_roots = Arc::new(mixed_roots);
        for allow_unknown in [false, true] {
            let mut server = server_cert_verifier_builder(mixed_roots.clone(), &strict)
                .unwrap()
                .with_crls([crl(false)]);
            let mut client = client_cert_verifier_builder(mixed_roots.clone(), &strict)
                .unwrap()
                .with_crls([crl(false)]);
            if allow_unknown {
                server = server.allow_unknown_revocation_status();
                client = client.allow_unknown_revocation_status();
            }
            let server = server.build().unwrap();
            let client = client.build().unwrap();
            for result in [
                server
                    .verify_server_cert(&unrelated.chain[0], &[], &name, &[], UnixTime::now())
                    .map(|_| ()),
                client
                    .verify_client_cert(&unrelated.chain[0], &[], UnixTime::now())
                    .map(|_| ()),
            ] {
                if allow_unknown {
                    result.unwrap();
                } else {
                    assert!(matches!(
                        result,
                        Err(rustls::Error::InvalidCertificate(
                            rustls::CertificateError::UnknownRevocationStatus
                        ))
                    ));
                }
            }
        }
        for roots in [Arc::new(rustls::RootCertStore::empty()), roots] {
            let server = server_cert_verifier_builder(roots.clone(), &strict)
                .unwrap()
                .with_crls([CertificateRevocationListDer::from(vec![0xff])])
                .build();
            let client = client_cert_verifier_builder(roots.clone(), &strict)
                .unwrap()
                .with_crls([CertificateRevocationListDer::from(vec![0xff])])
                .build();
            if roots.is_empty() {
                assert!(matches!(
                    server,
                    Err(rustls::server::VerifierBuilderError::NoRootAnchors)
                ));
                assert!(matches!(
                    client,
                    Err(rustls::server::VerifierBuilderError::NoRootAnchors)
                ));
            } else {
                assert!(matches!(
                    server,
                    Err(rustls::server::VerifierBuilderError::InvalidCrl(_))
                ));
                assert!(matches!(
                    client,
                    Err(rustls::server::VerifierBuilderError::InvalidCrl(_))
                ));
            }
        }
    }

    fn peer_certificate_handshake(
        strict: &Policy,
        server_checks_client: bool,
        peer_key: S,
    ) -> Result<(), (bool, rustls::Error)> {
        peer_certificate_chain_handshake(strict, server_checks_client, S::EcdsaP384Sha384, peer_key)
    }

    fn peer_certificate_chain_handshake(
        strict: &Policy,
        server_checks_client: bool,
        peer_ca: S,
        peer_key: S,
    ) -> Result<(), (bool, rustls::Error)> {
        let server_pki = crate::test_support::pki(
            if server_checks_client {
                S::EcdsaP384Sha384
            } else {
                peer_ca
            },
            if server_checks_client {
                S::EcdsaP384Sha384
            } else {
                peer_key
            },
        )
        .unwrap();
        let client_pki = crate::test_support::pki(
            if server_checks_client {
                peer_ca
            } else {
                S::EcdsaP384Sha384
            },
            if server_checks_client {
                peer_key
            } else {
                S::EcdsaP384Sha384
            },
        )
        .unwrap();
        let off = Policy {
            peer_certificate_rule: None,
            ..one13(K::Secp384r1)
        };
        let off = Policy {
            versions: strict.versions.clone(),
            cipher_suites: C::ALL.to_vec(),
            ..off
        };
        let server_roots = Arc::new(server_pki.roots.clone());
        let client_roots = Arc::new(client_pki.roots.clone());
        let client_builder = if server_checks_client {
            client_builder(&off)
                .unwrap()
                .with_root_certificates(server_pki.roots.clone())
        } else {
            strict_client_builder(
                strict,
                server_cert_verifier_builder(server_roots, strict)
                    .unwrap()
                    .build()
                    .unwrap(),
            )
            .unwrap()
        };
        let mut client_config = client_builder
            .with_client_auth_cert(
                client_pki.chain,
                PrivateKeyDer::Pkcs8(client_pki.key.to_pkcs8_der().unwrap().to_vec().into()),
            )
            .unwrap();
        client_config.kx_selector = KEY_SHARES;
        let server_builder = if server_checks_client {
            strict_server_builder(
                strict,
                client_cert_verifier_builder(client_roots, strict)
                    .unwrap()
                    .build()
                    .unwrap(),
            )
            .unwrap()
        } else {
            server_builder(&off).unwrap().with_no_client_auth()
        };
        let server_config = server_builder
            .with_single_cert(
                server_pki.chain,
                PrivateKeyDer::Pkcs8(server_pki.key.to_pkcs8_der().unwrap().to_vec().into()),
            )
            .unwrap();
        let mut client = rustls::ClientConnection::new(
            Arc::new(client_config),
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        while client.is_handshaking() || server.is_handshaking() {
            let mut to_server = Vec::new();
            client.write_tls(&mut to_server).unwrap();
            let mut bytes = to_server.as_slice();
            while !bytes.is_empty() {
                assert_ne!(server.read_tls(&mut bytes).unwrap(), 0);
                server.process_new_packets().map_err(|e| (true, e))?;
            }
            let mut to_client = Vec::new();
            server.write_tls(&mut to_client).unwrap();
            let mut bytes = to_client.as_slice();
            while !bytes.is_empty() {
                assert_ne!(client.read_tls(&mut bytes).unwrap(), 0);
                client.process_new_packets().map_err(|e| (false, e))?;
            }
            assert!(
                !(to_server.is_empty() && to_client.is_empty()),
                "handshake stalled"
            );
        }
        Ok(())
    }

    #[test]
    fn peer_certificates_strict_completion_enforces_chain_in_both_directions() {
        use crate::{
            CertificateSignature as CS, HashAlgorithm as H, PeerCertificateViolation as E,
            PeerCurve as EC, Profile,
        };
        for version in [V::Tls12, V::Tls13] {
            let strict = Policy {
                peer_certificate_rule: Some(PeerCertificateRuleId::Cnsa1),
                versions: vec![version],
                cipher_suites: C::ALL.to_vec(),
                ..one13(K::Secp384r1)
            };
            for direction in [false, true] {
                for (ca, violation) in [
                    (
                        S::EcdsaP256Sha256,
                        E::ChainSignature(CS::Ecdsa(EC::P256, H::Sha256)),
                    ),
                    (S::Rsa2048Sha384, E::IssuerKey(crate::PeerKey::Rsa(2048))),
                ] {
                    let (detector, error) = peer_certificate_chain_handshake(
                        &strict,
                        direction,
                        ca,
                        S::EcdsaP384Sha384,
                    )
                    .unwrap_err();
                    assert_eq!(detector, direction);
                    let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
                        rustls::OtherError(cause),
                    )) = error
                    else {
                        panic!("missing typed path error")
                    };
                    assert_eq!(
                        cause.downcast_ref::<TlsError>(),
                        Some(&TlsError::PeerCertificate {
                            profile: Profile::Cnsa1,
                            violation
                        })
                    );
                }
            }
        }
    }

    #[test]
    fn peer_certificates_strict_completion_enforces_both_handshake_directions() {
        for version in [V::Tls12, V::Tls13] {
            for server_checks_client in [false, true] {
                for key in [S::EcdsaP384Sha384, S::Rsa2048Sha384] {
                    let mut options = crate::Options::default();
                    options.peer_certificates_match_profile = true;
                    let mut resolved = crate::resolve(crate::Profile::Cnsa1, options).unwrap().tls;
                    resolved.versions = vec![version];
                    let result = peer_certificate_handshake(&resolved, server_checks_client, key);
                    if key == S::EcdsaP384Sha384 {
                        result.unwrap();
                    } else {
                        let (detected_at_server, error) = result.unwrap_err();
                        assert_eq!(detected_at_server, server_checks_client);
                        let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
                            rustls::OtherError(cause),
                        )) = error
                        else {
                            panic!("missing typed handshake cause");
                        };
                        assert_eq!(
                            cause.downcast_ref::<TlsError>(),
                            Some(&TlsError::PeerCertificate {
                                profile: crate::Profile::Cnsa1,
                                violation: crate::PeerCertificateViolation::LeafKey(
                                    crate::PeerKey::Rsa(2048)
                                ),
                            })
                        );
                    }
                }
            }
        }
    }

    #[test]
    #[expect(clippy::disallowed_methods)]
    fn peer_certificates_owned_verifiers_bind_rules_and_scheme_sets() {
        use crate::{PeerCertificateRuleId as R, PeerVerifierIdentity as I};
        let pki = crate::test_support::pki(S::EcdsaP384Sha384, S::EcdsaP384Sha384).unwrap();
        let roots = Arc::new(pki.roots);
        let mut strict = one13(K::Secp384r1);
        strict.peer_certificate_rule = Some(R::Cnsa1);
        let identity = |p: &Policy| I::Owned {
            rule: p.peer_certificate_rule,
            handshake_schemes: scheme_set(&p.signature_schemes).unwrap().bits,
        };
        let refuse = |completion: &Policy, built: &Policy| {
            let expected = Some(CryptoError::Tls(TlsError::IncompatiblePeerVerifier {
                expected: identity(completion),
                actual: identity(built),
            }));
            let server = server_cert_verifier_builder(roots.clone(), built)
                .unwrap()
                .build()
                .unwrap();
            let client = client_cert_verifier_builder(roots.clone(), built)
                .unwrap()
                .build()
                .unwrap();
            assert_eq!(strict_client_builder(completion, server).err(), expected);
            assert_eq!(strict_server_builder(completion, client).err(), expected);
        };
        let off = Policy {
            peer_certificate_rule: None,
            ..strict.clone()
        };
        let other = Policy {
            peer_certificate_rule: Some(R::Preferred),
            ..strict.clone()
        };
        let narrow = Policy {
            signature_schemes: vec![T::RsaPssSha384],
            ..strict.clone()
        };
        refuse(&strict, &off);
        refuse(&strict, &other);
        refuse(&strict, &narrow);
        refuse(&narrow, &strict);
        refuse(&off, &off);
        let resolved_off = crate::resolve(crate::Profile::Cnsa1, crate::Options::default())
            .unwrap()
            .tls;
        refuse(&resolved_off, &resolved_off);
        assert!(client_builder(&off).is_ok());
        assert!(server_builder(&off).is_ok());
        assert!(client_builder(&resolved_off).is_ok());
        assert!(server_builder(&resolved_off).is_ok());
        refuse(&off, &strict);
        let mut permuted = strict.clone();
        permuted.signature_schemes.reverse();
        let server = server_cert_verifier_builder(roots.clone(), &permuted)
            .unwrap()
            .build()
            .unwrap();
        let client = client_cert_verifier_builder(roots.clone(), &permuted)
            .unwrap()
            .build()
            .unwrap();
        assert!(strict_client_builder(&strict, server).is_ok());
        assert!(strict_server_builder(&strict, client).is_ok());
        let opaque_server = rustls::client::WebPkiServerVerifier::builder_with_provider(
            roots.clone(),
            Arc::new(crypto_provider(&off).unwrap()),
        )
        .build()
        .unwrap();
        let opaque_client = rustls::server::WebPkiClientVerifier::builder_with_provider(
            roots,
            Arc::new(crypto_provider(&off).unwrap()),
        )
        .build()
        .unwrap();
        let expected = Some(CryptoError::Tls(TlsError::IncompatiblePeerVerifier {
            expected: identity(&strict),
            actual: I::Opaque,
        }));
        assert_eq!(
            strict_client_builder(&strict, opaque_server).err(),
            expected
        );
        assert_eq!(
            strict_server_builder(&strict, opaque_client).err(),
            expected
        );
    }

    #[test]
    fn peer_certificates_owned_adapters_preserve_baseline_and_typed_leaf_causes() {
        use crate::{
            PeerCertificateRuleId as R, PeerCertificateViolation as E, PeerCurve, PeerKey,
        };
        use rustls::pki_types::{ServerName, UnixTime};
        use rustls::server::danger::ClientCertVerifier;
        let now = UnixTime::now();
        for (key, expected_key) in [
            (S::EcdsaP256Sha256, Some(PeerKey::Ec(PeerCurve::P256))),
            (S::Rsa2048Sha384, Some(PeerKey::Rsa(2048))),
            (S::EcdsaP384Sha384, None),
        ] {
            let pki = crate::test_support::pki(S::EcdsaP384Sha384, key).unwrap();
            let roots = Arc::new(pki.roots.clone());
            let strict = Policy {
                peer_certificate_rule: Some(R::Cnsa1),
                ..one13(K::Secp384r1)
            };
            let server = server_cert_verifier_builder(roots.clone(), &strict)
                .unwrap()
                .build()
                .unwrap();
            let client = client_cert_verifier_builder(roots.clone(), &strict)
                .unwrap()
                .build()
                .unwrap();
            let name = ServerName::try_from("localhost").unwrap();
            let server_result =
                server.verify_server_cert(&pki.chain[0], &pki.chain[1..], &name, &[], now);
            let client_result = client.verify_client_cert(&pki.chain[0], &pki.chain[1..], now);
            let cause = |error| {
                let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
                    rustls::OtherError(cause),
                )) = error
                else {
                    panic!("missing typed certificate cause");
                };
                *cause.downcast_ref::<TlsError>().unwrap()
            };
            if let Some(key) = expected_key {
                let expected = TlsError::PeerCertificate {
                    profile: crate::Profile::Cnsa1,
                    violation: E::LeafKey(key),
                };
                assert_eq!(cause(server_result.unwrap_err()), expected);
                assert_eq!(cause(client_result.unwrap_err()), expected);
            } else {
                assert!(server_result.is_ok());
                assert!(client_result.is_ok());
            }
            let off = Policy {
                peer_certificate_rule: None,
                ..strict.clone()
            };
            let baseline = server_cert_verifier_builder(roots.clone(), &off)
                .unwrap()
                .build()
                .unwrap();
            assert!(
                baseline
                    .verify_server_cert(&pki.chain[0], &pki.chain[1..], &name, &[], now)
                    .is_ok()
            );
            use rustls::internal::msgs::codec::{Codec, Reader};
            let invalid_signature =
                rustls::DigitallySignedStruct::read(&mut Reader::init(&[0x05, 0x03, 0, 1, 0]))
                    .unwrap();
            for result in [
                server.verify_tls12_signature(b"message", &pki.chain[0], &invalid_signature),
                server.verify_tls13_signature(b"message", &pki.chain[0], &invalid_signature),
                client.verify_tls12_signature(b"message", &pki.chain[0], &invalid_signature),
                client.verify_tls13_signature(b"message", &pki.chain[0], &invalid_signature),
            ] {
                assert!(result.is_err());
            }
            assert!(!server.requires_raw_public_keys());
            assert!(!client.requires_raw_public_keys());
            assert!(server.root_hint_subjects().is_none());
            assert_eq!(
                client
                    .root_hint_subjects()
                    .iter()
                    .map(|x| x.as_ref())
                    .collect::<Vec<_>>(),
                roots
                    .subjects()
                    .iter()
                    .map(|x| x.as_ref())
                    .collect::<Vec<_>>()
            );
            assert!(client.offer_client_auth());
            assert!(client.client_auth_mandatory());
            let optional = client_cert_verifier_builder(roots.clone(), &strict)
                .unwrap()
                .clear_root_hint_subjects()
                .allow_unauthenticated()
                .build()
                .unwrap();
            assert!(optional.offer_client_auth());
            assert!(!optional.client_auth_mandatory());
            assert!(optional.root_hint_subjects().is_empty());
            let hint = rustls::DistinguishedName::from(vec![0x30, 0]);
            let advertised = client_cert_verifier_builder(roots.clone(), &strict)
                .unwrap()
                .clear_root_hint_subjects()
                .add_root_hint_subjects([hint.clone()])
                .build()
                .unwrap();
            assert_eq!(
                advertised
                    .root_hint_subjects()
                    .iter()
                    .map(|x| x.as_ref())
                    .collect::<Vec<_>>(),
                vec![hint.as_ref()]
            );
            assert!(strict_server_builder(&strict, optional).is_ok());

            let wrong_name = ServerName::try_from("elsewhere.invalid").unwrap();
            assert!(matches!(
                server.verify_server_cert(&pki.chain[0], &pki.chain[1..], &wrong_name, &[], now),
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForNameContext { .. }
                ))
            ));
        }
    }

    #[test]
    fn a_hybrid_offer_completes_on_its_classical_component() {
        let client = policy(
            &[V::Tls13],
            &[C::Tls13Aes256GcmSha384],
            &[K::Secp384r1MlKem1024, K::Secp384r1],
            T::ALL,
        );
        let n = handshake(&client, &one13(K::Secp384r1), S::EcdsaP384Sha384).unwrap();
        assert_eq!(n.kx.iana(), 0x0018);
        assert_eq!(n.kind, rustls::HandshakeKind::Full);
    }

    #[test]
    fn a_retry_into_secp384r1mlkem1024_completes() {
        let client = policy(
            &[V::Tls13],
            &[C::Tls13Aes256GcmSha384],
            &[K::Secp384r1, K::Secp384r1MlKem1024],
            T::ALL,
        );
        let n = handshake(&client, &one13(K::Secp384r1MlKem1024), S::EcdsaP384Sha384).unwrap();
        assert_eq!(n.kx.iana(), 0x11ED);
        assert_eq!(n.kind, rustls::HandshakeKind::FullWithHelloRetryRequest);
    }

    #[test]
    fn the_key_share_selector_sends_the_first_group_and_its_hybrid_component() {
        use rustls::client::KeyShareSelection as Sel;
        let groups = |ks: &[K]| {
            ks.iter()
                .map(|k| rustls_group(*k).unwrap())
                .collect::<Vec<_>>()
        };
        let sel = |i: &[usize]| i.iter().fold(Sel::new(), |s, i| s.with(*i));
        for (hint, ks, want) in [
            (
                None,
                &[K::Secp384r1MlKem1024, K::MlKem1024, K::Secp384r1][..],
                &[0, 2][..],
            ),
            (None, &[K::Secp384r1MlKem1024, K::MlKem1024], &[0]),
            (None, &[K::X25519MlKem768, K::Secp256r1, K::X25519], &[0, 2]),
            (
                None,
                &[K::Secp256r1MlKem768, K::X25519, K::Secp256r1],
                &[0, 2],
            ),
            (
                None,
                &[K::MlKem1024, K::Secp384r1MlKem1024, K::Secp384r1],
                &[0],
            ),
            (None, &[K::Secp256r1, K::Secp384r1], &[0]),
            (Some(2), &[K::MlKem1024, K::Secp384r1, K::Secp256r1], &[2]),
            (Some(1), &[K::Secp384r1, K::Secp384r1MlKem1024], &[1, 0]),
            (None, &[], &[0]),
        ] {
            assert_eq!(
                KEY_SHARES.select_key_shares(hint, &groups(ks)),
                sel(want),
                "{hint:?} {ks:?}"
            );
        }
    }

    #[test]
    fn assert_key_shares_refuses_any_other_selector() {
        #[derive(Debug)]
        struct ZeroSized;
        #[derive(Debug)]
        struct SameSize(#[expect(dead_code)] u8);
        impl rustls::client::KeyShareSelector for ZeroSized {
            fn select_key_shares(
                &self,
                _: Option<usize>,
                _: &[&'static dyn rustls::crypto::SupportedKxGroup],
            ) -> rustls::client::KeyShareSelection {
                rustls::client::KeyShareSelection::new().with(0)
            }
        }
        impl rustls::client::KeyShareSelector for SameSize {
            fn select_key_shares(
                &self,
                _: Option<usize>,
                _: &[&'static dyn rustls::crypto::SupportedKxGroup],
            ) -> rustls::client::KeyShareSelection {
                rustls::client::KeyShareSelection::new().with(0)
            }
        }
        static SAME_SIZE: SameSize = SameSize(0);
        assert_eq!(std::mem::size_of::<ZeroSized>(), 0);
        assert_eq!(
            std::mem::size_of::<SameSize>(),
            std::mem::size_of::<KeyShares>()
        );
        let mut cfg = client_builder(&one13(K::Secp384r1))
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let refused = Err(CryptoError::KeyShareSelector);
        assert_eq!(assert_key_shares(&cfg), refused);
        cfg.kx_selector = &rustls::client::PostQuantumAndClassical;
        assert_eq!(assert_key_shares(&cfg), refused);
        cfg.kx_selector = &ZeroSized;
        assert_eq!(assert_key_shares(&cfg), refused);
        cfg.kx_selector = &SAME_SIZE;
        assert_eq!(assert_key_shares(&cfg), refused);
        cfg.kx_selector = KEY_SHARES;
        assert_eq!(assert_key_shares(&cfg), Ok(()));
        assert_eq!(format!("{KEY_SHARES:?}"), "KeyShares");
    }

    #[test]
    fn a_server_takes_the_group_rustls_ranks_highest_over_both_sides_order() {
        let p = policy(
            &[V::Tls13],
            &[C::Tls13Aes256GcmSha384],
            &[K::Secp256r1, K::Secp384r1],
            T::ALL,
        );
        let n = handshake(&p, &p, S::EcdsaP384Sha384).unwrap();
        assert_eq!(n.kx, K::Secp384r1);
        assert_eq!(n.kind, rustls::HandshakeKind::FullWithHelloRetryRequest);
    }

    #[test]
    fn every_mapping_carries_its_registry_codepoint() {
        for &c in C::ALL {
            assert_eq!(
                cp(rustls_suite(c).unwrap().suite().to_array()),
                c.iana(),
                "{c:?}"
            );
        }
        for &k in K::ALL {
            assert_eq!(
                cp(rustls_group(k).unwrap().name().to_array()),
                k.iana(),
                "{k:?}"
            );
        }
        for &t in T::ALL {
            assert_eq!(cp(rustls_scheme(t).unwrap().to_array()), t.iana(), "{t:?}");
        }
        for &v in V::ALL {
            assert_eq!(
                cp(rustls_version(v).unwrap().version.to_array()),
                v.iana(),
                "{v:?}"
            );
        }
    }

    #[test]
    fn a_scheme_missing_from_the_base_mapping_is_refused() {
        let base = base_provider().signature_verification_algorithms.mapping;
        let names = |m: &[SchemeMapping]| m.iter().map(|(s, _)| *s).collect::<Vec<_>>();
        assert_eq!(
            names(&select_schemes(base, &[T::Ed25519, T::EcdsaNistp384Sha384]).unwrap()),
            [
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384
            ]
        );
        let without: Vec<SchemeMapping> = base
            .iter()
            .filter(|(s, _)| *s != rustls::SignatureScheme::ED25519)
            .copied()
            .collect();
        assert_eq!(
            select_schemes(&without, &[T::EcdsaNistp384Sha384, T::Ed25519]).err(),
            Some(CryptoError::Unavailable(Algorithm::Scheme(T::Ed25519)))
        );
    }

    #[test]
    fn every_builder_route_refuses_a_key_with_a_byte_after_it() {
        let key = crate::test_support::key_pair(S::EcdsaP384Sha384).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let p = one13(K::Secp384r1);
        let good = key.to_pkcs8_der().unwrap().to_vec();
        let refused = Err(rustls::Error::General(
            "failed to parse private key as RSA, ECDSA, or EdDSA".into(),
        ));
        for (der, want) in [(good.clone(), Ok(())), ([good, vec![0]].concat(), refused)] {
            let der = || rustls::pki_types::PrivateKeyDer::Pkcs8(der.clone().into());
            let server = server_builder(&p)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], der());
            assert_eq!(server.map(|_| ()), want);
            let client = client_builder(&p)
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_client_auth_cert(vec![cert.der().clone()], der());
            assert_eq!(client.map(|_| ()), want);
            assert_eq!(
                load_private_key(&p, der()).map(|_| ()),
                want.clone()
                    .map_err(|_| CryptoError::Tls(TlsError::PrivateKey))
            );
        }
    }

    #[test]
    fn a_server_config_with_x25519_is_not_fips() {
        let key = crate::test_support::key_pair(S::EcdsaP384Sha384).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.to_pkcs8_der().unwrap().to_vec().into());
        let fips = server_builder(&approved13(K::Secp384r1))
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], der.clone_key())
            .unwrap();
        assert_eq!(crate::fips::assert_fips_server_config(&fips), Ok(()));
        let x = server_builder(&approved13(K::X25519))
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], der)
            .unwrap();
        assert_eq!(
            crate::fips::assert_fips_server_config(&x),
            Err(CryptoError::NotFips)
        );
    }

    #[test]
    fn verifiers_carry_the_policys_schemes_in_the_canonical_order() {
        let key = crate::test_support::key_pair(S::EcdsaP384Sha384).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(params.self_signed(&key).unwrap().der().clone())
            .unwrap();
        let roots = Arc::new(roots);
        let p = policy(
            &[V::Tls13],
            &[C::Tls13Aes256GcmSha384],
            &[K::Secp384r1],
            &[T::Ed25519, T::EcdsaNistp384Sha384],
        );
        let want = [T::EcdsaNistp384Sha384.iana(), T::Ed25519.iana()];
        let server_v = server_cert_verifier_builder(roots.clone(), &p)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            server_v
                .supported_verify_schemes()
                .iter()
                .map(|s| cp(s.to_array()))
                .collect::<Vec<_>>(),
            want
        );
        let client_v = client_cert_verifier_builder(roots, &p)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            client_v
                .supported_verify_schemes()
                .iter()
                .map(|s| cp(s.to_array()))
                .collect::<Vec<_>>(),
            want
        );
    }

    #[test]
    fn an_empty_family_is_refused() {
        let p = one13(K::Secp384r1);
        for (fam, q) in [
            (
                Family::Version,
                Policy {
                    versions: vec![],
                    ..p.clone()
                },
            ),
            (
                Family::CipherSuite,
                Policy {
                    cipher_suites: vec![],
                    ..p.clone()
                },
            ),
            (
                Family::KxGroup,
                Policy {
                    kx_groups: vec![],
                    ..p.clone()
                },
            ),
            (
                Family::SignatureScheme,
                Policy {
                    signature_schemes: vec![],
                    ..p.clone()
                },
            ),
        ] {
            assert_eq!(
                crypto_provider(&q).err(),
                Some(CryptoError::PolicyEmpty(fam))
            );
        }
    }

    #[test]
    fn a_suite_without_its_version_is_refused() {
        let q = policy(
            &[V::Tls13],
            &[C::Tls12EcdheRsaAes256GcmSha384],
            &[K::Secp384r1],
            &[T::RsaPssSha384],
        );
        assert_eq!(
            crypto_provider(&q).err(),
            Some(CryptoError::PolicyEmpty(Family::CipherSuite))
        );
    }

    #[test]
    fn the_provider_carries_exactly_the_policy_in_order() {
        let q = policy(
            &[V::Tls13],
            &[C::Tls13Aes256GcmSha384, C::Tls13Aes128GcmSha256],
            &[K::MlKem1024, K::Secp384r1],
            &[T::EcdsaNistp384Sha384, T::Ed25519],
        );
        let p = crypto_provider(&q).unwrap();
        assert_eq!(
            p.cipher_suites
                .iter()
                .map(|s| s.suite())
                .collect::<Vec<_>>(),
            [
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
            ]
        );
        assert_eq!(
            p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>(),
            [rustls::NamedGroup::MLKEM1024, rustls::NamedGroup::secp384r1]
        );
        assert_eq!(
            p.signature_verification_algorithms
                .mapping
                .iter()
                .map(|(s, _)| *s)
                .collect::<Vec<_>>(),
            [
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::ED25519
            ]
        );
        assert_eq!(assert_provider_matches(&p, &q), Ok(()));
    }

    #[test]
    fn a_policy_listing_ed25519_is_fips_except_where_the_module_refuses_it() {
        let mut with = approved13(K::Secp384r1);
        with.signature_schemes.push(T::Ed25519);
        let config = |p: &Policy| {
            client_builder(p)
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth()
        };
        let refused = crate::MODULE == STATIC_3X;
        let c = config(&with);
        assert_eq!((c.fips(), c.require_ems), (!refused, !refused));
        let c = config(&approved13(K::Secp384r1));
        assert_eq!((c.fips(), c.require_ems), (true, true));
    }

    #[test]
    fn every_provider_verifies_chains_without_ed25519_only_where_the_module_refuses_it() {
        use rustls::pki_types::alg_id;
        let mut policies: Vec<Policy> = crate::Profile::ALL
            .iter()
            .filter_map(|p| crate::resolve(*p, crate::Options::default()).ok())
            .map(|r| r.tls)
            .collect();
        policies.push(one13(K::Secp384r1));
        assert!(policies.len() > 1);
        for p in &policies {
            let all = crypto_provider(p)
                .unwrap()
                .signature_verification_algorithms
                .all;
            let has = |pk| all.iter().any(|a| a.public_key_alg_id() == pk);
            assert_eq!(has(alg_id::ED25519), crate::MODULE != STATIC_3X, "{p:?}");
            for pk in [
                alg_id::RSA_ENCRYPTION,
                alg_id::ECDSA_P256,
                alg_id::ECDSA_P384,
                alg_id::ECDSA_P521,
            ] {
                assert!(has(pk), "{p:?} {pk:?}");
            }
        }
    }

    #[test]
    fn an_ed25519_signed_chain_is_refused_where_the_module_refuses_it() {
        use rustls::pki_types::alg_id;
        let q = approved13(K::Secp384r1);
        let opposite = || {
            crate::test_support::peer_certificate_pki(S::EcdsaP384Sha384, None, S::EcdsaP384Sha384)
                .unwrap()
        };
        for server_checks_client in [false, true] {
            let pki =
                crate::test_support::peer_certificate_pki(S::Ed25519, None, S::EcdsaP384Sha384)
                    .unwrap()
                    .with_opposite(opposite());
            let (client, server) =
                crate::test_support::peer_certificate_configs(&q, server_checks_client, &pki)
                    .unwrap();
            let result = crate::test_support::drive_typed(client, server);
            if crate::MODULE == STATIC_3X {
                let Err((
                    detector,
                    rustls::Error::InvalidCertificate(
                        rustls::CertificateError::UnsupportedSignatureAlgorithmContext {
                            signature_algorithm_id,
                            ..
                        },
                    ),
                )) = result
                else {
                    panic!("{server_checks_client}: {result:?}");
                };
                assert_eq!(detector, server_checks_client);
                assert_eq!(signature_algorithm_id, alg_id::ED25519.as_ref());
            } else {
                assert_eq!(result.map_err(|(_, e)| e), Ok(()), "{server_checks_client}");
            }
        }
    }

    #[test]
    fn drift_in_the_chain_list_is_refused() {
        let q = approved13(K::Secp384r1);
        let p = crypto_provider(&q).unwrap();
        assert_eq!(assert_provider_matches(&p, &q), Ok(()));
        let all = p.signature_verification_algorithms.all;
        let shorter: &'static [_] = Box::leak(all[..all.len() - 1].to_vec().into_boxed_slice());
        let mut reversed = all.to_vec();
        reversed.reverse();
        let reversed: &'static [_] = Box::leak(reversed.into_boxed_slice());
        #[derive(Debug)]
        struct Impostor(&'static dyn rustls::pki_types::SignatureVerificationAlgorithm);
        impl rustls::pki_types::SignatureVerificationAlgorithm for Impostor {
            fn public_key_alg_id(&self) -> rustls::pki_types::AlgorithmIdentifier {
                self.0.public_key_alg_id()
            }
            fn signature_alg_id(&self) -> rustls::pki_types::AlgorithmIdentifier {
                self.0.signature_alg_id()
            }
            fn verify_signature(
                &self,
                _: &[u8],
                _: &[u8],
                _: &[u8],
            ) -> Result<(), rustls::pki_types::InvalidSignature> {
                Ok(())
            }
        }
        let mut impostor = all.to_vec();
        impostor[0] = Box::leak(Box::new(Impostor(all[0])));
        let impostor: &'static [_] = Box::leak(impostor.into_boxed_slice());
        for changed in [shorter, reversed, impostor] {
            let other = CryptoProvider {
                signature_verification_algorithms: WebPkiSupportedAlgorithms {
                    all: changed,
                    mapping: p.signature_verification_algorithms.mapping,
                },
                ..crypto_provider(&q).unwrap()
            };
            assert_eq!(
                assert_provider_matches(&other, &q),
                Err(CryptoError::PolicyDrift)
            );
        }
    }

    #[test]
    fn a_substitute_with_the_same_names_is_refused_in_every_family() {
        use rustls::crypto::{ActiveKeyExchange, SupportedKxGroup};
        use rustls::pki_types::{
            AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm,
        };
        #[derive(Debug)]
        struct Impostor(&'static dyn SignatureVerificationAlgorithm);
        impl SignatureVerificationAlgorithm for Impostor {
            fn public_key_alg_id(&self) -> AlgorithmIdentifier {
                self.0.public_key_alg_id()
            }
            fn signature_alg_id(&self) -> AlgorithmIdentifier {
                self.0.signature_alg_id()
            }
            fn verify_signature(
                &self,
                _: &[u8],
                _: &[u8],
                _: &[u8],
            ) -> Result<(), InvalidSignature> {
                Ok(())
            }
        }
        #[derive(Debug)]
        struct Random;
        impl rustls::crypto::SecureRandom for Random {
            fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
                buf.fill(0);
                Ok(())
            }
        }
        #[derive(Debug)]
        struct Group(&'static dyn SupportedKxGroup);
        impl SupportedKxGroup for Group {
            #[expect(clippy::disallowed_methods)]
            fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
                self.0.start()
            }
            fn name(&self) -> rustls::NamedGroup {
                self.0.name()
            }
        }
        let q = approved13(K::Secp384r1);
        let p = crypto_provider(&q).unwrap();
        assert_eq!(assert_provider_matches(&p, &q), Ok(()));
        let v = p.signature_verification_algorithms;
        let mut mapping = v.mapping.to_vec();
        let (scheme, verifiers) = mapping[0];
        let mut swapped = verifiers.to_vec();
        swapped[0] = Box::leak(Box::new(Impostor(verifiers[0])));
        mapping[0] = (scheme, Box::leak(swapped.into_boxed_slice()));
        let mapping: &'static [_] = Box::leak(mapping.into_boxed_slice());
        let rustls::SupportedCipherSuite::Tls13(t) = p.cipher_suites[0] else {
            panic!("{:?}", p.cipher_suites[0]);
        };
        let suite: &'static rustls::Tls13CipherSuite =
            Box::leak(Box::new(rustls::Tls13CipherSuite {
                common: rustls::crypto::CipherSuiteCommon {
                    suite: t.common.suite,
                    hash_provider: t.common.hash_provider,
                    confidentiality_limit: t.common.confidentiality_limit,
                },
                hkdf_provider: t.hkdf_provider,
                aead_alg: t.aead_alg,
                quic: t.quic,
            }));
        let group: &'static dyn SupportedKxGroup = Box::leak(Box::new(Group(p.kx_groups[0])));
        for other in [
            CryptoProvider {
                signature_verification_algorithms: WebPkiSupportedAlgorithms {
                    all: v.all,
                    mapping,
                },
                ..crypto_provider(&q).unwrap()
            },
            CryptoProvider {
                cipher_suites: vec![rustls::SupportedCipherSuite::Tls13(suite)],
                ..crypto_provider(&q).unwrap()
            },
            CryptoProvider {
                kx_groups: vec![group],
                ..crypto_provider(&q).unwrap()
            },
            CryptoProvider {
                secure_random: &Random,
                ..crypto_provider(&q).unwrap()
            },
        ] {
            assert_eq!(
                assert_provider_matches(&other, &q),
                Err(CryptoError::PolicyDrift)
            );
        }
    }

    #[test]
    fn a_tls_1_2_provider_matches_itself_and_not_a_substitute_suite() {
        let q = policy(
            &[V::Tls12],
            &[C::Tls12EcdheEcdsaAes256GcmSha384],
            &[K::Secp384r1],
            &[T::EcdsaNistp384Sha384],
        );
        let p = crypto_provider(&q).unwrap();
        assert_eq!(assert_provider_matches(&p, &q), Ok(()));
        let rustls::SupportedCipherSuite::Tls12(t) = p.cipher_suites[0] else {
            panic!("{:?}", p.cipher_suites[0]);
        };
        let suite: &'static rustls::Tls12CipherSuite =
            Box::leak(Box::new(rustls::Tls12CipherSuite {
                common: rustls::crypto::CipherSuiteCommon {
                    suite: t.common.suite,
                    hash_provider: t.common.hash_provider,
                    confidentiality_limit: t.common.confidentiality_limit,
                },
                prf_provider: t.prf_provider,
                kx: t.kx,
                sign: t.sign,
                aead_alg: t.aead_alg,
            }));
        let other = CryptoProvider {
            cipher_suites: vec![rustls::SupportedCipherSuite::Tls12(suite)],
            ..crypto_provider(&q).unwrap()
        };
        assert_eq!(
            assert_provider_matches(&other, &q),
            Err(CryptoError::PolicyDrift)
        );
    }

    #[test]
    fn drift_in_any_one_family_is_refused() {
        let q = policy(
            &[V::Tls13],
            &[C::Tls13Aes256GcmSha384],
            &[K::Secp384r1],
            &[T::EcdsaNistp384Sha384],
        );
        let p = crypto_provider(&q).unwrap();
        for other in [
            Policy {
                cipher_suites: vec![C::Tls13Aes128GcmSha256],
                ..q.clone()
            },
            Policy {
                kx_groups: vec![K::Secp256r1],
                ..q.clone()
            },
            Policy {
                signature_schemes: vec![T::Ed25519],
                ..q.clone()
            },
        ] {
            assert_eq!(
                assert_provider_matches(&p, &other),
                Err(CryptoError::PolicyDrift),
                "{other:?}"
            );
        }
    }

    #[test]
    fn an_approved_only_policy_is_fips_and_x25519_or_chacha_is_not() {
        let fips = approved13(K::Secp384r1);
        assert!(crypto_provider(&fips).unwrap().fips());
        assert!(!crypto_provider(&approved13(K::X25519)).unwrap().fips());
        let c = Policy {
            cipher_suites: vec![C::Tls13Chacha20Poly1305Sha256],
            ..fips
        };
        assert!(!crypto_provider(&c).unwrap().fips());
    }

    #[test]
    fn a_policy_with_x25519_is_not_fips() {
        let cfg = client_builder(&approved13(K::X25519))
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        assert_eq!(
            crate::fips::assert_fips_client_config(&cfg),
            Err(CryptoError::NotFips)
        );
    }

    #[test]
    fn tls12_fips_config_requires_ems() {
        let p = policy(
            &[V::Tls12],
            &[C::Tls12EcdheEcdsaAes256GcmSha384],
            &[K::Secp384r1],
            &[T::EcdsaNistp384Sha384],
        );
        let cfg = client_builder(&p)
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        assert!(cfg.require_ems);
        assert_eq!(crate::fips::assert_fips_client_config(&cfg), Ok(()));
    }

    #[test]
    fn each_group_is_the_one_negotiated() {
        for &k in K::ALL {
            let n = handshake(&one13(k), &one13(k), S::EcdsaP384Sha384)
                .unwrap_or_else(|e| panic!("{k:?}: {e}"));
            assert_eq!(
                n,
                Negotiated {
                    version: V::Tls13,
                    suite: C::Tls13Aes256GcmSha384,
                    kx: k,
                    scheme: T::EcdsaNistp384Sha384,
                    kind: rustls::HandshakeKind::Full,
                }
            );
        }
    }

    #[test]
    fn each_suite_is_the_one_negotiated() {
        for &s in C::ALL {
            let key = match s {
                C::Tls12EcdheRsaAes256GcmSha384
                | C::Tls12EcdheRsaAes128GcmSha256
                | C::Tls12EcdheRsaChacha20Poly1305Sha256 => S::Rsa2048Sha384,
                C::Tls13Aes256GcmSha384
                | C::Tls13Aes128GcmSha256
                | C::Tls13Chacha20Poly1305Sha256
                | C::Tls12EcdheEcdsaAes256GcmSha384
                | C::Tls12EcdheEcdsaAes128GcmSha256
                | C::Tls12EcdheEcdsaChacha20Poly1305Sha256 => S::EcdsaP384Sha384,
                _ => panic!("{s:?}: no key for this suite"),
            };
            let p = policy(&[s.version()], &[s], &[K::Secp384r1], T::ALL);
            let n = handshake(&p, &p, key).unwrap_or_else(|e| panic!("{s:?}: {e}"));
            let scheme = match key {
                S::Rsa2048Sha384 | S::Rsa3072Sha384 | S::Rsa4096Sha384 => T::RsaPssSha512,
                S::MlDsa87
                | S::EcdsaP256Sha256
                | S::EcdsaP384Sha384
                | S::EcdsaP521Sha384
                | S::EcdsaP521Sha512
                | S::Ed25519 => key.tls_scheme().unwrap(),
                _ => panic!("{key}: no expected scheme"),
            };
            assert_eq!(
                n,
                Negotiated {
                    version: s.version(),
                    suite: s,
                    kx: K::Secp384r1,
                    scheme,
                    kind: rustls::HandshakeKind::Full,
                },
                "{s:?}"
            );
        }
    }

    #[test]
    fn every_key_algorithm_authenticates_a_tls13_server() {
        for &a in S::ALL {
            if a.tls_scheme().is_none() {
                assert_eq!(
                    handshake(&one13(K::Secp384r1), &one13(K::Secp384r1), a).err(),
                    Some(
                        CryptoError::KeyNotInProfile {
                            profile: crate::Profile::Unrestricted,
                            algorithm: a
                        }
                        .to_string()
                    )
                );
                continue;
            }
            if !crate::capability(crate::MODULE, Algorithm::Signature(a)).available {
                assert_eq!(
                    crate::test_support::certificate_key(a).err(),
                    Some(CryptoError::Unavailable(Algorithm::Signature(a)))
                );
                continue;
            }
            let n = handshake(&one13(K::Secp384r1), &one13(K::Secp384r1), a)
                .unwrap_or_else(|e| panic!("{a}: {e}"));
            let full_offer = match a {
                S::Rsa2048Sha384 | S::Rsa3072Sha384 | S::Rsa4096Sha384 => T::RsaPssSha512,
                S::MlDsa87
                | S::EcdsaP256Sha256
                | S::EcdsaP384Sha384
                | S::EcdsaP521Sha384
                | S::EcdsaP521Sha512
                | S::Ed25519 => a.tls_scheme().unwrap(),
                _ => panic!("{a}: no expected scheme"),
            };
            assert_eq!(n.scheme, full_offer, "{a}");
        }
    }

    #[test]
    fn a_one_scheme_offer_gets_that_scheme() {
        let rsa = [T::RsaPssSha256, T::RsaPssSha384, T::RsaPssSha512];
        let cases = S::ALL
            .iter()
            .copied()
            .filter_map(|a| a.tls_scheme().map(|t| (a, t)))
            .chain(rsa.into_iter().map(|t| (S::Rsa2048Sha384, t)));
        for (a, t) in cases {
            if !crate::capability(crate::MODULE, Algorithm::Signature(a)).available {
                assert_eq!(
                    crate::test_support::certificate_key(a).err(),
                    Some(CryptoError::Unavailable(Algorithm::Signature(a)))
                );
                continue;
            }
            let client = policy(
                &[V::Tls13],
                &[C::Tls13Aes256GcmSha384],
                &[K::Secp384r1],
                &[t],
            );
            let n = handshake(&client, &one13(K::Secp384r1), a)
                .unwrap_or_else(|e| panic!("{a} {t:?}: {e}"));
            assert_eq!(n.scheme, t, "{a}");
        }
    }

    #[test]
    fn a_policy_mismatch_fails_the_handshake() {
        let server = one13(K::Secp384r1);
        let client = policy(
            &[V::Tls13],
            &[C::Tls13Aes128GcmSha256],
            &[K::Secp384r1],
            T::ALL,
        );
        assert_eq!(
            handshake(&client, &server, S::EcdsaP384Sha384),
            Err("peer is incompatible: NoCipherSuitesInCommon".to_string())
        );
        let client = policy(
            &[V::Tls13],
            &[C::Tls13Aes256GcmSha384],
            &[K::Secp384r1],
            &[T::Ed25519],
        );
        assert_eq!(
            handshake(&client, &server, S::EcdsaP384Sha384),
            Err("peer is incompatible: NoSignatureSchemesInCommon".to_string())
        );
    }

    fn chosen(p: &Policy, a: S, offered: &[T]) -> Option<u16> {
        let key = crate::test_support::key_pair(a).unwrap();
        let der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.to_pkcs8_der().unwrap().to_vec().into());
        let offered: Vec<_> = offered.iter().map(|t| rustls_scheme(*t).unwrap()).collect();
        load_private_key(p, der)
            .unwrap()
            .choose_scheme(&offered)
            .map(|s| cp(s.scheme().to_array()))
    }

    #[test]
    fn a_loaded_key_signs_only_with_a_scheme_the_policy_lists() {
        let rsa = |schemes: &[T]| {
            policy(
                &[V::Tls13],
                &[C::Tls13Aes256GcmSha384],
                &[K::Secp384r1],
                schemes,
            )
        };
        let offer = [T::RsaPssSha512, T::RsaPssSha384, T::RsaPssSha256];
        let a = S::Rsa3072Sha384;
        assert_eq!(chosen(&rsa(T::ALL), a, &offer), Some(0x0806));
        assert_eq!(chosen(&rsa(&[T::RsaPssSha384]), a, &offer), Some(0x0805));
        assert_eq!(
            chosen(&rsa(&[T::RsaPssSha256, T::RsaPssSha384]), a, &offer),
            Some(0x0805)
        );
        let pkcs1_tls12 = policy(
            &[V::Tls12],
            &[C::Tls12EcdheRsaAes256GcmSha384],
            &[K::Secp384r1],
            &[T::RsaPkcs1Sha384],
        );
        assert_eq!(chosen(&pkcs1_tls12, a, &offer), None);
        assert_eq!(
            crypto_provider(&rsa(&[T::RsaPkcs1Sha384])).err(),
            Some(CryptoError::PolicyVersionUnusable {
                version: V::Tls13,
                family: Family::SignatureScheme
            })
        );
        if crate::capability(crate::MODULE, Algorithm::Scheme(T::MlDsa87)).available {
            assert_eq!(
                chosen(&rsa(&[T::MlDsa87]), S::EcdsaP384Sha384, T::ALL),
                None
            );
        } else {
            let mut unavailable = rsa(&[T::Ed25519]);
            unavailable.signature_schemes = vec![T::MlDsa87];
            assert_eq!(
                crypto_provider(&unavailable).err(),
                Some(CryptoError::Unavailable(Algorithm::Scheme(T::MlDsa87)))
            );
        }
    }

    fn lit(versions: &[V], suites: &[C], kx: &[K], schemes: &[T]) -> Policy {
        Policy {
            peer_certificate_rule: None,
            refuse_256_bit_curves: false,
            keep_scheme_order: false,
            versions: versions.to_vec(),
            cipher_suites: suites.to_vec(),
            kx_groups: kx.to_vec(),
            signature_schemes: schemes.to_vec(),
        }
    }

    fn unusable(version: V, family: Family) -> Option<CryptoError> {
        Some(CryptoError::PolicyVersionUnusable { version, family })
    }

    fn ml_dsa() -> bool {
        crate::capability(crate::MODULE, Algorithm::Scheme(T::MlDsa87)).available
    }

    const BOTH_SUITES: [C; 2] = [C::Tls13Aes256GcmSha384, C::Tls12EcdheEcdsaAes256GcmSha384];

    #[test]
    fn tls12_with_only_post_quantum_groups_is_refused() {
        for k in K::ALL.iter().copied().filter(|k| k.is_post_quantum()) {
            assert!(
                crate::capability(crate::MODULE, Algorithm::Kx(k)).available,
                "{k:?}"
            );
            let q = lit(
                &[V::Tls12, V::Tls13],
                &BOTH_SUITES,
                &[k],
                &[T::EcdsaNistp384Sha384],
            );
            assert_eq!(
                crypto_provider(&q).err(),
                unusable(V::Tls12, Family::KxGroup),
                "{k:?}"
            );
        }
    }

    #[test]
    fn a_listed_version_without_a_suite_is_refused() {
        let q = lit(
            &[V::Tls12, V::Tls13],
            &[C::Tls13Aes256GcmSha384],
            &[K::Secp384r1],
            &[T::EcdsaNistp384Sha384],
        );
        assert_eq!(
            crypto_provider(&q).err(),
            unusable(V::Tls12, Family::CipherSuite)
        );
    }

    #[test]
    fn tls13_with_only_pkcs1_schemes_is_refused() {
        let q = lit(
            &[V::Tls13],
            &[C::Tls13Aes256GcmSha384],
            &[K::Secp384r1],
            &[T::RsaPkcs1Sha256, T::RsaPkcs1Sha384, T::RsaPkcs1Sha512],
        );
        assert_eq!(
            crypto_provider(&q).err(),
            unusable(V::Tls13, Family::SignatureScheme)
        );
    }

    #[test]
    fn tls12_with_only_ml_dsa_is_refused() {
        let q = lit(
            &[V::Tls12],
            &[C::Tls12EcdheEcdsaAes256GcmSha384],
            &[K::Secp384r1],
            &[T::MlDsa87],
        );
        let want = if ml_dsa() {
            unusable(V::Tls12, Family::SignatureScheme)
        } else {
            Some(CryptoError::Unavailable(Algorithm::Scheme(T::MlDsa87)))
        };
        assert_eq!(crypto_provider(&q).err(), want);
    }

    #[test]
    fn tls12_suites_that_cannot_sign_with_any_listed_scheme_are_refused() {
        let ecdsa_suites_rsa_schemes = lit(
            &[V::Tls12],
            &[C::Tls12EcdheEcdsaAes256GcmSha384],
            &[K::Secp384r1],
            &[T::RsaPssSha384, T::RsaPkcs1Sha384],
        );
        assert_eq!(
            crypto_provider(&ecdsa_suites_rsa_schemes).err(),
            unusable(V::Tls12, Family::SignatureScheme)
        );
        let rsa_suites_ecdsa_schemes = lit(
            &[V::Tls12],
            &[C::Tls12EcdheRsaAes256GcmSha384],
            &[K::Secp384r1],
            &[T::EcdsaNistp384Sha384, T::Ed25519],
        );
        assert_eq!(
            crypto_provider(&rsa_suites_ecdsa_schemes).err(),
            unusable(V::Tls12, Family::SignatureScheme)
        );
    }

    #[test]
    fn versions_are_checked_in_policy_order() {
        let a = lit(
            &[V::Tls13, V::Tls12],
            &BOTH_SUITES,
            &[K::MlKem1024],
            &[T::RsaPkcs1Sha256],
        );
        assert_eq!(
            crypto_provider(&a).err(),
            unusable(V::Tls13, Family::SignatureScheme)
        );
        let b = lit(
            &[V::Tls12, V::Tls13],
            &BOTH_SUITES,
            &[K::MlKem1024],
            &[T::RsaPkcs1Sha256],
        );
        assert_eq!(
            crypto_provider(&b).err(),
            unusable(V::Tls12, Family::KxGroup)
        );
    }

    #[test]
    fn groups_are_checked_before_schemes() {
        let q = lit(
            &[V::Tls12],
            &[C::Tls12EcdheEcdsaAes256GcmSha384],
            &[K::MlKem1024],
            &[T::RsaPkcs1Sha256],
        );
        assert_eq!(
            crypto_provider(&q).err(),
            unusable(V::Tls12, Family::KxGroup)
        );
    }

    #[test]
    fn kx_usability_matches_the_provider() {
        for &k in K::ALL {
            for (v, wire) in [
                (V::Tls12, rustls::ProtocolVersion::TLSv1_2),
                (V::Tls13, rustls::ProtocolVersion::TLSv1_3),
            ] {
                assert_eq!(
                    k.usable_in(v),
                    rustls_group(k).unwrap().usable_for_version(wire),
                    "{k:?} {v:?}"
                );
            }
        }
    }

    #[test]
    fn suite_signing_matches_the_provider() {
        for &c in C::ALL {
            for &t in T::ALL {
                let provider = match rustls_suite(c).unwrap() {
                    rustls::SupportedCipherSuite::Tls12(s) => {
                        s.sign.contains(&rustls_scheme(t).unwrap())
                    }
                    rustls::SupportedCipherSuite::Tls13(_) => {
                        !matches!(t, T::RsaPkcs1Sha256 | T::RsaPkcs1Sha384 | T::RsaPkcs1Sha512)
                    }
                };
                assert_eq!(c.signs_with(t), provider, "{c:?} {t:?}");
            }
        }
    }

    #[derive(Debug)]
    struct NotFips;

    impl KeyProvider for NotFips {
        fn load_private_key(
            &self,
            _: PrivateKeyDer<'static>,
        ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
            Err(rustls::Error::General("not used".to_string()))
        }
    }

    fn keys(schemes: &[T]) -> &'static PolicyKeyProvider {
        tables(&scheme_set(schemes).unwrap()).unwrap().keys
    }

    #[test]
    fn the_key_provider_is_fips_exactly_when_its_base_is() {
        let wrap = |base: &'static dyn KeyProvider| PolicyKeyProvider { base, schemes: &[] };
        assert!(!wrap(&NotFips).fips());
        assert!(wrap(base_provider().key_provider).fips());
        assert!(keys(&available_schemes()).fips());
    }

    #[test]
    fn a_provider_with_another_key_provider_is_drift() {
        let p = one13(K::Secp384r1);
        let stock = CryptoProvider {
            key_provider: base_provider().key_provider,
            ..crypto_provider(&p).unwrap()
        };
        assert_eq!(
            assert_provider_matches(&stock, &p),
            Err(CryptoError::PolicyDrift)
        );
        let other = CryptoProvider {
            key_provider: keys(&[T::Ed25519]),
            ..crypto_provider(&p).unwrap()
        };
        assert_eq!(
            assert_provider_matches(&other, &p),
            Err(CryptoError::PolicyDrift)
        );
    }

    fn subsets() -> impl Iterator<Item = Vec<T>> {
        (1u64..1 << available_schemes().len()).map(|m| {
            available_schemes()
                .into_iter()
                .enumerate()
                .filter(|(i, _)| m & (1 << i) != 0)
                .map(|(_, t)| t)
                .collect()
        })
    }

    fn with_schemes(schemes: Vec<T>) -> Policy {
        Policy {
            signature_schemes: schemes,
            ..one13(K::Secp384r1)
        }
    }

    #[test]
    fn the_first_duplicate_in_any_list_is_refused_in_family_order() {
        let p = one13(K::Secp384r1);
        let versions = Policy {
            versions: vec![V::Tls13, V::Tls12, V::Tls13],
            cipher_suites: vec![C::Tls13Aes256GcmSha384, C::Tls13Aes256GcmSha384],
            ..p.clone()
        };
        let suites = Policy {
            cipher_suites: vec![
                C::Tls13Aes256GcmSha384,
                C::Tls13Aes128GcmSha256,
                C::Tls13Aes128GcmSha256,
                C::Tls13Aes256GcmSha384,
            ],
            kx_groups: vec![K::Secp384r1, K::Secp384r1],
            ..p.clone()
        };
        let groups = Policy {
            kx_groups: vec![K::MlKem1024, K::Secp384r1, K::MlKem1024],
            signature_schemes: vec![T::Ed25519, T::Ed25519],
            ..p.clone()
        };
        for (q, a) in [
            (versions, Algorithm::Protocol(V::Tls13)),
            (suites, Algorithm::Cipher(C::Tls13Aes128GcmSha256)),
            (groups, Algorithm::Kx(K::MlKem1024)),
        ] {
            assert_eq!(
                crypto_provider(&q).err(),
                Some(CryptoError::PolicyDuplicate(a)),
                "{q:?}"
            );
        }
    }

    #[test]
    fn a_duplicate_is_refused_before_an_unavailable_algorithm() {
        let p = one13(K::Secp384r1);
        let none = |a: Algorithm| Err(CryptoError::Unavailable(a));
        for (q, a) in [
            (
                Policy {
                    versions: vec![V::Tls13, V::Tls13],
                    ..p.clone()
                },
                Algorithm::Protocol(V::Tls13),
            ),
            (
                Policy {
                    cipher_suites: vec![C::Tls13Aes256GcmSha384; 2],
                    ..p.clone()
                },
                Algorithm::Cipher(C::Tls13Aes256GcmSha384),
            ),
            (
                Policy {
                    kx_groups: vec![K::Secp384r1; 2],
                    ..p.clone()
                },
                Algorithm::Kx(K::Secp384r1),
            ),
            (
                Policy {
                    signature_schemes: vec![T::MlDsa87; 2],
                    ..p.clone()
                },
                Algorithm::Scheme(T::MlDsa87),
            ),
        ] {
            assert_eq!(
                validate(&q, none).err(),
                Some(CryptoError::PolicyDuplicate(a)),
                "{q:?}"
            );
        }
        assert_eq!(
            validate(&p, none).err(),
            Some(CryptoError::Unavailable(Algorithm::Protocol(V::Tls13)))
        );
    }

    #[test]
    fn a_duplicate_scheme_is_refused_where_the_policy_enters() {
        let roots = Arc::new(rustls::RootCertStore::empty());
        let dup = with_schemes(vec![T::Ed25519, T::EcdsaNistp384Sha384, T::Ed25519]);
        let want = Some(CryptoError::PolicyDuplicate(Algorithm::Scheme(T::Ed25519)));
        assert_eq!(crypto_provider(&dup).err(), want);
        assert_eq!(client_builder(&dup).err(), want);
        assert_eq!(server_builder(&dup).err(), want);
        assert_eq!(
            server_cert_verifier_builder(roots.clone(), &dup).err(),
            want
        );
        assert_eq!(client_cert_verifier_builder(roots, &dup).err(), want);
        let der = rustls::pki_types::PrivateKeyDer::Pkcs8(b"not a key".to_vec().into());
        assert_eq!(load_private_key(&dup, der).err(), want);
    }

    #[test]
    fn a_permuted_policy_builds_the_same_provider() {
        let q = with_schemes(vec![T::Ed25519, T::RsaPssSha384, T::EcdsaNistp384Sha384]);
        let r = with_schemes(vec![T::RsaPssSha384, T::EcdsaNistp384Sha384, T::Ed25519]);
        assert_eq!(
            assert_provider_matches(&crypto_provider(&q).unwrap(), &r),
            Ok(())
        );
    }

    #[test]
    fn every_profile_rule_maps_back_to_its_profile() {
        for &p in crate::Profile::ALL {
            let rule = crypto_profile::peer_certificate_rule(p).id;
            assert_eq!(rule_profile(rule).ok(), Some(p), "{p}");
        }
    }

    #[test]
    fn strict_cache_is_bounded_and_keeps_baseline_algorithms() {
        use PeerCertificateRuleId::*;
        let mut cache = HashMap::new();
        for schemes in subsets() {
            let set = scheme_set(&schemes).unwrap();
            let mut reverse = schemes.clone();
            reverse.reverse();
            for rule in [
                Unrestricted,
                Preferred,
                Cnsa2,
                Cnsa1,
                Bsi,
                Fips1403,
                Fips1402,
                Kcmvp,
            ] {
                let key = TableKey {
                    scheme_bits: set.bits,
                    rule: Some(rule),
                    refuse_256_bit_curves: false,
                };
                let first = cached_tables(&mut cache, key, &set).unwrap();
                let again = cached_tables(&mut cache, key, &scheme_set(&reverse).unwrap()).unwrap();
                assert!(std::ptr::eq(first.verification, again.verification));
                let baseline = base_provider().signature_verification_algorithms;
                assert!(std::ptr::eq(first.verification.all, baseline.all));
                assert_eq!(
                    first
                        .verification
                        .mapping
                        .iter()
                        .map(|(s, _)| *s)
                        .collect::<Vec<_>>(),
                    set.ordered
                        .iter()
                        .map(|s| rustls_scheme(*s).unwrap())
                        .collect::<Vec<_>>()
                );
            }
        }
        let expected = if available_schemes().len() == 11 {
            16376
        } else {
            8184
        };
        assert_eq!(cache.len(), expected);
        let set = scheme_set(&[T::RsaPssSha384]).unwrap();
        let a = cached_tables(
            &mut cache,
            TableKey {
                scheme_bits: set.bits,
                rule: Some(Cnsa1),
                refuse_256_bit_curves: false,
            },
            &set,
        )
        .unwrap();
        let b = cached_tables(
            &mut cache,
            TableKey {
                scheme_bits: set.bits,
                rule: Some(Preferred),
                refuse_256_bit_curves: false,
            },
            &set,
        )
        .unwrap();
        assert!(!std::ptr::eq(a.verification, b.verification));
        let empty = scheme_set(&[]).unwrap();
        assert!(
            cached_tables(
                &mut cache,
                TableKey {
                    scheme_bits: 0,
                    rule: Some(Cnsa1),
                    refuse_256_bit_curves: false,
                },
                &empty
            )
            .is_err()
        );
        assert_eq!(cache.len(), expected);
        let on = Policy {
            peer_certificate_rule: Some(Cnsa1),
            ..one13(K::Secp384r1)
        };
        let off = Policy {
            peer_certificate_rule: None,
            ..on.clone()
        };
        let on_provider = crypto_provider(&on).unwrap();
        let off_provider = crypto_provider(&off).unwrap();
        assert!(std::ptr::eq(
            on_provider.signature_verification_algorithms.all,
            off_provider.signature_verification_algorithms.all
        ));
        assert!(!std::ptr::addr_eq(
            on_provider.key_provider,
            off_provider.key_provider
        ));
    }

    #[test]
    fn retained_cache_state_is_bounded_by_the_distinct_scheme_sets() {
        let mut cache = HashMap::new();
        for s in subsets() {
            let set = scheme_set(&s).unwrap();
            cached_tables(
                &mut cache,
                TableKey {
                    scheme_bits: set.bits,
                    rule: None,
                    refuse_256_bit_curves: false,
                },
                &set,
            )
            .unwrap();
        }
        let sets = (1 << available_schemes().len()) - 1;
        assert_eq!(cache.len(), sets);
        for s in subsets() {
            let mut rev = s.clone();
            rev.reverse();
            let mut rot = s.clone();
            rot.rotate_left(1);
            let set = scheme_set(&rev).unwrap();
            cached_tables(
                &mut cache,
                TableKey {
                    scheme_bits: set.bits,
                    rule: None,
                    refuse_256_bit_curves: false,
                },
                &set,
            )
            .unwrap();
            let set = scheme_set(&rot).unwrap();
            cached_tables(
                &mut cache,
                TableKey {
                    scheme_bits: set.bits,
                    rule: None,
                    refuse_256_bit_curves: false,
                },
                &set,
            )
            .unwrap();
            let set = scheme_set(&s.clone()).unwrap();
            cached_tables(
                &mut cache,
                TableKey {
                    scheme_bits: set.bits,
                    rule: None,
                    refuse_256_bit_curves: false,
                },
                &set,
            )
            .unwrap();
            let mut dup = s.clone();
            dup.push(s[0]);
            assert_eq!(
                crypto_provider(&with_schemes(dup)).err(),
                Some(CryptoError::PolicyDuplicate(Algorithm::Scheme(s[0])))
            );
        }
        assert_eq!(cache.len(), sets);
    }

    #[test]
    fn load_private_key_refuses_garbage() {
        let der = rustls::pki_types::PrivateKeyDer::Pkcs8(b"not a key".to_vec().into());
        assert_eq!(
            load_private_key(&one13(K::Secp384r1), der).err(),
            Some(CryptoError::Tls(TlsError::PrivateKey))
        );
    }

    #[test]
    fn an_ml_dsa_44_or_65_key_is_refused_because_no_policy_signs_with_it() {
        for (fixture, scheme) in [
            (
                super::super::backend::MlDsa::fixture44(),
                rustls::SignatureScheme::ML_DSA_44,
            ),
            (
                super::super::backend::MlDsa::fixture65(),
                rustls::SignatureScheme::ML_DSA_65,
            ),
        ] {
            assert_eq!(
                fixture.is_some(),
                crate::capability(crate::MODULE, Algorithm::Signature(S::MlDsa87)).available
            );
            let Some(pkcs8) = fixture else {
                assert_eq!(
                    super::super::backend::MlDsa::generate().err(),
                    Some(CryptoError::Unavailable(Algorithm::Signature(S::MlDsa87)))
                );
                continue;
            };
            let der = PrivateKeyDer::Pkcs8(pkcs8.to_vec().into());
            assert_eq!(
                load_private_key(&one13(K::Secp384r1), der).err(),
                Some(CryptoError::Tls(TlsError::PrivateKey)),
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn the_base_provider_draws_randomness_and_loads_keys_through_the_crates_own_provider() {
        let base = base_provider();
        assert_eq!(format!("{:?}", base.secure_random), "Rng");
        assert_eq!(format!("{:?}", base.key_provider), "Keys");
    }

    fn resolved_or_absent(p: crate::Profile) -> Option<Resolved> {
        match crate::resolve(p, crate::Options::default()) {
            Ok(r) => Some(r),
            Err(e) => {
                assert_eq!(
                    (p, crate::MODULE.line),
                    (crate::Profile::Cnsa2, crate::ModuleLine::AwsLcFips3),
                    "{e:?}"
                );
                None
            }
        }
    }

    #[test]
    fn a_certificate_key_is_admitted_against_the_profiles_tls_key_list() {
        let u = crate::admit(crate::Profile::Unrestricted, crate::Options::default());
        for &p in crate::Profile::ALL {
            let Some(r) = resolved_or_absent(p) else {
                continue;
            };
            for &a in S::ALL {
                if !r.keys.contains(&a) {
                    let refused = Some(CryptoError::KeyNotInProfile {
                        profile: p,
                        algorithm: a,
                    });
                    assert_eq!(CertificateKey::generate(&r, a).err(), refused, "{p} {a}");
                    assert_eq!(
                        CertificateKey::from_pkcs8_der(&r, a, b"junk").err(),
                        refused,
                        "{p} {a}"
                    );
                    continue;
                }
                let key = CertificateKey::generate(&r, a).unwrap();
                assert_eq!(key.algorithm(), a, "{p} {a}");
                let der = key.to_pkcs8_der().unwrap();
                let again = CertificateKey::from_pkcs8_der(&r, a, &der).unwrap();
                assert_eq!(again.algorithm(), a, "{p} {a}");
                let pair = crate::signature::KeyPair::from_pkcs8_der(&u, a, &der).unwrap();
                assert_eq!(key.public_key(), pair.public_key(), "{p} {a}");
                assert_eq!(again.public_key(), pair.public_key(), "{p} {a}");
            }
        }
    }

    #[test]
    fn under_cnsa2_a_p256_certificate_key_is_refused() {
        for p in [crate::Profile::Cnsa2, crate::Profile::Cnsa1] {
            let Some(r) = resolved_or_absent(p) else {
                continue;
            };
            assert_eq!(
                CertificateKey::generate(&r, S::EcdsaP256Sha256).err(),
                Some(CryptoError::KeyNotInProfile {
                    profile: p,
                    algorithm: S::EcdsaP256Sha256
                })
            );
        }
    }

    #[test]
    fn an_rsa_pss_key_in_a_reassigned_list_is_certified_under_the_policys_schemes() {
        let mut r =
            crate::resolve(crate::Profile::Unrestricted, crate::Options::default()).unwrap();
        r.keys.push(S::Rsa3072Sha384Pss);
        r.tls.signature_schemes = vec![T::RsaPssSha384];
        let key = CertificateKey::generate(&r, S::Rsa3072Sha384Pss).unwrap();
        let pki = crate::test_support::issue(S::EcdsaP384Sha384, key).unwrap();
        let certified = r.certified_key(pki.chain, &pki.key).unwrap();
        let offer = [
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
        ];
        let signer = certified.key.choose_scheme(&offer).unwrap();
        assert_eq!(signer.scheme(), rustls::SignatureScheme::RSA_PSS_SHA384);
        assert!(certified.key.choose_scheme(&offer[2..]).is_none());
    }

    #[test]
    fn a_certificate_key_the_module_line_lacks_is_unavailable_after_admission() {
        let mut r =
            crate::resolve(crate::Profile::Unrestricted, crate::Options::default()).unwrap();
        r.keys = S::ALL.to_vec();
        for &a in S::ALL {
            if crate::capability(crate::MODULE, Algorithm::Signature(a)).available {
                assert_eq!(CertificateKey::generate(&r, a).unwrap().algorithm(), a);
                assert_eq!(
                    CertificateKey::from_pkcs8_der(&r, a, b"junk").err(),
                    Some(CryptoError::SignaturePrivateKey { algorithm: a })
                );
            } else {
                let unavailable = Some(CryptoError::Unavailable(Algorithm::Signature(a)));
                assert_eq!(CertificateKey::generate(&r, a).err(), unavailable, "{a}");
                assert_eq!(
                    CertificateKey::from_pkcs8_der(&r, a, b"junk").err(),
                    unavailable,
                    "{a}"
                );
            }
        }
    }

    #[test]
    fn a_certificate_key_is_send_and_sync_and_debug_prints_its_algorithm_only() {
        fn shared<T: Send + Sync>() {}
        shared::<CertificateKey>();
        let r = crate::resolve(crate::Profile::Unrestricted, crate::Options::default()).unwrap();
        let key = CertificateKey::generate(&r, S::Ed25519).unwrap();
        assert_eq!(format!("{key:?}"), "CertificateKey(ed25519, ..)");
    }

    fn curves(refuse: bool, versions: &[V]) -> Policy {
        let mut options = crate::Options::default();
        options.refuse_256_bit_curves = refuse;
        let mut p = crate::resolve(crate::Profile::Unrestricted, options)
            .unwrap()
            .tls;
        p.versions = versions.to_vec();
        p
    }

    /// `checked` presents its chain to a peer on `p`; the other side holds P-384 keys alone.
    fn checked_by(
        p: &Policy,
        by_server: bool,
        checked: &crate::test_support::PeerCertificatePki,
    ) -> Result<(), (bool, rustls::Error)> {
        let open = curves(false, &p.versions);
        let other =
            crate::test_support::peer_certificate_pki(S::EcdsaP384Sha384, None, S::EcdsaP384Sha384)
                .unwrap();
        let (client, server, client_pki, server_pki) = if by_server {
            (&open, p, checked, &other)
        } else {
            (p, &open, &other, checked)
        };
        let client = client_builder(client)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(
                server_cert_verifier_builder(Arc::new(server_pki.roots.clone()), client)
                    .unwrap()
                    .build()
                    .unwrap(),
            )
            .with_client_auth_cert(client_pki.chain.clone(), client_pki.key.clone_key())
            .unwrap();
        let server = server_builder(server)
            .unwrap()
            .with_client_cert_verifier(
                client_cert_verifier_builder(Arc::new(client_pki.roots.clone()), server)
                    .unwrap()
                    .build()
                    .unwrap(),
            )
            .with_single_cert(server_pki.chain.clone(), server_pki.key.clone_key())
            .unwrap();
        crate::test_support::drive_typed(client, server)
    }

    #[test]
    fn a_policy_refusing_256_bit_curves_refuses_them_anywhere_in_a_peers_path() {
        use rustls::CertificateError as E;
        use rustls::pki_types::alg_id;
        let p384 = S::EcdsaP384Sha384;
        for v in [V::Tls12, V::Tls13] {
            for (root, intermediate) in [
                (S::EcdsaP256Sha256, None),
                (S::EcdsaP256Sha256, Some(p384)),
                (p384, Some(S::EcdsaP256Sha256)),
                (S::Ed25519, None),
                (S::Ed25519, Some(p384)),
                (p384, Some(S::Ed25519)),
                (p384, None),
                (p384, Some(p384)),
                (S::EcdsaP521Sha384, None),
            ] {
                let pki =
                    crate::test_support::peer_certificate_pki(root, intermediate, p384).unwrap();
                let case = format!("{v:?} {root} {intermediate:?}");
                let signers = [Some(root), intermediate];
                for by_server in [false, true] {
                    let off = checked_by(&curves(false, &[v]), by_server, &pki);
                    if signers.contains(&Some(S::Ed25519)) && crate::MODULE == STATIC_3X {
                        assert!(off.is_err(), "{case}");
                    } else {
                        assert_eq!(off, Ok(()), "{case}");
                    }
                    let on = checked_by(&curves(true, &[v]), by_server, &pki);
                    if signers.contains(&Some(S::EcdsaP256Sha256)) {
                        let Err((
                            detected_by_server,
                            rustls::Error::InvalidCertificate(
                                E::UnsupportedSignatureAlgorithmForPublicKeyContext {
                                    public_key_algorithm_id,
                                    ..
                                },
                            ),
                        )) = on
                        else {
                            panic!("{case}: {on:?}");
                        };
                        assert_eq!(detected_by_server, by_server, "{case}");
                        assert_eq!(public_key_algorithm_id, alg_id::ECDSA_P256.as_ref());
                    } else if signers.contains(&Some(S::Ed25519)) {
                        let Err((
                            detected_by_server,
                            rustls::Error::InvalidCertificate(
                                E::UnsupportedSignatureAlgorithmContext {
                                    signature_algorithm_id,
                                    ..
                                },
                            ),
                        )) = on
                        else {
                            panic!("{case}: {on:?}");
                        };
                        assert_eq!(detected_by_server, by_server, "{case}");
                        assert_eq!(signature_algorithm_id, alg_id::ED25519.as_ref());
                    } else {
                        assert_eq!(on, Ok(()), "{case}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_policy_refusing_256_bit_curves_refuses_a_peer_key_on_one() {
        for (v, no_scheme) in [
            (
                V::Tls12,
                rustls::Error::General("incompatible signing key".into()),
            ),
            (
                V::Tls13,
                rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::NoSignatureSchemesInCommon,
                ),
            ),
        ] {
            for leaf in [S::EcdsaP256Sha256, S::Ed25519] {
                let pki = crate::test_support::peer_certificate_pki(S::EcdsaP384Sha384, None, leaf)
                    .unwrap();
                for (by_server, want) in [
                    (false, no_scheme.clone()),
                    (true, rustls::Error::NoCertificatesPresented),
                ] {
                    assert_eq!(
                        checked_by(&curves(false, &[v]), by_server, &pki),
                        Ok(()),
                        "{v:?} {leaf}"
                    );
                    assert_eq!(
                        checked_by(&curves(true, &[v]), by_server, &pki),
                        Err((true, want)),
                        "{v:?} {leaf} {by_server}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_tls12_signature_by_a_p256_key_under_a_larger_curves_scheme_is_refused_too() {
        use rustls::internal::msgs::codec::{Codec, Reader};
        use rustls::server::danger::ClientCertVerifier;
        struct Key(Vec<u8>);
        impl rcgen::PublicKeyData for Key {
            fn der_bytes(&self) -> &[u8] {
                &self.0
            }
            fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
                &rcgen::PKCS_ECDSA_P256_SHA256
            }
        }
        let unhex = |s: &str| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        let ca = crate::test_support::key_pair(S::EcdsaP384Sha384).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(params.self_signed(&ca).unwrap().der().clone())
            .unwrap();
        let roots = Arc::new(roots);
        let issuer = rcgen::Issuer::new(params, &ca);
        for (scheme, key, signature) in [
            (
                T::EcdsaNistp384Sha384,
                "040830952e09e8818559d7f8333806150d73013fb9a8cbfaafa59f939a2bcf1429e3b1dcb15a4cb3286e3906d4d6903aa39c8cbcfb2bee36adb3c71205056c4139",
                "3045022100a82baacfff74106f46413e86204feb6ee68c1d9aad1a90a337faa43c6def913f02204f0924eaada6c199d7587405a267421df4720ab302f8c022f04b38a8a3a6a2fb",
            ),
            (
                T::EcdsaNistp521Sha512,
                "0436c51ead31e96daa81094ebdd255d17ea243896de3408edf967417215b759f88798e957f72f92556a7e309329d5774f6d0709d8ff94d30bfc3bbd36df1d40544",
                "30460221009826fa37d5217e778bc8da7589485540a789b3f4604b9fb4273b667e2402eb3d022100ade4349c33459c20cd127cbdc0fc1058da5af16f943a3e1ea379d5db7ff008e6",
            ),
        ] {
            let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
                .unwrap()
                .signed_by(&Key(unhex(key)), &issuer)
                .unwrap();
            let signature = unhex(signature);
            let mut wire = scheme.iana().to_be_bytes().to_vec();
            wire.extend(u16::try_from(signature.len()).unwrap().to_be_bytes());
            wire.extend(signature);
            let dss = rustls::DigitallySignedStruct::read(&mut Reader::init(&wire)).unwrap();
            for refuse in [false, true] {
                let p = curves(refuse, &[V::Tls12]);
                let server = server_cert_verifier_builder(roots.clone(), &p)
                    .unwrap()
                    .build()
                    .unwrap();
                let client = client_cert_verifier_builder(roots.clone(), &p)
                    .unwrap()
                    .build()
                    .unwrap();
                for got in [
                    server.verify_tls12_signature(b"m", leaf.der(), &dss),
                    client.verify_tls12_signature(b"m", leaf.der(), &dss),
                ] {
                    if refuse {
                        assert!(
                            matches!(
                                got,
                                Err(rustls::Error::InvalidCertificate(
                                    rustls::CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext { .. }
                                ))
                            ),
                            "{scheme:?} {got:?}"
                        );
                    } else {
                        assert!(got.is_ok(), "{scheme:?} {got:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn refusing_256_bit_curves_drops_only_their_verifiers_from_a_provider() {
        use rustls::pki_types::alg_id;
        let kept = |v: &[&'static dyn rustls::pki_types::SignatureVerificationAlgorithm]| {
            v.iter()
                .filter(|a| ![alg_id::ECDSA_P256, alg_id::ED25519].contains(&a.public_key_alg_id()))
                .map(|a| std::ptr::from_ref(*a).cast::<()>())
                .collect::<Vec<_>>()
        };
        let every = |v: &[&'static dyn rustls::pki_types::SignatureVerificationAlgorithm]| {
            v.iter()
                .map(|a| std::ptr::from_ref(*a).cast::<()>())
                .collect::<Vec<_>>()
        };
        let mut compared = 0;
        for &profile in crate::Profile::ALL {
            for bits in 0..4u8 {
                let mut options = crate::Options::default();
                options.pq_key_exchange_required = bits & 1 != 0;
                options.peer_certificates_match_profile = bits & 2 != 0;
                let off = crate::resolve(profile, options);
                options.refuse_256_bit_curves = true;
                let (Ok(off), Ok(on)) = (off, crate::resolve(profile, options)) else {
                    continue;
                };
                assert!(!off.tls.refuse_256_bit_curves);
                assert!(on.tls.refuse_256_bit_curves);
                let (a, b) = (
                    crypto_provider(&off.tls).unwrap(),
                    crypto_provider(&on.tls).unwrap(),
                );
                let (v, w) = (
                    a.signature_verification_algorithms,
                    b.signature_verification_algorithms,
                );
                assert_eq!(every(w.all), kept(v.all), "{profile} {options}");
                assert_eq!(
                    w.mapping.iter().map(|m| m.0).collect::<Vec<_>>(),
                    on.tls
                        .signature_schemes
                        .iter()
                        .map(|t| rustls_scheme(*t).unwrap())
                        .collect::<Vec<_>>()
                );
                for (scheme, algorithms) in w.mapping {
                    let before = v.mapping.iter().find(|m| m.0 == *scheme).unwrap().1;
                    assert!(!algorithms.is_empty(), "{profile} {scheme:?}");
                    assert_eq!(every(algorithms), kept(before), "{profile} {scheme:?}");
                    assert_eq!(every(algorithms)[0], every(before)[0]);
                }
                assert_eq!(
                    assert_provider_matches(&a, &on.tls),
                    Err(CryptoError::PolicyDrift)
                );
                assert_eq!(
                    assert_provider_matches(&b, &off.tls),
                    Err(CryptoError::PolicyDrift)
                );
                assert_eq!(assert_provider_matches(&b, &on.tls), Ok(()));
                assert_eq!(a.fips(), b.fips(), "{profile} {options}");
                compared += 1;
            }
        }
        assert!(compared > 0);
    }

    #[test]
    fn a_policy_that_refuses_256_bit_curves_and_names_one_is_refused_where_it_enters() {
        let base = Policy {
            refuse_256_bit_curves: true,
            signature_schemes: vec![T::EcdsaNistp384Sha384],
            ..one13(K::Secp384r1)
        };
        assert!(crypto_provider(&base).is_ok());
        let with = |ks: &[K], ts: &[T]| Policy {
            kx_groups: [&[K::Secp384r1], ks].concat(),
            signature_schemes: [&[T::EcdsaNistp384Sha384], ts].concat(),
            ..base.clone()
        };
        let pki = crate::test_support::pki(S::EcdsaP384Sha384, S::EcdsaP384Sha384).unwrap();
        let roots = Arc::new(pki.roots);
        for (p, a) in [
            (with(&[K::X25519], &[]), Algorithm::Kx(K::X25519)),
            (with(&[K::Secp256r1], &[]), Algorithm::Kx(K::Secp256r1)),
            (with(&[], &[T::Ed25519]), Algorithm::Scheme(T::Ed25519)),
            (
                with(&[], &[T::EcdsaNistp256Sha256]),
                Algorithm::Scheme(T::EcdsaNistp256Sha256),
            ),
            (
                with(&[K::Secp256r1], &[T::Ed25519]),
                Algorithm::Kx(K::Secp256r1),
            ),
        ] {
            let want = Some(CryptoError::PolicyRefusesCurve(a));
            assert_eq!(crypto_provider(&p).err(), want);
            assert_eq!(client_builder(&p).err(), want);
            assert_eq!(server_builder(&p).err(), want);
            assert_eq!(install_default(&p).err(), want);
            assert_eq!(
                assert_provider_matches(&crypto_provider(&base).unwrap(), &p).err(),
                want
            );
            assert_eq!(server_cert_verifier_builder(roots.clone(), &p).err(), want);
            assert_eq!(client_cert_verifier_builder(roots.clone(), &p).err(), want);
            let ruled = |p: &Policy, refuse| Policy {
                peer_certificate_rule: Some(crate::PeerCertificateRuleId::Cnsa1),
                refuse_256_bit_curves: refuse,
                ..p.clone()
            };
            let (completion, built) = (ruled(&p, true), ruled(&p, false));
            let server = server_cert_verifier_builder(roots.clone(), &built)
                .unwrap()
                .build()
                .unwrap();
            let client = client_cert_verifier_builder(roots.clone(), &built)
                .unwrap()
                .build()
                .unwrap();
            assert_eq!(strict_client_builder(&completion, server).err(), want);
            assert_eq!(strict_server_builder(&completion, client).err(), want);
            let der = PrivateKeyDer::Pkcs8(b"not a key".to_vec().into());
            assert_eq!(load_private_key(&p, der).err(), want);
            assert_eq!(
                validate(&p, |a| Err(CryptoError::Unavailable(a))).err(),
                want
            );
        }
        assert_eq!(
            crypto_provider(&with(&[K::X25519], &[T::Ed25519, T::Ed25519])).err(),
            Some(CryptoError::PolicyDuplicate(Algorithm::Scheme(T::Ed25519)))
        );
        for hybrid in [K::X25519MlKem768, K::Secp256r1MlKem768] {
            assert!(crypto_provider(&with(&[hybrid], &[])).is_ok());
        }
    }

    #[test]
    fn a_strict_builder_refuses_a_verifier_that_differs_on_256_bit_curves() {
        let pki = crate::test_support::pki(S::EcdsaP384Sha384, S::EcdsaP384Sha384).unwrap();
        let roots = Arc::new(pki.roots);
        let policies = [false, true].map(|refuse| Policy {
            peer_certificate_rule: Some(crate::PeerCertificateRuleId::Cnsa1),
            refuse_256_bit_curves: refuse,
            signature_schemes: vec![T::EcdsaNistp384Sha384],
            ..one13(K::Secp384r1)
        });
        for completion in &policies {
            for built in &policies {
                let want =
                    (completion != built).then_some(CryptoError::Tls(TlsError::PeerVerifierCurves));
                let server = server_cert_verifier_builder(roots.clone(), built)
                    .unwrap()
                    .build()
                    .unwrap();
                let client = client_cert_verifier_builder(roots.clone(), built)
                    .unwrap()
                    .build()
                    .unwrap();
                assert_eq!(strict_client_builder(completion, server).err(), want);
                assert_eq!(strict_server_builder(completion, client).err(), want);
            }
        }
    }

    #[test]
    fn refusing_256_bit_curves_keeps_a_hybrid_and_sends_no_x25519_share_beside_it() {
        use rustls::client::KeyShareSelection as Sel;
        for (refuse, want) in [
            (false, Sel::new().with(0).with(1)),
            (true, Sel::new().with(0)),
        ] {
            let mut p = curves(refuse, &[V::Tls13]);
            p.kx_groups
                .retain(|k| matches!(k, K::X25519MlKem768 | K::X25519));
            assert_eq!(p.kx_groups[0], K::X25519MlKem768);
            let provider = crypto_provider(&p).unwrap();
            assert_eq!(
                KEY_SHARES.select_key_shares(None, &provider.kx_groups),
                want
            );
        }
        let n = handshake(
            &Policy {
                kx_groups: vec![K::X25519MlKem768],
                ..curves(true, &[V::Tls13])
            },
            &curves(false, &[V::Tls13]),
            S::EcdsaP384Sha384,
        )
        .unwrap();
        assert_eq!(n.kx, K::X25519MlKem768);
    }

    const STOCK: [T; 10] = [
        T::EcdsaNistp384Sha384,
        T::EcdsaNistp256Sha256,
        T::EcdsaNistp521Sha512,
        T::Ed25519,
        T::RsaPssSha512,
        T::RsaPssSha384,
        T::RsaPssSha256,
        T::RsaPkcs1Sha512,
        T::RsaPkcs1Sha384,
        T::RsaPkcs1Sha256,
    ];
    const STOCK_WIRE: [u16; 10] = [
        0x0503, 0x0403, 0x0603, 0x0807, 0x0806, 0x0805, 0x0804, 0x0601, 0x0501, 0x0401,
    ];
    const CANON_WIRE: [u16; 10] = [
        0x0503, 0x0403, 0x0603, 0x0807, 0x0805, 0x0806, 0x0804, 0x0501, 0x0601, 0x0401,
    ];

    fn wire(schemes: &[rustls::SignatureScheme]) -> Vec<u16> {
        schemes.iter().map(|s| cp(s.to_array())).collect()
    }

    fn mapping_wire(p: &CryptoProvider) -> Vec<u16> {
        p.signature_verification_algorithms
            .mapping
            .iter()
            .map(|(s, _)| cp(s.to_array()))
            .collect()
    }

    fn listed13(schemes: &[T], keep: bool) -> Policy {
        Policy {
            keep_scheme_order: keep,
            ..lit(
                &[V::Tls13],
                &[C::Tls13Aes256GcmSha384],
                &[K::Secp384r1],
                schemes,
            )
        }
    }

    fn p384_roots() -> Arc<rustls::RootCertStore> {
        Arc::new(
            crate::test_support::pki(S::EcdsaP384Sha384, S::EcdsaP384Sha384)
                .unwrap()
                .roots,
        )
    }

    #[test]
    fn a_policy_keeping_its_order_carries_it_in_the_provider_and_both_verifiers() {
        use rustls::pki_types::alg_id;
        let roots = p384_roots();
        let carried = |p: &Policy| {
            let server = server_cert_verifier_builder(roots.clone(), p)
                .unwrap()
                .build()
                .unwrap();
            let client = client_cert_verifier_builder(roots.clone(), p)
                .unwrap()
                .build()
                .unwrap();
            [
                mapping_wire(&crypto_provider(p).unwrap()),
                wire(&server.supported_verify_schemes()),
                wire(&client.supported_verify_schemes()),
            ]
        };
        assert_eq!(
            carried(&listed13(&STOCK, true)),
            [STOCK_WIRE; 3].map(|w| w.to_vec())
        );
        assert_eq!(
            carried(&listed13(&STOCK, false)),
            [CANON_WIRE; 3].map(|w| w.to_vec())
        );
        let refusing = Policy {
            refuse_256_bit_curves: true,
            ..listed13(
                &[
                    T::RsaPssSha512,
                    T::EcdsaNistp521Sha512,
                    T::EcdsaNistp384Sha384,
                    T::RsaPssSha256,
                ],
                true,
            )
        };
        assert_eq!(
            carried(&refusing),
            [[0x0806, 0x0603, 0x0503, 0x0804]; 3].map(|w| w.to_vec())
        );
        let small = [alg_id::ECDSA_P256, alg_id::ED25519];
        let v = crypto_provider(&refusing)
            .unwrap()
            .signature_verification_algorithms;
        for (scheme, verifiers) in v.mapping {
            assert!(!verifiers.is_empty(), "{scheme:?}");
            assert!(
                verifiers
                    .iter()
                    .all(|a| !small.contains(&a.public_key_alg_id())),
                "{scheme:?}"
            );
        }
        assert!(
            v.all
                .iter()
                .all(|a| !small.contains(&a.public_key_alg_id()))
        );
    }

    #[test]
    fn the_client_hello_lists_signature_algorithms_in_the_policys_order() {
        let roots = p384_roots();
        for (keep, want) in [(true, STOCK_WIRE), (false, CANON_WIRE)] {
            let p = listed13(&STOCK, keep);
            let mut cfg = client_builder(&p)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(
                    server_cert_verifier_builder(roots.clone(), &p)
                        .unwrap()
                        .build()
                        .unwrap(),
                )
                .with_no_client_auth();
            cfg.kx_selector = KEY_SHARES;
            let mut client = rustls::ClientConnection::new(
                Arc::new(cfg),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let mut hello = Vec::new();
            client.write_tls(&mut hello).unwrap();
            let mut acceptor = rustls::server::Acceptor::default();
            acceptor.read_tls(&mut hello.as_slice()).unwrap();
            let accepted = acceptor.accept().map_err(|(e, _)| e).unwrap().unwrap();
            assert_eq!(
                wire(accepted.client_hello().signature_schemes()),
                want,
                "{keep}"
            );
        }
    }

    #[derive(Debug, Default)]
    struct OfferedToClient(std::sync::Mutex<Vec<Vec<u16>>>);

    impl rustls::client::ResolvesClientCert for OfferedToClient {
        fn resolve(
            &self,
            _: &[&[u8]],
            sigschemes: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            self.0.lock().unwrap().push(wire(sigschemes));
            None
        }

        fn has_certs(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_certificate_request_lists_signature_algorithms_in_the_policys_order() {
        let pki = crate::test_support::pki(S::EcdsaP384Sha384, S::EcdsaP384Sha384).unwrap();
        let roots = Arc::new(pki.roots.clone());
        let listed = [
            T::RsaPssSha512,
            T::RsaPssSha384,
            T::EcdsaNistp384Sha384,
            T::RsaPssSha256,
        ];
        let client_policy = one13(K::Secp384r1);
        for (keep, want) in [
            (true, [0x0806, 0x0805, 0x0503, 0x0804]),
            (false, [0x0503, 0x0805, 0x0806, 0x0804]),
        ] {
            let p = listed13(&listed, keep);
            let server = server_builder(&p)
                .unwrap()
                .with_client_cert_verifier(
                    client_cert_verifier_builder(roots.clone(), &p)
                        .unwrap()
                        .allow_unauthenticated()
                        .build()
                        .unwrap(),
                )
                .with_single_cert(
                    pki.chain.clone(),
                    PrivateKeyDer::Pkcs8(pki.key.to_pkcs8_der().unwrap().to_vec().into()),
                )
                .unwrap();
            let offered = Arc::new(OfferedToClient::default());
            let mut client = client_builder(&client_policy)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(
                    server_cert_verifier_builder(roots.clone(), &client_policy)
                        .unwrap()
                        .build()
                        .unwrap(),
                )
                .with_client_cert_resolver(offered.clone());
            client.kx_selector = KEY_SHARES;
            crate::test_support::drive_typed(client, server).unwrap();
            assert_eq!(*offered.0.lock().unwrap(), [want.to_vec()], "{keep}");
        }
    }

    #[test]
    fn keeping_the_order_changes_only_the_order() {
        let (on, off) = (listed13(&STOCK, true), listed13(&STOCK, false));
        let v = crypto_provider(&on)
            .unwrap()
            .signature_verification_algorithms;
        let w = crypto_provider(&off)
            .unwrap()
            .signature_verification_algorithms;
        assert_eq!(v.mapping.len(), w.mapping.len());
        for (scheme, verifiers) in v.mapping {
            let (_, theirs) = w.mapping.iter().find(|(s, _)| s == scheme).unwrap();
            assert!(same(verifiers, theirs), "{scheme:?}");
        }
        assert!(same(v.all, w.all));
        assert_eq!(identity(&on), identity(&off));
        for p in [&on, &off] {
            let dup = Policy {
                signature_schemes: [&STOCK[..], &[T::Ed25519, T::EcdsaNistp384Sha384]].concat(),
                ..p.clone()
            };
            assert_eq!(
                crypto_provider(&dup).err(),
                Some(CryptoError::PolicyDuplicate(Algorithm::Scheme(T::Ed25519)))
            );
            let refusing = Policy {
                refuse_256_bit_curves: true,
                ..p.clone()
            };
            assert_eq!(
                crypto_provider(&refusing).err(),
                Some(CryptoError::PolicyRefusesCurve(Algorithm::Scheme(
                    T::EcdsaNistp256Sha256
                )))
            );
        }
        let offer = [T::RsaPssSha256, T::RsaPssSha384, T::RsaPssSha512];
        let a = S::Rsa3072Sha384;
        assert!(chosen(&on, a, &offer).is_some());
        assert_eq!(chosen(&on, a, &offer), chosen(&off, a, &offer));
        assert_eq!(
            handshake(&on, &on, a).unwrap().scheme,
            handshake(&off, &off, a).unwrap().scheme
        );
    }

    #[test]
    fn two_orders_share_a_provider_unless_the_policy_keeps_its_order() {
        let keep = |schemes: &[T], keep| Policy {
            keep_scheme_order: keep,
            ..with_schemes(schemes.to_vec())
        };
        let q = [
            T::RsaPssSha384,
            T::EcdsaNistp521Sha512,
            T::EcdsaNistp384Sha384,
        ];
        let r = [
            T::EcdsaNistp521Sha512,
            T::EcdsaNistp384Sha384,
            T::RsaPssSha384,
        ];
        let canonical = [
            T::EcdsaNistp384Sha384,
            T::EcdsaNistp521Sha512,
            T::RsaPssSha384,
        ];
        let matches =
            |a: &Policy, b: &Policy| assert_provider_matches(&crypto_provider(a).unwrap(), b);
        let drift = Err(CryptoError::PolicyDrift);
        for (x, y, want) in [
            (keep(&q, false), keep(&r, false), Ok(())),
            (keep(&q, true), keep(&r, true), drift),
            (keep(&q, true), keep(&q, false), drift),
            (keep(&canonical, true), keep(&q, false), Ok(())),
        ] {
            assert_eq!(matches(&x, &y), want, "{x:?} {y:?}");
            assert_eq!(matches(&y, &x), want, "{y:?} {x:?}");
        }
        let provider = |p: &Policy| crypto_provider(p).unwrap();
        assert!(std::ptr::eq(
            provider(&keep(&canonical, true))
                .signature_verification_algorithms
                .mapping,
            provider(&keep(&q, false))
                .signature_verification_algorithms
                .mapping
        ));
        let (a, b) = (provider(&keep(&q, true)), provider(&keep(&q, true)));
        assert!(std::ptr::eq(
            a.signature_verification_algorithms.mapping,
            b.signature_verification_algorithms.mapping
        ));
        assert!(std::ptr::addr_eq(a.key_provider, b.key_provider));
        let ruled = Policy {
            peer_certificate_rule: Some(PeerCertificateRuleId::Cnsa1),
            ..keep(&q, true)
        };
        let refusing = Policy {
            refuse_256_bit_curves: true,
            ..keep(&q, true)
        };
        for other in [ruled, refusing] {
            let c = provider(&other);
            assert_eq!(mapping_wire(&c), mapping_wire(&a), "{other:?}");
            assert!(
                !std::ptr::addr_eq(a.key_provider, c.key_provider),
                "{other:?}"
            );
        }
    }

    #[test]
    fn a_strict_builder_refuses_a_verifier_with_another_scheme_order() {
        let roots = p384_roots();
        let ruled = |schemes: &[T], keep| Policy {
            peer_certificate_rule: Some(PeerCertificateRuleId::Cnsa1),
            keep_scheme_order: keep,
            signature_schemes: schemes.to_vec(),
            ..one13(K::Secp384r1)
        };
        let listed = [T::RsaPssSha384, T::EcdsaNistp384Sha384];
        let a = ruled(&listed, true);
        let b = ruled(&listed, false);
        let c = ruled(&[T::EcdsaNistp384Sha384, T::RsaPssSha384], true);
        let both = |completion: &Policy, built: &Policy| {
            let server = server_cert_verifier_builder(roots.clone(), built)
                .unwrap()
                .build()
                .unwrap();
            let client = client_cert_verifier_builder(roots.clone(), built)
                .unwrap()
                .build()
                .unwrap();
            (
                strict_client_builder(completion, server).err(),
                strict_server_builder(completion, client).err(),
            )
        };
        let order = Some(CryptoError::Tls(TlsError::PeerVerifierSchemeOrder));
        for completion in [&a, &b, &c] {
            for built in [&a, &b, &c] {
                let want = ((completion == &a) != (built == &a))
                    .then_some(order)
                    .flatten();
                assert_eq!(
                    both(completion, built),
                    (want, want),
                    "{completion:?} {built:?}"
                );
            }
        }
        let unusable = Policy {
            versions: vec![],
            ..a.clone()
        };
        assert_eq!(both(&unusable, &b), (order, order));
        let curves = Some(CryptoError::Tls(TlsError::PeerVerifierCurves));
        let refusing = Policy {
            refuse_256_bit_curves: true,
            ..b.clone()
        };
        assert_eq!(both(&a, &refusing), (curves, curves));
        let narrow = ruled(&[T::EcdsaNistp384Sha384], false);
        let set = Some(CryptoError::Tls(TlsError::IncompatiblePeerVerifier {
            expected: identity(&a).unwrap(),
            actual: identity(&narrow).unwrap(),
        }));
        assert_eq!(both(&a, &narrow), (set, set));
        let ruleless = Policy {
            peer_certificate_rule: None,
            ..a.clone()
        };
        let id = identity(&ruleless).unwrap();
        let no_rule = Some(CryptoError::Tls(TlsError::IncompatiblePeerVerifier {
            expected: id,
            actual: id,
        }));
        assert_eq!(both(&ruleless, &ruleless), (no_rule, no_rule));
    }

    fn pem_section(label: &str, der: &[u8]) -> String {
        pem::encode_config(
            &pem::Pem::new(label, der.to_vec()),
            pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
        )
    }

    #[test]
    fn client_config_completes_a_handshake_under_every_profile() {
        let mut completed = 0;
        for &profile in crate::Profile::ALL {
            for rule in [false, true] {
                let mut options = crate::Options::default();
                options.peer_certificates_match_profile = rule;
                let Ok(r) = crate::resolve(profile, options) else {
                    continue;
                };
                let case = format!("{profile} {options}");
                let a = r.keys[0];
                let issuers = crypto_profile::peer_certificate_rule(profile).issuer_keys;
                let ca = if a == S::MlDsa87 && issuers.ml_dsa.is_empty() {
                    r.keys[1]
                } else {
                    a
                };
                let side = || {
                    crate::test_support::issue(ca, CertificateKey::generate(&r, a).unwrap())
                        .unwrap()
                };
                let (server_pki, client_pki) = (side(), side());
                let roots = if completed == 0 {
                    roots_from_pem(pem_section("CERTIFICATE", &server_pki.ca).as_bytes()).unwrap()
                } else {
                    Arc::new(server_pki.roots.clone())
                };
                let checks_client =
                    client_cert_verifier_builder(Arc::new(client_pki.roots.clone()), &r.tls)
                        .unwrap()
                        .build()
                        .unwrap();
                let server = if rule {
                    strict_server_builder(&r.tls, checks_client).unwrap()
                } else {
                    server_builder(&r.tls)
                        .unwrap()
                        .with_client_cert_verifier(checks_client)
                }
                .with_cert_resolver(Arc::new(
                    rustls::sign::SingleCertAndKey::from(
                        r.certified_key(server_pki.chain.clone(), &server_pki.key)
                            .unwrap(),
                    ),
                ));
                for with_identity in [true, false] {
                    let identity = with_identity.then(|| {
                        r.certified_key(client_pki.chain.clone(), &client_pki.key)
                            .unwrap()
                    });
                    let verifier = server_cert_verifier_builder(roots.clone(), &r.tls)
                        .unwrap()
                        .build()
                        .unwrap();
                    let cfg = client_config(&r.tls, verifier, identity).unwrap();
                    assert_eq!(assert_key_shares(&cfg), Ok(()), "{case}");
                    assert_eq!(
                        assert_provider_matches(cfg.crypto_provider(), &r.tls),
                        Ok(()),
                        "{case}"
                    );
                    assert!(cfg.alpn_protocols.is_empty(), "{case}");
                    let want = if with_identity {
                        Ok(())
                    } else {
                        Err((true, rustls::Error::NoCertificatesPresented))
                    };
                    assert_eq!(
                        crate::test_support::drive_typed(cfg, server.clone()),
                        want,
                        "{case} {with_identity}"
                    );
                }
                completed += 1;
            }
        }
        let lacking = match crate::MODULE.line {
            crate::ModuleLine::AwsLcFips3 => 2,
            _ => 0,
        };
        assert_eq!(completed, 2 * crate::Profile::ALL.len() - lacking);
    }

    #[test]
    fn client_config_refuses_a_handle_from_another_policy() {
        let roots = p384_roots();
        let p = Policy {
            peer_certificate_rule: Some(PeerCertificateRuleId::Cnsa1),
            signature_schemes: vec![T::RsaPssSha384, T::EcdsaNistp384Sha384],
            ..one13(K::Secp384r1)
        };
        let config = |completion: &Policy, built: &Policy| {
            let handle = server_cert_verifier_builder(roots.clone(), built)
                .unwrap()
                .build()
                .unwrap();
            client_config(completion, handle, None).err()
        };
        let incompatible = |built: &Policy| {
            Some(CryptoError::Tls(TlsError::IncompatiblePeerVerifier {
                expected: identity(&p).unwrap(),
                actual: identity(built).unwrap(),
            }))
        };
        let ruleless = Policy {
            peer_certificate_rule: None,
            ..p.clone()
        };
        let narrow = Policy {
            signature_schemes: vec![T::EcdsaNistp384Sha384],
            ..p.clone()
        };
        let refusing = Policy {
            refuse_256_bit_curves: true,
            ..p.clone()
        };
        let kept = Policy {
            keep_scheme_order: true,
            ..p.clone()
        };
        assert_eq!(config(&p, &ruleless), incompatible(&ruleless));
        assert_eq!(config(&p, &narrow), incompatible(&narrow));
        assert_eq!(
            config(&p, &refusing),
            Some(CryptoError::Tls(TlsError::PeerVerifierCurves))
        );
        assert_eq!(
            config(&p, &kept),
            Some(CryptoError::Tls(TlsError::PeerVerifierSchemeOrder))
        );
        assert_eq!(config(&p, &p), None);
        assert_eq!(config(&ruleless, &ruleless), None);
    }

    #[derive(Debug)]
    struct NoPublicKey;

    impl SigningKey for NoPublicKey {
        fn choose_scheme(&self, _: &[rustls::SignatureScheme]) -> Option<Box<dyn Signer>> {
            None
        }

        fn algorithm(&self) -> rustls::SignatureAlgorithm {
            rustls::SignatureAlgorithm::ECDSA
        }
    }

    fn loaded_key(p: &Policy, pki: &crate::test_support::Pki) -> Arc<dyn SigningKey> {
        load_private_key(
            p,
            PrivateKeyDer::Pkcs8(pki.key.to_pkcs8_der().unwrap().to_vec().into()),
        )
        .unwrap()
    }

    #[test]
    fn client_config_refuses_an_identity_that_does_not_match() {
        let p = one13(K::Secp384r1);
        let roots = p384_roots();
        let pki = || crate::test_support::pki(S::EcdsaP384Sha384, S::EcdsaP384Sha384).unwrap();
        let (mine, theirs) = (pki(), pki());
        let config = |chain: Vec<CertificateDer<'static>>, key: Arc<dyn SigningKey>| {
            let handle = server_cert_verifier_builder(roots.clone(), &p)
                .unwrap()
                .build()
                .unwrap();
            client_config(
                &p,
                handle,
                Some(rustls::sign::CertifiedKey::new(chain, key)),
            )
            .err()
        };
        let mismatch = Some(CryptoError::Tls(TlsError::KeyMismatch));
        assert_eq!(
            config(mine.chain.clone(), loaded_key(&p, &theirs)),
            mismatch
        );
        assert_eq!(config(vec![], loaded_key(&p, &mine)), mismatch);
        assert_eq!(config(mine.chain.clone(), Arc::new(NoPublicKey)), mismatch);
        assert_eq!(config(mine.chain.clone(), loaded_key(&p, &mine)), None);
    }

    #[test]
    fn client_config_checks_the_verifier_then_the_policy_then_the_identity() {
        let p = one13(K::Secp384r1);
        let roots = p384_roots();
        let unusable = Policy {
            versions: vec![],
            ..p.clone()
        };
        let narrow = Policy {
            signature_schemes: vec![T::EcdsaNistp384Sha384],
            ..p.clone()
        };
        let handle = |built: &Policy| {
            server_cert_verifier_builder(roots.clone(), built)
                .unwrap()
                .build()
                .unwrap()
        };
        let pki = || crate::test_support::pki(S::EcdsaP384Sha384, S::EcdsaP384Sha384).unwrap();
        let (mine, theirs) = (pki(), pki());
        let wrong = rustls::sign::CertifiedKey::new(mine.chain.clone(), loaded_key(&p, &theirs));
        assert_eq!(
            client_config(&unusable, handle(&narrow), Some(wrong.clone())).err(),
            Some(CryptoError::Tls(TlsError::IncompatiblePeerVerifier {
                expected: identity(&p).unwrap(),
                actual: identity(&narrow).unwrap(),
            }))
        );
        assert_eq!(
            client_config(&unusable, handle(&p), Some(wrong)).err(),
            Some(CryptoError::PolicyEmpty(Family::Version))
        );
    }

    #[derive(Debug)]
    struct Refuses;

    impl PeerIdentity for Refuses {
        fn check(&self, _: &PeerLeaf<'_>) -> Result<(), rustls::Error> {
            Err(rustls::Error::General("not the expected peer".into()))
        }
    }

    #[test]
    fn client_config_keeps_the_handles_identity_check_and_crls() {
        let p = one13(K::Secp384r1);
        let path = |revoked| {
            crate::test_support::identity_pki(
                S::EcdsaP384Sha384,
                vec![rcgen::SanType::DnsName("localhost".try_into().unwrap())],
                vec![],
                revoked,
            )
            .unwrap()
        };
        let handshake = |pki: &crate::test_support::IdentityPki, verifier| {
            let server = server_builder(&p)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(pki.chain.clone(), pki.key.clone_key())
                .unwrap();
            crate::test_support::drive_typed(client_config(&p, verifier, None).unwrap(), server)
        };
        let builder = |pki: &crate::test_support::IdentityPki| {
            server_cert_verifier_builder(Arc::new(pki.roots.clone()), &p).unwrap()
        };
        let (good, revoked) = (path(false), path(true));
        assert_eq!(handshake(&good, builder(&good).build().unwrap()), Ok(()));
        assert_eq!(
            handshake(
                &good,
                builder(&good)
                    .with_peer_identity(Arc::new(Refuses))
                    .build()
                    .unwrap()
            ),
            Err((
                false,
                rustls::Error::General("not the expected peer".into())
            ))
        );
        assert_eq!(
            handshake(&revoked, builder(&revoked).build().unwrap()),
            Ok(())
        );
        assert_eq!(
            handshake(
                &revoked,
                builder(&revoked)
                    .with_crls(revoked.crls.clone())
                    .build()
                    .unwrap()
            ),
            Err((
                false,
                rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked)
            ))
        );
    }

    fn distinct_roots() -> [CertificateDer<'static>; 3] {
        std::array::from_fn(|_| {
            crate::test_support::identity_pki(S::EcdsaP384Sha384, vec![], vec![], false)
                .unwrap()
                .chain[1]
                .clone()
        })
    }

    fn loaded(pem: impl AsRef<[u8]>) -> Result<Vec<Vec<u8>>, CryptoError> {
        roots_from_pem(pem.as_ref()).map(|r| subjects(&r))
    }

    fn subjects(roots: &rustls::RootCertStore) -> Vec<Vec<u8>> {
        roots
            .subjects()
            .iter()
            .map(|s| s.as_ref().to_vec())
            .collect()
    }

    fn added(ders: &[CertificateDer<'static>]) -> Vec<Vec<u8>> {
        let mut roots = rustls::RootCertStore::empty();
        for der in ders {
            roots.add(der.clone()).unwrap();
        }
        subjects(&roots)
    }

    const X509_TEXT: &str = "\
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            5c:0e:7d:2a:9b:41:6f:13:88:e2:04:c7:19:fa:3d:60:21:b8:44:0d
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: CN=crypto-profile identity CA
        Validity
            Not Before: Jan  1 00:00:00 1975 GMT
            Not After : Jan  1 00:00:00 4096 GMT
        Subject: CN=crypto-profile identity CA
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
                pub:
                    04:1f:8b:3c:5d:72:a9:e4:06:bb:91:2e:c8:47:f0:
                    6a:d3:15:9e:72:08:cc:41:b6:5f:e9:23:7a:90:14:
                ASN1 OID: secp384r1
                NIST CURVE: P-384
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE
    Signature Algorithm: ecdsa-with-SHA384
    Signature Value:
        30:65:02:30:4a:91:0e:7b:c3:58:2f:d6:11:a4:e9:70:3c:85:
        b2:1d:f6:48:93:0a:ce:57:e2:19:6b:a0:34:d8:7f:c5:12:9b:
";

    #[test]
    fn roots_from_pem_loads_every_certificate() {
        let ders = distinct_roots();
        let [a, b, c] = ders.each_ref().map(|d| pem_section("CERTIFICATE", d));
        let (one, all) = (added(&ders[..1]), added(&ders));
        assert_eq!(all.len(), 3);
        assert_ne!(all[0], all[1]);
        assert_eq!(loaded(&a), Ok(one.clone()));
        assert_eq!(loaded(format!("{a}{b}{c}")), Ok(all.clone()));
        let commented = format!(
            "# --- Begin corporate roots ---\n---\n{a}\n{X509_TEXT}{b}\
             # --- End of corporate roots ---\n{c}---\n"
        );
        assert_eq!(loaded(&commented), Ok(all.clone()));
        assert_eq!(
            loaded(format!("{a}{b}{c}").replace('\n', "\r\n")),
            Ok(all.clone())
        );
        assert_eq!(
            loaded(format!("{a}{b}{c}").replace('\n', "\r")),
            Ok(all.clone())
        );
        let spaced = a.replace(
            "-----BEGIN CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE----- \n",
        );
        assert_ne!(spaced, a);
        assert_eq!(loaded(&spaced), Ok(one.clone()));
        assert_eq!(loaded(a.trim_end()), Ok(one.clone()));
        let leaf = crate::test_support::identity_pki(S::EcdsaP384Sha384, vec![], vec![], false)
            .unwrap()
            .chain[0]
            .clone();
        assert_eq!(
            loaded(pem_section("CERTIFICATE", &leaf)),
            Ok(added(&[leaf]))
        );
        for text in [
            "A".repeat(59),
            "ab+-".repeat(15),
            format!(" {} ", "A".repeat(59)),
            "=".repeat(64),
            "/".repeat(64),
        ] {
            assert_eq!(
                loaded(format!("{a}{text}\n{b}")),
                Ok(added(&ders[..2])),
                "{text}"
            );
        }
    }

    fn certificate_padded(padded: bool) -> CertificateDer<'static> {
        (0..100)
            .map(|_| {
                crate::test_support::pki(S::EcdsaP384Sha384, S::EcdsaP384Sha384)
                    .unwrap()
                    .ca
            })
            .find(|der| (der.len() % 3 != 0) == padded)
            .unwrap()
    }

    #[test]
    fn roots_from_pem_refuses_what_it_cannot_load() {
        let ders = distinct_roots();
        let [a, b, c] = ders.each_ref().map(|d| pem_section("CERTIFICATE", d));
        let begin = "-----BEGIN CERTIFICATE-----\n";
        let end = "-----END CERTIFICATE-----\n";
        let count = |pem: &[u8]| roots_from_pem(pem).map(|r| r.len());
        let text = |pem: &str| count(pem.as_bytes());
        let empty = Err(CryptoError::Tls(TlsError::RootBundleEmpty));
        let entry = |index| Err(CryptoError::Tls(TlsError::RootBundleEntry { index }));
        for input in ["", "hello\n", "# roots\n# none yet\n"] {
            assert_eq!(text(input), empty, "{input:?}");
        }
        for label in [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "PUBLIC KEY",
            "X509 CRL",
            "CERTIFICATE REQUEST",
        ] {
            let other = pem_section(label, &ders[1]);
            assert_eq!(text(&other), entry(0), "{label}");
            assert_eq!(text(&format!("{a}{other}")), entry(1), "{label}");
        }
        let trusted = pem_section("TRUSTED CERTIFICATE", &ders[1]);
        assert_eq!(text(&format!("{a}{trusted}{c}")), entry(1));
        assert_eq!(text(&format!("\u{feff}{a}{b}")), entry(0));
        let middle = |damaged: &str| text(&format!("{a}{damaged}{c}"));
        assert_eq!(middle(&b.replace(begin, &format!(" {begin}"))), entry(1));
        assert_eq!(text(&format!("{a}{}", b.replace(end, ""))), entry(1));
        assert_eq!(text(&format!("{a}{}", &b[..200])), entry(1));
        for padded in [true, false] {
            let first = pem_section("CERTIFICATE", &certificate_padded(padded));
            assert_eq!(
                text(&format!("{}{b}", first.replace(end, ""))),
                entry(0),
                "{padded}"
            );
        }
        for (damage, damaged) in [
            ("BEGIN, four dashes", b.replace("-----BEGIN", "----BEGIN")),
            ("BEGIN, a tab", b.replace("BEGIN CERT", "BEGIN\tCERT")),
            ("BEGIN, lower case", b.replace("-----BEGIN", "-----begin")),
            ("BEGIN, missing", b.replace(begin, "")),
            ("END, four dashes", b.replace("-----END", "----END")),
            (
                "both, four dashes",
                b.replace("-----BEGIN", "----BEGIN")
                    .replace("-----END", "----END"),
            ),
            (
                "both, en dashes",
                b.replace("-----", "\u{2013}\u{2013}\u{2013}\u{2013}\u{2013}"),
            ),
            (
                "both, em dashes",
                b.replace("-----", "\u{2014}\u{2014}\u{2014}\u{2014}\u{2014}"),
            ),
            (
                "both, a no-break space",
                b.replace("-----B", "-----\u{a0}B")
                    .replace("-----E", "-----\u{a0}E"),
            ),
            (
                "both, misspelled",
                b.replace("-----BEGIN", "-----BEGN")
                    .replace("-----END", "-----EDN"),
            ),
            ("both, removed", b.replace(begin, "").replace(end, "")),
            (
                "END, another label",
                b.replace("END CERTIFICATE", "END PUBLIC KEY"),
            ),
            ("empty body", format!("{begin}{end}")),
            ("invalid base64", format!("{begin}!!!!\n{end}")),
            ("not a certificate", format!("{begin}AAAA\n{end}")),
            (
                "one more byte",
                pem_section("CERTIFICATE", &[ders[1].as_ref(), &[0]].concat()),
            ),
            ("a stray END", end.to_string()),
            ("a 60-column line", format!("{}\n", "A".repeat(60))),
            (
                "an indented 60-column line",
                format!("  {}\t\n", "ab+/".repeat(15)),
            ),
            ("a NUL", "# x\0y\n".to_string()),
        ] {
            assert_ne!(damaged, b, "{damage}");
            assert_eq!(middle(&damaged), entry(1), "{damage}");
        }
        let utf16: Vec<u8> = b
            .replace('\n', "\r\n")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(count(&[a.as_bytes(), &utf16].concat()), entry(1));
        assert_eq!(text(&format!("{}{b}", &a[60..])), entry(0));
        assert_eq!(text(&format!("{a}{begin}{c}")), entry(1));
        let hash = "0123456789abcdef".repeat(4);
        assert_eq!(text(&format!("# sha256:\n{hash}\n{a}")), entry(0));
    }
}
