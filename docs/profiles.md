# Profiles

A profile is an algorithm set, not a validation claim. It names the protocol versions, cipher suites, key-exchange groups, handshake signature schemes and key algorithms a text admits, and, outside TLS, its message authentication codes (section 10), key-derivation functions (section 11), key-agreement curves (section 12), AEADs (section 13), hash functions (section 14), signatures (section 15), key encapsulation (section 16) and key transport (section 17). Whether the running module is validated for that set is a separate call, `assert_module_approves` for what `resolve` returns and `assert_admitted_approved` for the families outside TLS a caller names, each of which fails closed; on the 4.x module it fails today, because a cell is `Approved` only where a published security policy lists it, and under `kcmvp` it always fails, because the crate knows of no KCMVP validation for any module it links (section 6).

The profiles are 0.x API: their names and contents may change before 1.0. The contents below match the constants in `crypto-profile/src/profile.rs`, whose doc comments carry each entry's citation.

## 1. Using a profile

```rust
use crypto_profile_awslc4 as crypto;
use crypto::rustls::ServerConfig;
use crypto::rustls::pki_types::CertificateDer;
use crypto::rustls::sign::SingleCertAndKey;
use crypto::{Options, Profile, assert_module_approves, resolve, tls};
use std::sync::Arc;

fn server(
    name: &str,
    chain: Vec<CertificateDer<'static>>,
    key: &tls::CertificateKey,
) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    let profile: Profile = name.parse()?;
    let mut options = Options::default();
    options.pq_key_exchange_required = true;
    let r = resolve(profile, options)?;
    assert_module_approves(&r)?;
    let certified = r.certified_key(chain, key)?;
    Ok(tls::server_builder(&r.tls)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))))
}
```

- **Module approval.** The example returns every refusal from `assert_module_approves`: `NoKcmvpValidation` for `kcmvp`, before any other check; `NotFips` when the module is not in FIPS mode, `PolicyEmpty` when a family is empty, and `NotApproved` for a cell that is not `Approved`. Today it refuses `kcmvp` with `NoKcmvpValidation` and every other profile with `NotApproved`, on both lines (section 6; [decision 0019](decisions/0019-protocol-version-needs-its-kdf-cvl.md); [decision 0025](decisions/0025-kcmvp-profile.md)), so this example builds no configuration on either line. That is the behaviour a deployment with a validation obligation needs.
- **This side's certificate and key.** `Resolved::certified_key` refuses a key the profile does not admit (`KeyNotInProfile`) and a chain whose end-entity certificate does not carry the key (`TlsError::KeyMismatch`). The key it returns signs only with a scheme that is both in the peer's offer and in the policy's `signature_schemes`; when none is, a server's handshake fails and a client sends an empty Certificate, which fails the handshake only if the server requires client authentication. Under `cnsa1`, an RSA-3072 key offered RSA-PSS with SHA-512 and SHA-384 signs with SHA-384 (test `a_certified_key_signs_only_with_a_scheme_the_profile_lists`). A key installed through the builder's `with_single_cert` or `with_client_auth_cert` has its schemes narrowed the same way, but its algorithm is not checked. A client installs its certificate the same way, with `with_client_cert_resolver`. The key is a `tls::CertificateKey`, made with `tls::CertificateKey::generate(&r, alg)` or imported with `CertificateKey::from_pkcs8_der(&r, alg, der)`, which admit it against the TLS key list, not the profile's signatures outside TLS (section 15). So every TLS key of every profile is made under that profile, among them `bsi`'s ECDSA keys, though `bsi`'s signatures are RSA-PSS only, and ECDSA P-521 with SHA-384 under `preferred` and `fips1403`. The key has no `sign`; it signs through the TLS key provider with the policy's TLS schemes, and its PKCS#8 export is the private key, which imports as a `signature::KeyPair` only under an `Admitted` whose signatures admit the algorithm ([decision 0016](decisions/0016-tls-certificate-keys.md), residuals 2 and 4). `certified_key` admits it again, because a key made under one `Resolved` can be presented under another.

### Report-only use

A deployment with no validation obligation can log the `NotApproved` refusal, or `NoKcmvpValidation` under `kcmvp`, and go on, while still returning every other refusal. Use this only there: the profile's algorithm set still governs every connection, but nothing then says the module is approved for it.

```rust
use crypto_profile_awslc4::{CryptoError, Resolved, assert_module_approves};

fn report_approval(r: &Resolved) -> Result<(), CryptoError> {
    match assert_module_approves(r) {
        Ok(()) => Ok(()),
        Err(e @ (CryptoError::NotApproved { .. } | CryptoError::NoKcmvpValidation)) => {
            eprintln!("{} ({}): {e}", r.profile, r.options);
            Ok(())
        }
        Err(e) => Err(e),
    }
}
```

### Notes

- **What to log.** `Resolved` carries the `profile` and `options` it was resolved with, beside the `tls` policy and the admitted `keys`. Log these alongside `excluded`, which records the module-line entries omitted after Options.
- **`Resolved`'s fields are public.** They are what `resolve` produced. A caller who changes them owns the result: `profile`, `options` and `excluded` then no longer describe `tls` and `keys`. `Resolved` is `#[non_exhaustive]`: outside the crate it comes only from `resolve`, and its fields can be reassigned.
- **Names are matched exactly.** `Profile::from_str` accepts `unrestricted`, `preferred`, `cnsa2`, `cnsa1`, `bsi`, `fips1403`, `fips1402` and `kcmvp`, and nothing else: no trimming and no case folding, so `"fips1403\n"`, `" bsi"` and `"FIPS1403"` are refused with `ParseProfileError` naming the input.
- **No silent exclusions (amended 2026-10-29).** Resolution intersects the published set with module-line availability after Options. `Resolved::excluded` records each unavailable entry in versions, suites, groups, schemes, keys order, preserving preference order. Options-only removals are not line exclusions. Scheme and key ML-DSA are separate tagged entries. Approval never filters this set. Any family left empty is refused with `CryptoError::EmptyProfile` in the same family order. Direct operations still refuse unavailable algorithms with `CryptoError::Unavailable`. See [decision 0006](decisions/0006-per-line-profile-resolution.md). This is `resolve`'s rule for the TLS families and keys; families outside TLS are admitted by `admit`, which never refuses (sections 10 to 17).
- **Profiles mix per connection.** Each `Resolved` carries its own `tls::Policy`, so one process can run a `preferred` server and a `fips1402` client side by side. `tls::Policy` stays public, built from `Policy::default()` with its fields set; a profile is the main way in, not the only one.
- **rustls's FIPS classification.** `fips::assert_fips_client_config` and `fips::assert_fips_server_config` pass for a client and a server configuration built from every profile except `unrestricted`, which carries X25519 on its own and ChaCha20-Poly1305 (test `rustls_classifies_every_profile_but_unrestricted_as_fips`, which checks both sides). `kcmvp` passes them too: the classification is rustls's FIPS one and says nothing about KCMVP (section 6). A FIPS-classified profile that enables TLS 1.2 requires Extended Master Secret from its peer.

## 2. The option: post-quantum key exchange required

`pq_key_exchange_required`, set on `Options::default()`, narrows any profile:

- **Key exchange only.** It keeps only the pure ML-KEM and hybrid groups (`KxGroup::is_post_quantum`). Signatures are not narrowed: post-quantum signatures in TLS wait for composite certificates (section 4, item 7).
- **TLS 1.3 only.** TLS 1.2 has no post-quantum group, so the option removes TLS 1.2, its cipher suites, and the RSA PKCS#1 v1.5 handshake schemes, which only TLS 1.2 uses.
- **Three profiles become empty.** `bsi`, `cnsa1` and `fips1402` list no post-quantum group, so with the option `resolve` refuses each with `EmptyProfile`, family key-exchange groups. `cnsa1` follows CNSA 1.0, which names no post-quantum algorithm; `bsi`'s edition lists no hybrid group (section 4, item 3); FIPS 140-2 Annex A and Annex D name no ML-KEM.

| Profile | With the option |
|---|---|
| `unrestricted` | MLKEM1024, SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768; TLS 1.3 and its three suites; eight schemes and nine keys on 4.x; seven schemes and eight keys on 3.x |
| `preferred` | MLKEM1024, SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768; otherwise unchanged apart from the 3.x ML-DSA exclusions |
| `cnsa2` | unchanged |
| `cnsa1`, `bsi`, `fips1402` | refused: `EmptyProfile`, key-exchange groups |
| `fips1403` | MLKEM1024, SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768; TLS 1.3 and its two suites; seven schemes and eight keys on 4.x; six schemes and seven keys on 3.x |
| `kcmvp` | SecP256r1MLKEM768; TLS 1.3 and its two suites; two schemes and one key, on both lines |

### Contents by module line

The tables below describe the published sets and the complete 4.x results. On 3.x, apply these differences after Options; all other entries and their order stay identical. This is resolution of the published set against availability, without changing its governing text or claiming approval.

| Profile | 4.x | 3.x |
|---|---|---|
| `unrestricted`, `preferred`, `fips1403` | Full lists; `excluded` empty | Omit only ML-DSA-87 from schemes and keys; `excluded = [Algorithm::Scheme(TlsSignatureScheme::MlDsa87), Algorithm::Signature(SignatureAlgorithm::MlDsa87)]` |
| `cnsa2` | Full lists; `excluded` empty | Refused: `EmptyProfile`, signature schemes, with either Options value |
| `cnsa1`, `bsi`, `fips1402`, `kcmvp` | Full lists; `excluded` empty | Same lists and empty `excluded` |

The three existing post-quantum-option refusals remain on both lines. Resolving `fips1403` on 3.x does not mean `assert_module_approves` passes, unmodified or narrowed: TLS 1.3 and hybrid group cells are `Unverified`, and TLS 1.2 is `NotApproved` ([decision 0019](decisions/0019-protocol-version-needs-its-kdf-cvl.md)). Inspect `Resolved::excluded` after successful resolution; a refusal returns no `Resolved`. Across the sixteen profile and post-quantum-option cases, thirteen resolve on 4.x and eleven on 3.x.

## 3. The profiles

Every list is in preference order. Schemes are the handshake signature schemes a side accepts from its peer and signs with; keys are the TLS certificate key algorithms `admit_key` admits. Signatures outside TLS are a separate list (section 15), and so is key transport (section 17). "PKCS#1" means RSASSA-PKCS1-v1_5, which rustls uses on TLS 1.2 only.

### `unrestricted`

**Governing text:** `GoverningText::CrateRecommendation`. Not a government profile: it is every algorithm in the crate's inventory, post-quantum key exchange first.

| Family | Contents |
|---|---|
| Versions | TLS 1.3, TLS 1.2 |
| Groups | MLKEM1024, SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, secp384r1, secp256r1, x25519 |
| Suites | TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256; ECDHE-ECDSA and ECDHE-RSA with AES-256-GCM, AES-128-GCM and ChaCha20-Poly1305 |
| Schemes | mldsa87, ecdsa_secp384r1_sha384, ecdsa_secp256r1_sha256, ecdsa_secp521r1_sha512, ed25519, rsa_pss_rsae_sha384, _sha512, _sha256, rsa_pkcs1_sha384, _sha512, _sha256 |
| Keys | MlDsa87, EcdsaP384Sha384, EcdsaP256Sha256, EcdsaP521Sha512, EcdsaP521Sha384, Ed25519, Rsa3072Sha384, Rsa4096Sha384, Rsa2048Sha384 |

It differs from `fips1403` only in TLS: X25519 on its own, the ChaCha20-Poly1305 suites, and the Ed25519 scheme and key. rustls does not classify a configuration built from it as FIPS.

### `preferred`

**Governing text:** `GoverningText::CrateRecommendation`. Not a government profile. The strictest current reading it follows is the ASD ISM; edition and hash: [sources](sources.md).

`preferred` is the crate's recommendation: post-quantum first, TLS 1.3 only, and nothing a FIPS 140-3 or allied boundary would reject, the strictest current reading being ASD's ISM. So it excludes X25519 on its own, ChaCha20 and Ed25519.

"ISM" below is ASD, *Information security manual, Guidelines for cryptography*, December 2026; pages are its footers. `preferred` follows the ISM's SECRET-level controls. The ISM's TOP SECRET controls are stricter, and `preferred` does not meet them: they exclude P-256 for ECDH and ECDSA (ISM-1762, ISM-1764, p. 8), AES-128 (ISM-1770, p. 11) and SHA-256 (ISM-1768, p. 11). Its controls for NC, OFFICIAL: Sensitive and PROTECTED (applicability NC, OS, P) are looser: RSA from 2048 bits (ISM-0476, p. 10), any SP 800-186 curve of at least 224 bits (ISM-0474, ISM-0475, p. 8), SHA-224 (ISM-1766, p. 11).

| Family | Contents | Source |
|---|---|---|
| Versions | TLS 1.3 | ISM-1139, p. 19 |
| Groups | MLKEM1024, SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, secp384r1, secp256r1 | ISM-1995, p. 10; hybrids: ISM p. 12, ISM-1996, p. 13, FIPS 140-3 IG D.S Scenario 2 and Additional Comment 8a; curves: ISM-1446, p. 7, ISM-0474 and ISM-1761, p. 8 |
| Suites | TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256 | ISM-1369, p. 20; ISM-1769, p. 11 |
| Schemes | mldsa87, ecdsa_secp384r1_sha384, ecdsa_secp256r1_sha256, ecdsa_secp521r1_sha512, rsa_pss_rsae_sha384, _sha512, _sha256 | ISM-1991, p. 9; ISM-1763, p. 8; ISM-1765, p. 10; ISM-1374, p. 20 |
| Keys | MlDsa87, EcdsaP384Sha384, EcdsaP256Sha256, EcdsaP521Sha512, EcdsaP521Sha384, Rsa3072Sha384, Rsa4096Sha384 | ISM-1991, p. 9; ISM-1763, p. 8; ISM-1765, p. 10; ISM-1767, p. 11 |

Exclusions and their reasons:

- **TLS 1.2:** the ISM requires the latest TLS version (ISM-1139, p. 19).
- **X25519 on its own:** FIPS 140-3 IG C.K Resolution 5 (p. 160) does not approve X25519 for key agreement. Inside the X25519MLKEM768 hybrid it is allowed, as the non-ML-KEM component (IG D.S Scenario 2).
- **ChaCha20-Poly1305:** AES is the ISM's only approved symmetric algorithm (p. 6), and SP 800-140C r2 §6.1 (p. 2) precludes every security function its §6.2 list does not name; ChaCha20 is not on that list.
- **Ed25519:** EdDSA is not on the ISM's list of approved asymmetric algorithms (pp. 5-6).
- **RSA PKCS#1 v1.5 handshake schemes:** TLS 1.3 forbids them in handshake signatures (RFC 8446 §4.2.3).
- **RSA 2048 keys:** the ISM's SECRET-level minimum is 3072 bits (ISM-1765, p. 10).
- **Hybrid groups are admitted, though the ISM does not recommend them:** "The use of post-quantum traditional hybrid schemes is not recommended; however, it is not prohibited" (p. 12). Each hybrid has an approved ML-KEM component, which is what ISM-1996 (p. 13) requires: ML-KEM-1024 in SecP384r1MLKEM1024, ML-KEM-768 in the other two.

### `cnsa2`

**Governing text:** CNSSP 15 (December 2024), Annex B, pp. B-1 to B-2: the CNSA 2.0 algorithm set. Edition and hash: [sources](sources.md).

| Family | Contents |
|---|---|
| Versions | TLS 1.3 |
| Groups | MLKEM1024 |
| Suites | TLS_AES_256_GCM_SHA384 |
| Schemes | mldsa87 |
| Keys | MlDsa87 |

The Annex B ¶1 table (pp. B-1 to B-2) lists, as general-purpose algorithms, AES with 256-bit keys, ML-KEM-1024, ML-DSA-87, and SHA-384 or SHA-512; as algorithms allowed in specific applications, LMS and XMSS for signatures of software and firmware, and SHA3-384 or SHA3-512 for internal hardware functionality only. `cnsa2` implements the table's entries that apply to TLS: ML-KEM-1024 for key establishment, ML-DSA-87 for handshake signatures and keys, and AES-256 with SHA-384 in its one suite. TLS 1.3 defines no cipher suite with SHA-512 (RFC 8446 §B.4), so the TLS lists do not use SHA-512; the HMAC, HKDF and hash lists do (sections 10, 11 and 14). **The TLS 1.3 mapping is the crate's.** No CNSA 2.0 TLS profile is published: CNSSP 15 says "RFC 9206 and RFC 9151 still apply for protocol guidance, but will need to be updated for CNSA 2.0 algorithms" (¶8a, footnote 1, p. 5). TLS 1.2 is excluded because its key exchange is ECDHE or FFDHE (RFC 8422, RFC 7919), and ML-KEM-1024 is the set's only key establishment. The post-quantum key-exchange option changes nothing.

- **Peer certificates:** With `Options::peer_certificates_match_profile` off, the baseline chain algorithms apply, less those `Options::refuse_256_bit_curves` removes. Turn it on to enforce the profile rule (section 9).

### `cnsa1`

**Governing text:** CNSSP 15 (20 October 2016), Annex B (p. B-1), for the algorithms; RFC 9151 (April 2022), the CNSA Suite profile for TLS 1.2 and 1.3. § references below are RFC 9151's. Editions and hashes: [sources](sources.md).

`cnsa1` is a **transition profile** for CNSA 1.0 counterparts. CNSSP 15 (December 2024) ¶18 (p. 8) sets the dates: CNSA 1.0 algorithms "are acceptable in all products through 31 December 2025"; from 1 January 2027, CNSA 2.0 algorithms "will be required in all new products and services" unless excepted or waived; and "CNSA 2.0 algorithms are mandated for all protocol use by 31 December 2031".

| Family | Contents | Source |
|---|---|---|
| Versions | TLS 1.3, TLS 1.2 | §5 |
| Groups | secp384r1 | §5.1, §7 |
| Suites | TLS_AES_256_GCM_SHA384; TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 | §7; §6 |
| Schemes | ecdsa_secp384r1_sha384, rsa_pss_rsae_sha384, rsa_pkcs1_sha384 (TLS 1.2 only) | §6.2, §7.1 |
| Keys | EcdsaP384Sha384, Rsa3072Sha384, Rsa4096Sha384 | §5.1, §5.2 |

> **¶2b, near-term allowance (opt-in).** CNSSP 15 (2016) Annex B ¶2b (p. B-2) lets deployments that protect only UNCLASSIFIED NSS data, or that separate communities of interest, keep SHA-256 "in the near term". `Options::cnsa1_unclassified_nss` admits HMAC-SHA256, HKDF-SHA256 and SHA-256 hashing under `cnsa1` on those terms, and only for those systems, RSA-2048 signatures with SHA-384, and RSA-2048 OAEP key transport with SHA-384, as ¶2b lets them "continue to use RSA … at the 2048 bit level"; the caller makes the claim by setting it. It is off by default, ignored by every other profile, and covers message authentication, key derivation, hashing, signatures and key transport outside TLS only (sections 10, 11, 14, 15 and 17); it widens no TLS list. The key-transport reading is a current maintainer ruling ("For now, yes. Later? Maybe not.") that may be revisited ([decision 0022](decisions/0022-rsa-oaep.md)). `cnsa1` retires when the transition to `cnsa2` completes, and the option with it.

What RFC 9151 names and the stack does not implement is in section 4 (item 2): RSA key transport in TLS, which §5.2 says MUST be supported for TLS 1.2 (outside TLS, `cnsa1` admits RSA-OAEP, section 17); and `TLS_RSA_WITH_AES_256_GCM_SHA384`, `TLS_DHE_RSA_WITH_AES_256_GCM_SHA384` and the ffdhe groups, which are options in "at least one of" lists (§6, §7). RFC 9151 makes Extended Master Secret a SHOULD (§6.1); rustls requires it on TLS 1.2 here, because a configuration built from `cnsa1` is FIPS-classified.

- **Peer certificates:** With `Options::peer_certificates_match_profile` off, the baseline chain algorithms apply, less those `Options::refuse_256_bit_curves` removes. Turn it on to enforce the profile rule (section 9).

### `bsi`

**Governing text:** BSI TR-02102-2 (TLS) and TR-02102-1, version 2026-01. Edition and hash: [sources](sources.md).

| Family | Contents | Source |
|---|---|---|
| Versions | TLS 1.3, TLS 1.2 | TR-02102-2 §3.2, Table 2 |
| Groups | secp384r1, secp256r1 | TR-02102-2 Table 10 (TLS 1.3), Table 6 (TLS 1.2) |
| Suites | TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256; ECDHE-ECDSA and ECDHE-RSA with AES-256-GCM and AES-128-GCM | TR-02102-2 §3.4.4, Table 13; §3.3.1.1, Table 3 |
| Schemes | ecdsa_secp384r1_sha384, ecdsa_secp256r1_sha256, ecdsa_secp521r1_sha512, rsa_pss_rsae_sha384, _sha512, _sha256 | TR-02102-2 §3.4.3, Table 11; for TLS 1.2, the Table 7 note |
| Keys | EcdsaP384Sha384, EcdsaP256Sha256, EcdsaP521Sha512 | TR-02102-2 Table 12, Table 14 |

Exclusions and their reasons:

- **RSA keys and the PKCS#1 v1.5 schemes:** the crate's RSA TLS keys sign their certificate requests with PKCS#1 v1.5, which the 2026-01 edition discontinues after 2025 (TR-02102-2 Table 7 and Table 12 notes). Outside TLS, `bsi` admits RSA-PSS (section 15).
- **EcdsaP521Sha384:** TR-02102-2 Table 12 pairs P-521 with SHA-512.
- **ML-DSA:** TR-02102-1 §5.3.4 admits ML-DSA only in combination with a classical signature.
- **The hybrid groups:** the edition does not list them (section 4, item 3).
- **X25519, Ed25519 and ChaCha20-Poly1305:** neither TR names them.

TLS 1.2 is admitted to the end of 2031 (TR-02102-2 Table 2). The profile moves when BSI publishes a new edition.

- **Peer certificates:** With `Options::peer_certificates_match_profile` off, the baseline chain algorithms apply, less those `Options::refuse_256_bit_curves` removes. Turn it on to enforce the profile rule (section 9).

### `fips1403`

**Governing text:** NIST SP 800-140C r2 and SP 800-140D r2, with the CMVP lists (updated 21 August 2026); the FIPS 140-3 Implementation Guidance (August 2026), IG C.K, D.Q and D.S; NIST SP 800-52r2; NIST SP 800-131A r2. The set a FIPS 140-3 boundary approves under the published texts. Editions and hashes: [sources](sources.md).

| Family | Contents |
|---|---|
| Versions | TLS 1.3, TLS 1.2 |
| Groups | MLKEM1024, SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, secp384r1, secp256r1 |
| Suites | TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256; ECDHE-ECDSA and ECDHE-RSA with AES-256-GCM and AES-128-GCM |
| Schemes | mldsa87, ecdsa_secp384r1_sha384, ecdsa_secp256r1_sha256, ecdsa_secp521r1_sha512, rsa_pss_rsae_sha384, _sha512, _sha256, rsa_pkcs1_sha384, _sha512, _sha256 |
| Keys | MlDsa87, EcdsaP384Sha384, EcdsaP256Sha256, EcdsaP521Sha512, EcdsaP521Sha384, Rsa3072Sha384, Rsa4096Sha384, Rsa2048Sha384 |

- **Versions and suites:** SP 800-52r2 §3.1 (p. 8), §3.3.1.1.1-2 (pp. 16-17), §3.3.1.2 (p. 19), §4.1 (p. 33). TLS 1.2 requires Extended Master Secret (IG D.Q, pp. 220-221); rustls enforces it for a FIPS-classified configuration.
- **Groups:** ML-KEM-1024, CMVP SP 800-140D list §6.2.10 and IG D.S Scenario 1 (p. 223); the hybrids SecP384r1MLKEM1024, X25519MLKEM768 and SecP256r1MLKEM768, IG D.S Scenario 2 and Additional Comment 8a (pp. 223-226), which name exactly these three. The profile names what IG D.S allows; no module's policy claims Scenario 2, so their cells are `Unverified` ([decision 0020](decisions/0020-4x-security-policies-and-handling.md) §4); the NIST curves, SP 800-56A r3 Appendix D, Table 24 (p. 132).
- **Signatures:** ECDSA and ML-DSA, CMVP SP 800-140C list §6.2.3.1; RSA-PSS and PKCS#1 v1.5 with SHA-256, 384 and 512 and RSA 2048 to 4096, FIPS 186-5 §5.1 and §5.4, IG C.F (pp. 142-143), SP 800-131A r2 Table 2 (p. 9).
- **EcdsaP521Sha384:** FIPS 186-5 §6.1.1 (p. 21) says "A hash function that provides a lower security strength than is associated with the bit length of n shall not be used", and §6.4 (pp. 23-24) that it "ordinarily should not be used". The TLS key list keeps the key: a P-521 TLS key signs its handshakes with `ecdsa_secp521r1_sha512`, and SHA-384 names only its certificate request's signature. Outside TLS, `fips1403` refuses the pairing (section 15).
- **Excluded:** X25519 on its own (IG C.K Resolution 5, p. 160); ChaCha20-Poly1305 (SP 800-140C r2 §6.1, which precludes every function the §6.2 list does not name; SP 800-52r2 §3.3.1.2); the Ed25519 scheme and key (SP 800-52r2 §3.2, p. 9, and Table 3-1, pp. 10-11, and Table 4-1, p. 34, name RSA and ECDSA certificates and signatures, not EdDSA; [decision 0018](decisions/0018-chain-verification-follows-capability.md)). Outside TLS, FIPS 186-5 governs and `fips1403` admits Ed25519 (section 15).
- **ML-DSA-87 in TLS:** SP 800-52r2 predates FIPS 204 and names no ML-DSA; the scheme and key stay, as in `preferred` and `cnsa2` (decision 0018, residual 1).
- **Peer certificates:** With `Options::peer_certificates_match_profile` off, the baseline chain algorithms apply, less those `Options::refuse_256_bit_curves` removes. Turn it on to enforce the profile rule (section 9).

### `fips1402`

**Governing text:** FIPS 140-2 Annex A and Annex D (2021); FIPS 186-4; NIST SP 800-131A r2; NIST SP 800-52r2. The set a FIPS 140-2 boundary approved, for peers whose boundary is 140-2. Editions and hashes: [sources](sources.md).

| Family | Contents |
|---|---|
| Versions | TLS 1.3, TLS 1.2 |
| Groups | secp384r1, secp256r1 |
| Suites | as `fips1403` |
| Schemes | ecdsa_secp384r1_sha384, ecdsa_secp256r1_sha256, ecdsa_secp521r1_sha512, rsa_pss_rsae_sha384, _sha512, _sha256, rsa_pkcs1_sha384, _sha512, _sha256 |
| Keys | EcdsaP384Sha384, EcdsaP256Sha256, EcdsaP521Sha512, EcdsaP521Sha384, Rsa3072Sha384, Rsa4096Sha384, Rsa2048Sha384 |

- **Versions and suites:** SP 800-52r2 §3.1, §3.3.1.1.1-2, §3.3.1.2; the TLS 1.3 key schedule is Annex D item 11 (RFC 8446 §7.1).
- **Groups:** Annex D item 3 (SP 800-56A r3), Table 24.
- **Signatures:** FIPS 186-4 (Annex A, p. 2), §§5.4–5.5 (pp. 23–24), Appendix D.1.2; SP 800-131A r2 Table 2 (p. 9). ECDSA keys, FIPS 186-4 §6.4 (pp. 29-30); RSA 2048 and 3072, FIPS 186-4 §5.1 (p. 22); RSA 4096, FIPS 140-2 IG A.14 (p. 221).
- **EcdsaP521Sha384:** FIPS 186-4 §6.4 (p. 30) says a hash weaker than the curve "ordinarily should not be used"; its "shall not" sentence (§6.1.1, pp. 27-28) is in its domain-parameter text. `fips1402` admits the pairing, outside TLS too (section 15).
- **Excluded:** ML-KEM and the hybrids (Annex A; Annex D items 12 and 13, which name SP 800-56C Revision 1 (April 2018) and the original SP 800-56C (November 2011), not the hybrid rule of Revision 2); X25519 (not in SP 800-56A r3 Table 24); Ed25519 and ML-DSA (Annex A); ChaCha20-Poly1305 (Annex A).
- **Peer certificates:** With `Options::peer_certificates_match_profile` off, the baseline chain algorithms apply, less those `Options::refuse_256_bit_curves` removes. Turn it on to enforce the profile rule (section 9).

### `kcmvp`

**`kcmvp` is not a KCMVP validation.** It is an algorithm set: what the Korean texts below approve, less what the crate does not implement. The crate has found no evidence that either AWS-LC FIPS module holds a KCMVP validation, so `assert_module_approves` and `assert_admitted_approved` always refuse `kcmvp` with `CryptoError::NoKcmvpValidation` (section 6). A deployment that must use a KCMVP-validated module cannot meet that obligation with this crate (section 4, item 42).

**Governing text:** the KCMVP *Cryptographic Module Implementation Guide* (암호모듈 구현안내서, GVI), Part 1 (December 2025) and Part 2 (October 2025). Page numbers are the printed ones. The texts are KCMVP's, which NIS, NSR and KISA run (Part 1, preface); where this section applies them to TLS or to the crate's interfaces, that is the crate's reading, not a KCMVP ruling. Editions: [sources](sources.md#south-korea), where the issuer's link and hash are still pending.

| Family | Contents | Source |
|---|---|---|
| Versions | TLS 1.3 | The crate's reading: neither part has a TLS rule (section 4, item 43) |
| Groups | SecP256r1MLKEM768, secp256r1 | Part 1 C.5 (pp. 79-81); Part 2 p. 6 |
| Suites | TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256 | Part 2 p. 3; AES is allowed from 1 January 2026, Part 1 p. 77 |
| Schemes | ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256 | Part 2 p. 5 |
| Keys | EcdsaP256Sha256 | Part 2 p. 5 |

The lists are the same on both module lines, and `excluded` is empty. The post-quantum option leaves SecP256r1MLKEM768 as the only group (section 2). Outside TLS, `kcmvp` admits HMAC-SHA512, -SHA384 and -SHA256 (section 10), HKDF and the one-step KDF with SHA-512, SHA-384 and SHA-256 (section 11), ECDH on P-256 (section 12), AES-256-GCM and AES-128-GCM (section 13), SHA-2 and SHA-3 at 512, 384 and 256 bits (section 14), ECDSA P-256 with SHA-256 (section 15), no ML-KEM (section 16), and RSA-OAEP at 3072 and 2048 bits with SHA-256 (section 17). Neither sealed box is admitted: one needs ECDH on P-384, the other ML-KEM-1024.

Exclusions and their reasons:

- **TLS 1.2:** its PRF uses the premaster secret as the HMAC key, where the GVI's key derivation (Part 1 D.2, p. 85) takes the input secret as the message. The GVI lets the input secret be the key instead only if it is a CSP meant for deriving keys (Part 1 D.2, p. 85); the crate does not claim that for the premaster secret. TLS 1.3 fits that reading; TLS 1.2 is left out until a text or a test lab says otherwise (section 4, item 43).
- **P-384, P-521 and X25519, alone or in X25519MLKEM768 and SecP384r1MLKEM1024:** the texts do not list these curves, so no hybrid built on them is admitted.
- **ML-KEM alone, as the MLKEM1024 group or outside TLS:** not listed. Part 1 C.5 allows a post-quantum algorithm, naming none, as the non-security component of a hybrid; the crate reads that to cover ML-KEM-768 in SecP256r1MLKEM768, and no security is claimed for it (section 4, item 44).
- **ChaCha20-Poly1305, Ed25519 and ML-DSA:** not listed.
- **RSA keys, the PKCS#1 v1.5 schemes, RSA 4096 and RSA signatures outside TLS:** RSA-PSS is listed with SHA2-224 and SHA2-256 only, and the crate's RSA TLS keys sign their certificate requests with PKCS#1 v1.5 and its RSA signature variants use SHA-384. RSA is listed at 2048 and 3072 bits (Part 2 pp. 102-103 and 114). The rsa_pss_rsae_sha256 scheme stays, for a peer whose RSA-2048 or RSA-3072 certificate signs the handshake with it.
- **The Korean algorithms** (ARIA, SEED, LEA, HIGHT, LSH, KCDSA, EC-KCDSA): approved, but not in AWS-LC (section 4, item 47).

- **The options:** `Options::refuse_256_bit_curves` keeps SecP256r1MLKEM768 and rsa_pss_rsae_sha256 but removes the only key, so `resolve` refuses with `EmptyProfile`, key algorithms; outside TLS it leaves no key agreement and no signature (section 4, item 41). `Options::cnsa1_unclassified_nss` has no effect.
- **Peer certificates:** With `Options::peer_certificates_match_profile` off, the baseline chain algorithms apply, less those `Options::refuse_256_bit_curves` removes. Turn it on to enforce the profile rule (section 9), which refuses a chain signed with RSA PKCS#1 v1.5.

## 4. Named residuals

1. **The peer certificate’s key size, curve and RSA exponent.** With `Options::peer_certificates_match_profile` off, the baseline verifier can accept keys outside a profile’s rule. That includes RSA keys FIPS 186-5 does not allow, while `fips()` is true: a modulus of odd bit length (§5.1) or a public exponent such as 3 (§5.4(e)); [decision 0018](decisions/0018-chain-verification-follows-capability.md), residual 7. Turn the option on to check the leaf and selected chain (section 9). `admit_key` governs local keys only.
2. **`cnsa1` and RFC 9151 §5.2, §6 and §7.** (Outside TLS, RSA-OAEP key transport is a separate list, section 17.) For TLS 1.2, RFC 9151 says RSAES-PKCS1-v1_5 key transport "MUST be supported" (§5.2). The suites `TLS_RSA_WITH_AES_256_GCM_SHA384` and `TLS_DHE_RSA_WITH_AES_256_GCM_SHA384` are two of the four suites a TLS 1.2 client "MUST offer at least one of" (§6), and ffdhe3072 and ffdhe4096 (defined in §5.3) are two of the three groups a TLS 1.3 client "MUST include at least one of" (§7). rustls implements none of them, and SP 800-131A r2 Table 5 (p. 15) disallows PKCS#1 v1.5 key transport after 2023. As a client, `cnsa1` conforms: §6 requires a client to offer at least one of the four suites, and it offers the two ECDHE ones. As a server, it refuses a peer that offers only RSA key transport or finite-field DHE.
3. **`bsi` and the hybrid groups.** TR-02102-2 (2026-01) §3.4.2, in the Table 10 note, states BSI's intent to recommend SecP256r1MLKEM768 and SecP384r1MLKEM1024 once the corresponding RFC is adopted. RFC 10024 has since been published (August 2026), but no edition of TR-02102-2 lists the hybrids, so `bsi` does not offer them, and `bsi` with the option is empty. The profile waits on a new edition; a statement of intent is not admitted.
4. **`fips1402` and the CMVP Historical list.** Every FIPS 140-2 certificate moved to the CMVP Historical list on 22 September 2026. `fips1402` is historical: it serves peers whose boundary is still 140-2.
5. **Classical signature transition.** NIST IR 8547 final (October 2026), §4.1.1 Table 2, deprecates ECDSA, EdDSA and RSA at every approved strength after 2030 and disallows them after 2035.
6. **Brainpool, AES-CCM and P-521 key exchange.** TR-02102-2 lists all three, and SP 800-52r2 lists AES-CCM suites and permits P-521 (§3.4.2.2), but the crate's provider implements none of them, as rustls 0.23.49's built-in provider does not, so no profile lists them.
7. **Dual-signature and composite certificates.** These certificates, discussed in NIST IR 8547 §3.2, are not supported.
8. **ECDSA P-521 with SHA-384.** `fips1402`, `fips1403` and `preferred` admit `EcdsaP521Sha384` as a TLS key, though FIPS 186-5 §6.1.1 (p. 21) says a hash weaker than the curve "shall not be used" and FIPS 186-4 §6.4 (p. 30) that it "ordinarily should not be used"; in TLS the key signs with `ecdsa_secp521r1_sha512`, and SHA-384 names only its certificate request's signature. `bsi` does not admit it. Outside TLS, `fips1403` and `preferred` refuse it and `fips1402` admits it (section 15, [decision 0015](decisions/0015-signatures.md)).
9. **`preferred`, HMAC-SHA256 and HKDF-SHA256.** The ISM says HMAC-SHA256 "will not be approved beyond 2030" (ISM-1772, p. 15; ISM-0998, p. 16). `preferred` admits it for now and will remove it at a later transition point, with a warning first. Its TLS 1.3 suite `TLS_AES_128_GCM_SHA256` uses HMAC-SHA256 inside the key schedule either way. HKDF-SHA256 and SHA-256 hashing are held the same way: the ISM says SHA-256 "will not be approved beyond 2030" (p. 11), and `preferred` keeps HKDF-SHA256 and SHA-256 beside HMAC-SHA256 until that transition point (sections 11 and 14).
10. **Formats fixed at HMAC-SHA256, HKDF-SHA256 or SHA-256.** A format whose MAC is fixed at HMAC-SHA256, whose key derivation is fixed at HKDF-SHA256, or whose hash is fixed at SHA-256 (a content address, a key fingerprint), cannot be produced under `cnsa2`, or under `cnsa1` without `Options::cnsa1_unclassified_nss`. The crate refuses it rather than carving out an exception (decisions 0008, 0010 and 0014).
11. **HKDF's tested ranges.** The AWS-LC certificates tested HKDF with shared secrets of 224-2048 bits and a 2048-bit output, under the fixed-info pattern uPartyInfo||vPartyInfo||l (Table 5: 3.x p. 10, #5596 p. 10, #5595 p. 13). `kdf::derive` with `kdf::Spec::Hkdf` follows RFC 5869 and SP 800-56C Rev. 2 instead: any non-empty secret, any output of 1 to 255 × HashLen bytes, any non-empty `info`. Those inputs run on paths the certificates did not sample ([decision 0010](decisions/0010-hkdf.md)).
12. **An empty KDF `info`.** Every profile but `unrestricted` refuses an empty HKDF `info` or one-step `fixed_info`, because the module does not mark such an HKDF call approved. A format whose key derivation has no `info` can be produced under `unrestricted` only (decisions 0010 and 0011).
13. **The ECDH shared secret is not fully destroyed.** The module leaves Z in a stack buffer it never cleanses, on both lines, and aws-lc-rs 1.17.4 frees an unwiped copy on the 3.x line. SP 800-56A Rev. 3 §5.8 (p. 53) requires each copy to be destroyed immediately after use. The crate's own copies are wiped, and `ecdh` never lets Z leave the crate ([decision 0011](decisions/0011-ecdh-and-one-step-kdf.md)). In TLS the P-256 and P-384 groups leave the same copies, and the provider gives Z to rustls, which wipes it on drop. X25519 leaves only the aws-lc-rs copy, on 3.x.
14. **The certificates sampled ephemeral-ephemeral ECDH only.** No certificate on either line tests one-pass Diffie-Hellman, the scheme `ecdh` offers: KAS-ECC-SSC is ephemeralUnified in every Table 5. The cells are `NotApproved` outside TLS on every module (section 12).
15. **The one-step KDF's tested ranges.** The certificates tested shared secrets of 224-2048 bits, a 2048-bit output and the fixed-info pattern uPartyInfo||vPartyInfo. `kdf::derive` with `kdf::Spec::OneStep` takes any non-empty secret, any output of 1 to 2^30 bytes and any non-empty `fixed_info`.
16. **The protocol's jobs.** `ecdh` does not authenticate public keys, give assurance that a static key's owner holds its private key, keep a static key to one purpose, or confirm the agreed key (SP 800-56A Rev. 3 §5.6.3.2 items 4 and 5, §5.9; RFC 6090 §10.2; TR-02102-1 §2.3.6). The protocol that uses it must.
17. **Formats `ecdh` and `kdf` cannot produce.** CMS ECDH (RFC 5753) needs the ANSI X9.63 KDF, which AWS-LC lacks. JOSE `ECDH-ES` can be produced (its Concat KDF is the one-step KDF), and so can HPKE's DHKEM shared secret (`kdf::Spec::Dhkem`, section 12).
18. **The AEAD seal count is per key object.** SP 800-38D §8.3 (p. 21) limits every instance that uses a key to 2^32 seals together. `aead::Key` counts its own seals; the same key bytes loaded into two keys, or two processes, get a count each, so key uniqueness is the caller's ([decision 0013](decisions/0013-aead.md)).
19. **`bsi` and deterministic IVs.** TR-02102-1 §3.1.2 (p. 42) says deterministic GCM IVs "should be preferred" where possible. `aead` uses random ones, which the same paragraph accepts with the 2^32 limit the crate enforces.
20. **Formats `aead` cannot seal.** HPKE and MLS derive each nonce from their key schedule (RFC 9180 §5.2), and `aead` never takes a caller's nonce for a seal, because such a seal is off the approved path on both module lines (SP 800-38D §9.1; IG C.H). It can open them. CMS AuthEnvelopedData defaults to a 12-octet tag (RFC 5084 §3.2); `aead` writes and opens 16-octet tags only.
21. **The AES-GCM cells claim the tested ranges only.** On 4.x, A7840 and A7887, the first certificates of Table 5's AES-GCM rows, tested AES-GCM with payloads of 128-65536 bits in steps of 128 and AAD of 0-320 bits. `aead` seals and opens any plaintext up to 2^36 − 32 bytes, with any AAD; lengths outside those ranges are not CAVP-sampled (decision 0004 §5).
22. **The approval indicator is invisible.** aws-lc-rs does not expose AWS-LC's per-call service indicator, so the crate cannot confirm a seal ran on the approved path; it relies on calling only the randomized-nonce seal for AES-GCM.
23. **AEAD per-call residue.** Each AES-GCM seal and open copies the GHASH key table into a stack context the module never cleanses, and ChaCha20-Poly1305 leaves its one-time Poly1305 key on the stack, on both lines. The key schedule itself is cleansed when the key drops ([decision 0013](decisions/0013-aead.md), residual 5; `usage.md` section 11).
24. **The hash cells claim the tested ranges only.** The certificates tested SHA-2 and SHA-3 with messages of 0-65536 bits and large messages of 1, 2, 4 and 8 (gigabytes, A7855 and A7902 say; 3.x Table 5, p. 11, gives no unit). `digest` and `Hasher` hash a message of any length; other lengths are not CAVP-sampled (decision 0004 §5).
25. **The hashing approval indicator is invisible.** The module sets its service indicator after every SHA-2 and SHA-3 digest (one-shot SHA-2 `digest` through C `SHA256()`/`SHA384()`/`SHA512()`; one-shot SHA-3 and every `Hasher::finish` through `EVP_DigestFinal_ex` to `SHA256_Final`/`SHA512_Final`/`SHA3_Final`, in `sha/sha256.c`, `sha512.c` and `sha3.c`), but aws-lc-rs does not expose it, so the crate cannot confirm a digest ran on the approved path ([decision 0014](decisions/0014-hashing.md)).
26. **SHA-224, SHA-512/224, SHA-512/256, SHA3-224 and SHAKE are not offered.** aws-lc-rs exposes SHA-224 and SHA-512/256 but no profile need for them is in scope; it does not expose SHA3-224 or SHAKE, and no profile's text admits SHAKE as a hash function (FIPS 202 §7, p. 22).
27. **A hash is not a MAC or a KDF.** `digest` gives no keyed integrity and derives no key; use `hmac` (section 10) or `kdf` (section 11).
28. **A SHA-256 `Hasher` past FIPS 180-4's limit.** Between 2^61 and 2^64 bytes fed to one SHA-256 `Hasher`, the module's 64-bit bit count wraps silently (aws-lc-fips-sys 0.13.17 and 0.14.6, `aws-lc/crypto/fipsmodule/digest/md32_common.h:107-113`) and `finish` then gives a digest that does not conform to FIPS 180-4; aws-lc-rs panics only past `u64::MAX` bytes. SHA-384 and SHA-512 keep a 128-bit count and SHA-3 none, so only SHA-256 is affected. No slice reaches the limit; the crate adds no check ([decision 0014](decisions/0014-hashing.md), residual 5).
29. **QUIC packet protection meets no GCM scenario.** The TLS 1.3 AES-GCM suites carry QUIC packet keys (RFC 9001) that seal under a nonce the caller builds, with `LessSafeKey`. That is neither the module's TLS 1.3 IV unit (IG C.H Scenario 5) nor any other scenario either line's policy claims, so the suite cells and `capability::handling` cover TLS records only. The AES QUIC algorithms still report the module's FIPS mode: rustls folds a QUIC algorithm's `fips()` into its TLS 1.3 suite's, so `false` would mark every FIPS TLS 1.3 configuration non-FIPS. A QUIC deployment needs its integrator's own assessment ([decision 0020](decisions/0020-4x-security-policies-and-handling.md) §8). Under `cnsa2` and `cnsa1`, which have no `TLS13_AES_128_GCM_SHA256`, rustls refuses to create a QUIC connection at all: RFC 9001 protects Initial packets with AES-128-GCM ([usage](usage.md), section 5).
30. **The signature approval indicator is invisible, and looser than the evidence.** aws-lc-rs keeps the module's service indicator private; the module marks RSA signing approved at any even modulus of 2048 bits or more and Ed25519 always. The profiles and the cells are the controls ([decision 0015](decisions/0015-signatures.md)).
31. **No hybrid signatures, and no Brainpool.** So `bsi` admits no ML-DSA, which TR-02102-1 §5.3.4 (p. 54) recommends only with a classical signature, and no ECDSA, whose recommended curves are Brainpool (Table B.3, p. 75).
32. **`signature::KeyPair::to_pkcs8_der` is the canonical encoding.** The module encodes the held key on each call; attributes an import carried are dropped, and an Ed25519 key imported as v1 comes back as v2.
33. **ECDSA nonces** are AWS-LC's random k, hedged with a hash of the key and digest, not RFC 6979's deterministic ones; FIPS 186-5 §6.3 approves both.
34. **No FIPS 204 context strings.** aws-lc-rs passes none, so ML-DSA-87 signs and verifies with the empty context, as RFC 9881 §3 and RFC 9882 §3.2 require.
35. **JOSE signatures.** `signature::KeyPair::sign_fixed` and `signature::verify_fixed` give the ECDSA encoding JOSE needs (RFC 7518 §3.4; section 15) and nothing else of it: the header, the check of its `alg` against the expected algorithm (RFC 8725 §3.1), base64url and JWK are the caller's. RFC 8725 §3.2 says JWT libraries "SHOULD implement ECDSA using the deterministic approach defined in [RFC6979]"; the crate does not, because the module draws the nonce (item 33).
36. **One RSA key, one scheme.** An RSA-PSS key is an `rsaEncryption` key, not RFC 4055 §1.2's `id-RSASSA-PSS` key, so `signature::KeyPair::from_pkcs8_der` takes it under either padding of its size. RFC 8017 §6 (pp. 17-18) does not recommend using one RSA key pair in more than one scheme, and RFC 4055 §8 (p. 22) says a key that signs RSASSA-PSS should not be used for other purposes; keeping a key to one variant is the caller's (#59; [decision 0015](decisions/0015-signatures.md)).
37. **An external static encapsulation key's owner is not checked (RM3).** The crate cannot give assurance that the owner of an ML-KEM encapsulation key it did not generate holds the matching decapsulation key. SP 800-227 §4.2 item 1 (p. 18) asks the encapsulating party for that assurance, and #5596 §2.7 (p. 23) and #5595 §2.7 (p. 31) state it as RM3. It is the integrator's, so it is not a `capability::handling` entry. `EncapsulationKey::from_bytes` runs the FIPS 203 §7.2 modulus check, which shows a key is well formed and nothing about who holds its decapsulation key ([decision 0021](decisions/0021-ml-kem.md)).
38. **The ML-KEM operating environment and channel integrity are the integrator's (RM4, RM5).** #5596 §2.7 (p. 23) and #5595 §2.7 (p. 31) state, as RM4, that "the module shall not be operated in an operating environment that is using tools such as ptrace, gdb, strace, ftrace, systemtap, or userspace live patching", and, as RM5, that "channel integrity is the responsibility of the calling application". The crate controls neither: the host is the deployer's, and `kem` carries no channel. Neither is a `capability::handling` entry. Authenticate what a key derived from K protects, with a MAC or a signature the profile admits.
39. **A server's group order does not decide the group.** rustls 0.23.49 picks, among the groups the client offers and the policy lists, the one rustls ranks highest: the ML-KEM and hybrid groups, then P-384, then P-256 and X25519. Ties go by the client's order. rustls 0.23.48 took the client's order alone. Every profile's list agrees with that ranking (test `every_profile_lists_its_groups_in_the_rustls_server_rank_order`), so a profile's order is respected across tiers, and within a tier the client decides. A hand-built `tls::Policy` whose order contradicts the ranking, such as `[Secp256r1, Secp384r1]`, is overridden on the server: with that policy on both sides, the handshake completes on P-384 after a HelloRetryRequest (test `a_server_takes_the_group_rustls_ranks_highest_over_both_sides_order`). Profile membership is enforced on both sides.
40. **The module and aws-lc-rs leave copies of TLS secrets.** On both lines, the module's TLS 1.2 PRF leaves its last output block, which is master secret or key block, on the stack, and aws-lc-rs leaves the ChaCha20 QUIC header-protection key. On 3.x, the module's HKDF also leaves the TLS 1.3 extract secrets and the last block of each derived secret, and aws-lc-rs 1.17.4 leaves the secret HKDF salts and copies of the derived secrets, the Finished and PSK binder keys and the AES QUIC header-protection keys. The crate cannot reach those copies (`usage.md` section 11). The ECDHE shared secret is item 13's.
41. **`Options::refuse_256_bit_curves` is a deployment's precaution, not part of any profile.** Off by default, it removes P-256, X25519 and Ed25519 from whatever a profile admits, in TLS and outside it, and refuses a TLS peer whose key, or whose verified path, needs a P-256 or Ed25519 verifier. No profile's text asks for it, and no break of these curves is published. `cnsa1` and `cnsa2` admit none of the three, so there it changes only which peer certificates are accepted. The hybrid groups stay. `kcmvp`'s only TLS key is ECDSA P-256, so with the option `resolve` refuses `kcmvp` with `EmptyProfile`, key algorithms, and outside TLS `kcmvp` is left with no key agreement and no signature. What it does not reach, such as a resumed session, is listed in [decision 0023](decisions/0023-refusing-256-bit-curves.md); [`usage.md`](usage.md) section 6 shows how to use it.
42. **`kcmvp` is not a KCMVP validation.** The crate has found no evidence that either AWS-LC FIPS module holds a KCMVP validation, and the capability cells record CMVP evidence only. `assert_module_approves` and `assert_admitted_approved` refuse `kcmvp` with `CryptoError::NoKcmvpValidation` whatever the module reports (section 6). A deployment that must use a KCMVP-validated module needs a backend built on one, which the crate does not have ([decision 0025](decisions/0025-kcmvp-profile.md)).
43. **TLS under `kcmvp` is the crate's reading.** Neither GVI part has a TLS rule. TLS 1.3 is admitted because its HKDF-Extract takes the (EC)DHE shared secret as the HMAC message, as the GVI's key derivation does (Part 1 D.2, p. 85), and SecP256r1MLKEM768 puts the ECDH secret first, as Part 1 C.5's example does. TLS 1.2 is left out because its PRF uses the premaster secret as the HMAC key. The GVI lets the input secret be the key instead only if it is a CSP meant for deriving keys (Part 1 D.2, p. 85); the crate does not claim that for the premaster secret. This is not a KCMVP ruling.
44. **No security is claimed for ML-KEM-768 under `kcmvp`.** Part 1 C.5 (pp. 79-81) treats the post-quantum half of a hybrid as a non-security component. It names no algorithm; that it covers ML-KEM-768 is the crate's reading. In SecP256r1MLKEM768 the claim rests on ECDH P-256.
45. **`kcmvp` and the GVI's GCM IV rules.** Part 1 C.1 (pp. 74-75) sets how a GCM IV is built and restored, and a limit of 2^32 calls per key (2^s − 1 for a deterministic 96-bit IV with an s-bit counter field), and has the key changed after 2^32 − 1 encryptions. These are the facts of the crate's construction; they claim no conformance with C.1:
    - *Outside TLS,* the module draws a 96-bit nonce inside every seal, and the crate refuses seal 2^32 + 1 with `CryptoError::AeadLimit`. That is within the 2^32 calls but one seal past the point where C.1 has the key changed, so a caller who follows C.1 replaces the key after 2^32 − 1 seals. The count belongs to one `aead::Key` object, not to the key's value: two objects made from the same bytes each get 2^32 (item 18). Opens are not counted. Nothing is stored, so there is no IV to restore. The random bits come from the module's DRBG, for which the crate knows of no KCMVP validation.
    - *TLS 1.3 records:* the nonce is the connection's IV XOR the 64-bit record sequence number (RFC 8446 §5.3), not a fixed field followed by a counter. The module's TLS 1.3 unit refuses a counter that does not increase, and rustls re-keys before 2^24 records ([decision 0020](decisions/0020-4x-security-policies-and-handling.md) §7). Keys live per connection, in memory.
    - *QUIC:* the caller builds the packet nonce, and the packet is sealed outside the module's TLS 1.3 IV unit (item 29), so the module's counter check does not apply. The crate reports a confidentiality limit of 2^23 packets and an integrity limit of 2^52 to the QUIC stack, which is expected to enforce them (RFC 9001 §6.6).
    - *Tags* are 128 bits.
46. **The ECDH cofactor.** Part 2 ch. 13 allows ECDH cofactor multiplication option 1. The P-256 cofactor is 1, so `kcmvp`'s ECDH is the same either way.
47. **The Korean algorithms are not offered.** ARIA, SEED, LEA, HIGHT, LSH, KCDSA and EC-KCDSA are on the KCMVP approved list ([sources](sources.md#south-korea)), but AWS-LC implements none of them, so `kcmvp` cannot interoperate with a peer that offers only those.

## 5. What a profile does not restrict

- **Peer certificate keys and chain signatures, by default.** With `Options::peer_certificates_match_profile` off, the baseline verifier accepts its full certificate signature list, less what the build's module refuses: on the 3.x static build, an Ed25519 signature on a certificate is refused under every profile ([decision 0018](decisions/0018-chain-verification-follows-capability.md)). Turn the option on to enforce the selected profile’s leaf and chain rules (section 9). `Options::refuse_256_bit_curves` removes P-256 and Ed25519 keys from that list by itself (section 4, item 41). Handshake signature schemes are separate from certificate signatures.
- **The peer leaf’s key size and curve, by default.** The option checks these when enabled (section 4, item 1).
- **A signing key built outside the profile's provider.** A key loaded through `tls::load_private_key`, `Resolved::certified_key` or the builder's own key loading signs only with the policy's schemes. A `rustls::sign::SigningKey` built any other way signs with whatever scheme rustls picks from the peer's offer and the key's type.
- **The algorithm of a key passed to `tls::load_private_key` or a builder.** It is not checked against any profile; `Resolved::certified_key` checks it.
- **A certificate request's contents.** `csr::generate_csr` requests a certificate for a `tls::CertificateKey`, so the key's algorithm is one the profile's TLS key list holds (section 1); the names, key usages and extended key usages in `CsrParams` are the caller's, except that a key usage the key type's RFC does not allow is refused with `CsrError::KeyUsage` before anything is signed: `KeyEncipherment` for ECDSA (RFC 8813 §3), and `KeyEncipherment` and `KeyAgreement` for Ed25519 (RFC 8410 §5, as replaced by RFC 9295 §3) and ML-DSA-87 (RFC 9881 §5).
- **The message a TLS signer signs.** The rustls signer `Resolved::certified_key` returns for a `tls::CertificateKey`, and the one `tls::load_private_key` gives for its export, sign whatever bytes they are handed, under a scheme in the policy's `signature_schemes` only ([decision 0016](decisions/0016-tls-certificate-keys.md), residual 2).
- **One key, more than one use.** The EC export of a `tls::CertificateKey` also imports as an `ecdh::StaticKey` or a `sealbox::PrivateKey` under an `Admitted` that admits that key agreement, and an EC private key in the PKCS#8 form `ecdh::StaticKey::from_pkcs8_der` takes (P-256, P-384 or P-521), or a `sealbox::PrivateKey` export, imports as a `CertificateKey` under a `Resolved` whose `keys` hold it; the crate does not separate key usage across those types ([decision 0016](decisions/0016-tls-certificate-keys.md), residual 4). A `kem::DecapsulationKey` serves both raw `kem` use and `sealbox::mlkem`, and the crate does not keep one key to one of them.

## 6. Module approval

`assert_module_approves(&r)` refuses `kcmvp` with `CryptoError::NoKcmvpValidation` first, whatever the module reports (below). For every other profile it refuses with `CryptoError::NotFips` when the module does not report FIPS mode, before it looks further at `r`. It then refuses with `CryptoError::PolicyEmpty`, naming the first empty family in the order versions, suites, groups, schemes and keys, an `r` that leaves a family empty; `resolve` never returns one, but the fields are public. Otherwise it walks every algorithm `r` names, in that order (versions as `Protocol` cells), and fails on the first whose capability cell is not `Approved`, with `CryptoError::NotApproved` naming the algorithm and its approval. A cell is `Approved` only where the module's security policy lists it.

Every supported module has a published security policy: #5314 and #5298 on 3.x, #5596 and #5595 on 4.x. Each cell cites its own module's policy, table and page ([decision 0020](decisions/0020-4x-security-policies-and-handling.md)). `Approval::AlgorithmTested { cavp }`, for a module with CAVP certificates and no policy, is never approved and no cell uses it today ([decision 0004](decisions/0004-algorithm-tested.md)).

- **A cell claims only the parameters its policy lists.** A `Scheme` cell's verifier accepts a wider range of peer keys than Table 5's RSA rows (2048, 3072 and 4096): RSA moduli from 2048 to 8192 bits, odd lengths and small public exponents included, and, on TLS 1.2, a key on any of the three NIST curves under each ECDSA scheme. That gap is section 4's item 1.
- **4.x, static and dynamic:** of 84 cells, 55 `Approved`, 22 `NotApproved` and 7 `Unverified`, the same cells on both.
  - `Approved`: every signature algorithm and scheme, ML-DSA-87 and Ed25519 included; ML-KEM-1024, secp384r1 and secp256r1; the six AES-GCM suites; the six hashes, three HMACs, three HKDFs and three one-step KDFs; AES-128-GCM and AES-256-GCM outside TLS; the three `Kem` and three `KemDerive` cells, ML-KEM-512, -768 and -1024.
  - `NotApproved`: TLS 1.2, under [decision 0019](decisions/0019-protocol-version-needs-its-kdf-cvl.md); the three ChaCha20 suites and ChaCha20-Poly1305 outside TLS, absent from Tables 5-8; ECDH on the three NIST curves outside TLS, whose SP 800-56Ar3 assurances hold only inside TLS; X25519, as a group and in key agreement, under IG C.K Resolution 5; the twelve RSA-OAEP key-transport cells (below).
  - `Unverified`: TLS 1.3, which has no TLS v1.3 KDF CVL or CAST, the three hybrid groups, a composition no policy claims (decision 0020 §§3-4), and the three `KemDirect` cells.
- **3.x:** the same verdicts, except that ML-DSA-87 is unavailable and `NotApproved`, the three `KemDerive` cells are `Unverified` where 4.x has them `Approved`, and on #5314 Ed25519 is `NotApproved` (section 15). So, of 84 cells, 50 `Approved`, 24 `NotApproved` and 10 `Unverified` on the dynamic build, and 48, 26 and 10 on the static build; against 4.x, three more cells are `Unverified` (the `KemDerive` ones).
- **`Kem` (ML-KEM-512, -768, -1024) is `Approved` on all four builds.** Each build's policy lists all three parameter sets for key generation, encapsulation and decapsulation under IG D.S Scenario 1, with no TLS-only restriction: Table 5 (#5314 p. 10, #5298 p. 10, #5596 p. 11, #5595 p. 14), Table 9 (pp. 14-15 on 3.x, #5596 pp. 15-16, #5595 pp. 20-21) and the approved services (Table 12 on 3.x, #5314 pp. 24 and 26, #5298 pp. 25 and 27; Table 14 on 4.x, #5596 pp. 27-28, #5595 pp. 34-35). The 3.x Table 9 lists FIPS 203 Sections 7.2 and 7.3 as properties of the services, while its Table 5 lists no key-check functions; the 4.x Table 5 lists Encapsulation Key Check and Decapsulation Key Check. CMVP validated the 3.x services, so the cells stay `Approved`, and the crate runs both checks on every imported key (section 16).
- **`KemDerive` is `Approved` on 4.x and `Unverified` on 3.x** (maintainer, 2026-12-20). The rule: a step is `Approved` only where the build's own policy names it. The 4.x SSP table (Table 19) names HKDF and KDA OneStep as users of the ML-KEM shared secret (#5596 p. 49, #5595 p. 59), and the KDF's own cell is walked under `Family::Kdf`. The 3.x SSP table names how the shared secret is established, with no "Used By" (#5314 p. 38, #5298 p. 39), so the cell is `Unverified`.
- **`KemDirect` is `Unverified` on all four builds.** The 4.x SSP table names KDF consumers only, and the 3.x one none, so no policy names the shared secret as an AEAD key. The profiles admit it from their own text (section 16), as they admit TLS 1.3 and the hybrid groups: a profile names what IG D.S allows, and a cell names what the certificate shows (decision 0020 §4).
- **The twelve RSA-OAEP cells (`KeyTransport`) are `NotApproved` on all four builds**, at every modulus and hash. Each policy lists RSA encryption with OAEP padding as a Non-Approved algorithm "Not Allowed" in the approved mode, and says the module does not establish SSPs with an approved key-transport scheme:
  - #5314 and #5298: Table 8 (p. 12), 'RSA encryption primitive with PKCS#1 v1.5 and OAEP padding' (Encryption) and 'RSA' (Key Encapsulation/Un-encapsulation, not compliant with SP 800-56BRev2), both Non-Approved Not Allowed; Table 13 (Non-Approved Services; #5314 pp. 29-30, #5298 p. 31); §2.7 (p. 20), no SSP is established with an approved KTS;
  - #5596: Table 8 (p. 13); Table 15 (Non-Approved Services, p. 39); §2.7 (p. 22);
  - #5595: Table 8 (pp. 17-18); Non-Approved Services (p. 48); §2.7 (p. 30).

  So `assert_admitted_approved(&admitted, &[Family::KeyTransport])` refuses every profile that admits a variant (section 17), `kcmvp` with `NoKcmvpValidation` (below), and passes only `cnsa2`, which admits none.
- **The AES-GCM suites** cite the IG C.H scenario their records are sealed under: Scenario 1 for TLS 1.2, Scenario 5 for TLS 1.3. `capability::handling` names that condition, which the provider meets and a test pins (decision 0020 §7). QUIC packet protection is outside it (section 4, item 29).

The hash cells are not walked by `assert_module_approves`, which covers what `resolve` returns; the HMAC, KDF, key-agreement, AEAD and hash cells are walked by `assert_admitted_approved` instead, for the families the caller names (sections 10 to 17), and so are the signature cells of the algorithms a profile admits outside TLS, while `assert_module_approves` walks those of its TLS keys; when `Family::Kdf` is named it first refuses `unrestricted`, which admits an empty KDF `info` the module does not approve. `unrestricted` promises no approval; it also admits entries no module approves (X25519, ChaCha20-Poly1305), so `assert_module_approves` could never pass it either. Every profile names a TLS version, and no version is `Approved` on any module: TLS 1.3 is `Unverified` and TLS 1.2 is `NotApproved` ([decision 0019](decisions/0019-protocol-version-needs-its-kdf-cvl.md)). So `assert_module_approves` refuses every profile on both lines. It passes a profile other than `kcmvp` only on a module whose evidence includes the TLS 1.2 RFC 7627 or TLS 1.3 KDF CVL.

**`kcmvp` is refused whatever the module reports** ([decision 0025](decisions/0025-kcmvp-profile.md)). The capability cells record CMVP evidence, which says nothing about KCMVP, and the crate knows of no KCMVP validation for any module it links (section 4, item 42). So `assert_module_approves` and `assert_admitted_approved` refuse `kcmvp` with `CryptoError::NoKcmvpValidation` ("no KCMVP validation is known for the running module") as their first check: before the FIPS-mode check, `PolicyEmpty`, `FamilyNotAdmitted`, `KdfInfoMayBeEmpty` and every cell, with or without the post-quantum option, and for every family list, the empty one included. It is a fixed property of the build, so the answer is the same in FIPS mode and out of it, as `fips::self_test`'s `SelfTestUnavailable` is ([`usage.md`](usage.md) section 8). `requires_kcmvp_validation(profile)` is true for `kcmvp` only. `fips::approval`, `fips::certificate`, `fips::assert_fips_client_config` and `fips::assert_fips_server_config` take no profile, and a `tls::Policy` carries none, so they and rustls's `fips()` report CMVP facts only: a client or server configuration built from `kcmvp` passes `assert_fips_client_config` or `assert_fips_server_config` in FIPS mode (section 1), and that says nothing about KCMVP.

## 7. After 2030

What each issuer's text says about the years after 2030, and which profile, with or without the option, carries the algorithms it names, or which part of them. This table makes no claim of conformance with any text. Each text's edition, link and hash are in [sources](sources.md).

| Issuer and text | The dates, as written | Profile |
|---|---|---|
| **US:** CNSSP 15 (December 2024), ¶18 (pp. 7-8; the dates are on p. 8) [^us] | CNSA 1.0 algorithms "are acceptable in all products through 31 December 2025". From 1 January 2027, CNSA 2.0 algorithms "will be required in all new products and services", unless excepted or waived. Equipment that cannot be updated is phased out "by 31 December 2030". CNSA 2.0 algorithms "are mandated for all protocol use by 31 December 2031". Transition complete by 2035 (NSM-10). | `cnsa2` carries the Annex B entries that apply to TLS (pp. B-1 to B-2): ML-KEM-1024, ML-DSA-87, and AES-256 with SHA-384. Its TLS lists do not use SHA-512, which no RFC 8446 cipher suite uses (its HMAC, HKDF and hash lists do, sections 10, 11 and 14), or LMS, XMSS and SHA3, which the table allows only for software and firmware signatures and internal hardware functionality. The post-quantum key-exchange option changes nothing. Its TLS 1.3 mapping is the crate's, because no CNSA 2.0 TLS profile is published (¶8a, footnote 1, p. 5). `cnsa1` carries the part of the CNSA 1.0 set that ¶18 phases out which applies to TLS and which rustls implements: AES-256, ECDH and ECDSA on P-384, SHA-384, and RSA signatures with 3072- and 4096-bit moduli; not finite-field DH or RSA key establishment (section 4, item 2). Outside TLS it admits ECDH on P-384 (section 12) and RSA-OAEP with SHA-384 at 3072 and 4096 bits, and at 2048 with the option (section 17). The peer-certificate option enforces their chain rules (section 9). |
| **US:** NIST IR 8547 final (October 2026), §4.1.1 Table 2 | ECDSA, EdDSA and RSA at every approved strength are deprecated after 2030 and disallowed after 2035. | Plan migration to post-quantum signatures; see section 9. Outside TLS, `unrestricted` and `fips1403` admit all three and ML-DSA-87, and `fips1402` ECDSA and RSA (section 15). Nothing is removed before the text's dates. |
| **US:** NIST IR 8547 final (October 2026), §4.1.2 Table 4 (pp. 16-17) | Elliptic-curve DH and MQV at 112 bits or more are deprecated after 2030 and disallowed after 2035. | `unrestricted`, `preferred`, `fips1403` and `fips1402` admit ECDH on P-256, P-384 and P-521 outside TLS, and `kcmvp` on P-256 (section 12). Nothing is removed before the text's dates. |
| **US:** NIST IR 8547 final (October 2026), §4.1.2 Table 4 (pp. 16-17) | "RSA [SP80056B] ≥ 112 bits of classical security strength": deprecated after 2030 and disallowed after 2035. | `unrestricted`, `fips1403` and `fips1402` admit RSA-OAEP at 2048, 3072 and 4096 bits outside TLS, `preferred` and `bsi` at 3072 and 4096, `cnsa1` at 3072 and 4096 (and 2048 with the option), `kcmvp` at 3072 and 2048 (section 17). Nothing is removed before the text's dates. |
| **US:** NIST IR 8547 final (October 2026), Table 8, footnote 4 (p. 18) | SHA-1 "is currently deprecated for all remaining technical applications and will be disallowed for use in FIPS-validated cryptographic modules after 2030". | No profile offers SHA-1, as a hash, in HMAC or in HKDF (sections 10, 11 and 14). `unrestricted`, `fips1403` and `fips1402` admit it only inside RSA-OAEP padding, for interoperability with OpenTDF's KAS, never as a hash, and `NotApproved`; `preferred`, `bsi`, `cnsa1`, `cnsa2` and `kcmvp` refuse it (section 17). |
| **Australia:** ASD ISM, Guidelines for cryptography (December 2026) [^au] | DH, ECDH, ECDSA and RSA "will not be approved beyond 2030" (DH p. 7; ECDH and ECDSA p. 8; RSA p. 10); ML-DSA-65 (p. 9), ML-KEM-768 (p. 10), SHA-224 and SHA-256, and AES-128 and AES-192 (p. 11), and HMAC-SHA256 for IPsec (pp. 15-16) likewise. ISM-1917 (p. 12): new equipment, applications and libraries support ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512 and AES-256 "by no later than 2030". | `preferred` admits ECDH on P-384, P-521 and P-256 outside TLS (section 12), AES-128-GCM outside TLS (section 13) and in `TLS_AES_128_GCM_SHA256`, SHA-256 hashing (section 14), ECDSA and RSA signatures outside TLS (section 15) and RSA-OAEP key transport (section 17), and keeps them until a later transition point, with a warning before they are removed, as it does HMAC-SHA256. It admits ML-KEM-768 outside TLS too (section 16), kept on the same terms: the ISM says it "will not be approved beyond 2030" (p. 10). Of the five algorithms ISM-1917 names, `cnsa2` carries ML-DSA-87, ML-KEM-1024, SHA-384 and AES-256. Its TLS lists do not use SHA-512, which no RFC 8446 cipher suite uses; its HMAC, HKDF and hash lists do (sections 10, 11 and 14). Of the hybrid groups, only SecP384r1MLKEM1024 keeps an ISM-1917 component after 2030 (ML-KEM-1024), so it is the hybrid that stays eligible under ISM-1996 (p. 13), which needs one approved component; ML-KEM-768, the other hybrids' component, is not approved beyond 2030 (p. 10). This is derived from the text, not stated by ASD. `preferred` and `unrestricted` carry it. |
| **EU:** EU PQC Workstream of the NIS Cooperation Group, *A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography*, Part 1, v1.1 (11.06.2025), §4.1 [^eu] | By 31.12.2026, first steps and national roadmaps. By 31.12.2030, the transition of high-risk use cases completed, and quantum-safe software and firmware upgrades enabled by default. By 31.12.2035, medium-risk use cases completed, and low-risk ones as far as feasible. | The text names no algorithm set. |
| **UK:** NCSC, *Timelines for migration to post-quantum cryptography* (v1.0, 2025; PDF of August 2026) [^uk1] | By 2028, discovery and an initial plan. By 2031, the highest-priority migration. By 2035, migration complete. The dates are indicative. | The text names no algorithm set. NCSC's *Using TLS to protect data* v1.2 (15 October 2026) [^uk2] names hybrid and pure ML-KEM TLS groups and keeps AES-128-GCM, as a current recommendation rather than an end state. |
| **Germany:** BSI TR-02102-2 and TR-02102-1, version 2026-01 [^de] | TLS 1.2 to the end of 2031 (TR-02102-2 Table 2). Classical key agreement alone to the end of 2031 (Table 10 note; TR-02102-1 §2.3, p. 30); RSA key transport likewise, "recommended until 2031" (Table 2.2, p. 30). Classical signatures alone to the end of 2035 (TR-02102-1); "Signatures with RSA are expected to be recommended until 2035" (§5.3.1, p. 52). | To the end of 2031, `bsi` carries the TR-02102-2 TLS entries that rustls implements; Brainpool, AES-CCM and P-521 key exchange, which the TR lists, are absent (section 4, item 6). For key exchange after 2031 the text names no algorithm set: the edition lists no post-quantum TLS group, so no profile with the option matches it. |
| **Canada:** CCCS ITSM.40.001 (June 2025) [^ca1] and ITSP.40.111 v5 (29 May 2026) [^ca2] | High-priority systems migrated by the end of 2031, the rest by the end of 2035. RSA of at least 3072 bits by the end of 2030. RSA, ECDH, ECDSA and EdDSA phased out "without a PQC scheme" by the end of 2035. | The texts name ML-KEM and ML-DSA, each in all three parameter sets, and no TLS groups: they name no algorithm set for TLS. |

[^us]: CNSS Policy No. 15, *Use of Public Standards for Secure Information Sharing*, December 2024, Committee on National Security Systems. Link and hash: [sources](sources.md).
[^au]: Australian Signals Directorate, *Information security manual: Guidelines for cryptography*, December 2026. Page numbers are the PDF's footers. Link and hash: [sources](sources.md).
[^eu]: <https://ec.europa.eu/newsroom/dae/redirection/document/117507>
[^uk1]: <https://www.ncsc.gov.uk/guidance/pqc-migration-timelines>
[^uk2]: <https://www.ncsc.gov.uk/guidance/using-tls-to-protect-data>
[^de]: Bundesamt für Sicherheit in der Informationstechnik, *Technical Guideline TR-02102-1* and *TR-02102-2*, version 2026-01.
[^ca1]: <https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001>
[^ca2]: <https://www.cyber.gc.ca/en/guidance/cryptographic-algorithms-unclassified-protected-protected-b-information-itsp40111>

## 8. How profiles change

A regime-named profile (`cnsa2`, `cnsa1`, `bsi`, `fips1403`, `fips1402`, `kcmvp`) follows the published text, never a statement of intent, and moves only when its issuer publishes a new edition. The move is a reviewed change that names the new edition in `Profile::governing_text` and in the constant's citations, and updates the golden table in `crypto-profile/src/conformance/golden.rs`. `preferred` and `unrestricted` are the crate's own and change by the same review. The profiles are 0.x API.

## 9. Impact of peer certificate enforcement

`Options::peer_certificates_match_profile` is off by default. When enabled, the crate checks the peer leaf key and each signature and issuer key in the path selected by WebPKI. The trust anchor's signature on its child is checked; its self-signature is not. Normal name, time, path and revocation checks still apply. A rule is independent of the handshake signature schemes. Backend support and baseline verification can further limit the sets below: on the 3.x static build the baseline refuses an Ed25519 signature on a path before any rule runs (decision 0018).

In this table, EC means P-256, P-384 or P-521; SHA-2 means SHA-256, SHA-384 or SHA-512. RSA-PSS uses matching digest and MGF1 and digest-length salt. A bounded exponent is an RSA public exponent that is odd with 2^16 < e < 2^256. Issuer key rules match leaf rules except where stated.

| Profile | Leaf key rule | Chain signature and issuer key rule | Source |
|---|---|---|---|
| `unrestricted` | EC, RSA at least 2048, Ed25519, ML-DSA-87 | ECDSA with any EC and SHA-2; RSA-PSS or PKCS#1 v1.5 with SHA-2; Ed25519 or ML-DSA-87 | Crate recommendation, sections 3 and 5 |
| `preferred` | EC, RSA at least 3072, ML-DSA-65 or -87 | ECDSA with any EC and SHA-2; RSA-PSS or PKCS#1 v1.5 with SHA-2. Issuers: EC or RSA at least 3072 | ASD ISM December 2026, ISM-1763 p. 8, ISM-1991 p. 9, ISM-1765 p. 10, ISM-1374 p. 20 |
| `cnsa2` | ML-DSA-87 only | ML-DSA-87 only | CNSSP 15 December 2024, Annex B ¶1, pp. B-1–B-2 |
| `cnsa1` | P-384 or exactly RSA-3072 or RSA-4096, bounded exponent | ECDSA P-384/SHA-384, RSA-PSS/SHA-384 or RSA PKCS#1 v1.5/SHA-384 | RFC 8603 §4.1; RFC 9151 §§5.2, 5.4, 6.3, 7.2 |
| `bsi` | EC or RSA at least 3000, bounded exponent | ECDSA P-256/SHA-256, P-384/SHA-384 or P-521/SHA-512; RSA-PSS with SHA-2 | TR-02102-2 2026-01 §§3.4.3, 3.6, Tables 12 and 14; TR-02102-1 2026-01 §5.3.1 (p. 52) |
| `fips1403` | EC, even-bit RSA at least 2048 with bounded exponent, ML-DSA-87 | ECDSA with any EC and SHA-2; RSA-PSS or PKCS#1 v1.5 with SHA-2; ML-DSA-87 | SP 800-52r2 §3.3.3, §3.2, Table 3-1 (pp. 10-11) and Table 4-1 (p. 34); FIPS 186-5 §§5.1, 5.4, 6.4, 7; CMVP approved algorithm lists |
| `fips1402` | EC or RSA at least 2048, bounded exponent | ECDSA with any EC and SHA-2; RSA-PSS or PKCS#1 v1.5 with SHA-2 | SP 800-52r2 §3.3.3; SP 800-131A r2 Table 2; FIPS 140-2 IG A.14 pp. 221–222; FIPS 186-4 §§5.5, 6.4, Appendix B.3.1 (p. 52) |
| `kcmvp` | P-256 or exactly RSA-2048 or RSA-3072, bounded exponent | ECDSA P-256/SHA-256 or RSA-PSS/SHA-256 | GVI Part 2 (October 2025) pp. 5, 102-103 and 114 |

`kcmvp` with the option refuses a chain signed with RSA PKCS#1 v1.5, which most public RSA chains are, and any path with a P-384 or P-521 key or an RSA-4096 key on it. Check what your peers' CAs sign with before you turn it on.

`preferred` with the option refuses an all-ML-DSA chain until ASD publishes a TLS certificate rule for ML-DSA: ISM-1374 requires SHA-2-based TLS certificates. On 3.x, `cnsa2` fails resolution before this rule applies.

| Setting | Benefit | Downside and audience |
|---|---|---|
| Off | Supports mixed PKIs during transition; existing behavior remains. | Does not enforce profile certificate rules. Use during migration where peers still need the baseline. |
| On | Refuses leaf keys and selected chains outside the profile. | May reject existing peers. Enable when the deployment requires the profile's certificate rules and its PKI is ready. |

Without the option, `cnsa1` can accept a path that violates RFC 9151; such a connection is not a CNSA-compliant connection. SP 800-52r2 §§3.5.3 and 4.5.3 require checking client and server public key length when a mechanism is available; the option supplies that mechanism. Other conformance requirements remain.

| Date | Transition |
|---|---|
| Now through 2030 | Classical and post-quantum PKIs coexist (IR 8547 §3.2; CNSSP 15 ¶18). Non-updatable NSS equipment is phased out by 31 December 2030. |
| After 2030 | ECDSA, EdDSA and RSA at every approved strength are deprecated (IR 8547 §4.1.1 Table 2). |
| 31 December 2031 | CNSA 2.0 is mandatory for all protocol use (CNSSP 15 ¶18); a strict `cnsa2` chain is required for that use. |
| After 2035 | ECDSA, EdDSA and RSA at every approved strength are disallowed (IR 8547 §4.1.1 Table 2). |

**Direct-rustls bypass:** Code driving rustls directly bypasses crate enforcement; `crypto_provider` alone does not enforce certificate rules. The crate makes consistent policy easy; adoption closes the gap.

**Server resumption:** Never share server session storage or ticket keys between configurations enforcing a rule and configurations that do not, or between different rules. A resumed session skips certificate verification. Default stores are isolated. The same holds between configurations whose client verifiers carry different identity checks ([decision 0009](decisions/0009-peer-identity-check.md)), and between one with `Options::refuse_256_bit_curves` and one without, whether or not clients authenticate.

**Selected-path alternative rejection:** If WebPKI selects a non-compliant path, the connection is refused even if a compliant alternative exists. No alternative path search weakens this fail-closed decision. CRL signatures use the baseline list, not the profile rule; `Options::refuse_256_bit_curves` narrows that list. Dual-signature and composite certificates are unsupported (IR 8547 §3.2).

## 10. Message authentication

HMAC (FIPS 198-1) is the first family governed outside TLS. `admit(profile, options)` returns an `Admitted` with the profile's MACs on this backend's module, independently of `resolve`: on the 3.x line, `resolve(Profile::Cnsa2, ..)` is refused for want of ML-DSA, but `admit(Profile::Cnsa2, ..)` admits HMAC-SHA384 and HMAC-SHA512. `admit` never refuses; a family left empty refuses each constructor with `CryptoError::NotInProfile`. `Admitted` is read-only and built only by `admit`. An entry the module line lacks is recorded in `Admitted::excluded()` and refused with `CryptoError::Unavailable`, as direct operations refuse it (section 1). `hmac::Key::new(&admitted, algorithm, key)` refuses an algorithm the profile does not admit, then a key outside the profile's length range. `assert_admitted_approved(&admitted, families)` walks the admitted cells of the families named, after the FIPS-mode check and separately from `assert_module_approves`, and refuses `kcmvp` before anything else (section 6); it refuses a TLS family with `CryptoError::FamilyNotAdmitted`, and, when `Family::Kdf` is named, a profile that admits an empty KDF `info` (section 11).

Where a governing text names no MAC, the profile follows the guidance documents the text itself cites or contains ([decision 0008](decisions/0008-silence-rule.md)).

| Profile | MACs, in preference order | Source |
|---|---|---|
| `unrestricted` | HMAC-SHA512, HMAC-SHA384, HMAC-SHA256 | The inventory |
| `preferred` | HMAC-SHA512, HMAC-SHA384, HMAC-SHA256 | ISM-1772 (p. 15), ISM-0998 (p. 16) and ISM-1375 (p. 20); SHA-2 output of at least 224 bits, ISM-1766 (p. 11). HMAC-SHA256 "will not be approved beyond 2030" (section 4, item 9) |
| `cnsa2` | HMAC-SHA384, HMAC-SHA512 | CNSSP 15 (December 2024) Annex B (p. B-1): SHA-384 or SHA-512; ¶8a and footnote 1 (p. 5): RFC 9206 and RFC 9151 as protocol guidance; RFC 9206 §4 and §8 |
| `cnsa1` | HMAC-SHA384; HMAC-SHA256 with `Options::cnsa1_unclassified_nss` | CNSSP 15 (2016) Annex B (p. B-1): SHA-384; RFC 9151 §4; ¶2b (p. B-2) for the option |
| `bsi` | HMAC-SHA512, HMAC-SHA384, HMAC-SHA256 | TR-02102-1 §5.2 (pp. 49-50) with the hashes of Table 4.1 (p. 47) |
| `fips1403` | HMAC-SHA512, HMAC-SHA384, HMAC-SHA256 | FIPS 198-1; SP 800-131A r2 Table 8 (p. 18) and Table 9 (p. 20) |
| `fips1402` | HMAC-SHA512, HMAC-SHA384, HMAC-SHA256 | FIPS 140-2 Annex A, Message Authentication 3 (p. 3); SP 800-131A r2 Table 9 (p. 20) |
| `kcmvp` | HMAC-SHA512, HMAC-SHA384, HMAC-SHA256 | GVI Part 2 p. 4; key length, Part 2 pp. 55-56; tags, Part 1 p. 77 |

SHA-1, SHA-224, SHA-512/t and SHA3 are not offered. BSI TR-02102-1 Remark 4.2(i) says to avoid SHA-1 even in HMAC, and CNSSP 15 (2024) Annex B and the ISM's hash controls (p. 11) restrict SHA3 to internal use.

- **Key length.** At least 112 bits under every profile, the module's approved minimum (SP 800-131A r2 §10 Table 9, p. 20; "Key Length: 112-524288" in the AWS-LC FIPS 3.1.0 security policies, Table 5, p. 9), and at least 128 under `bsi` (TR-02102-1 Table 5.2, p. 50). Under `kcmvp`, at least the hash's output length: 64, 48 and 32 bytes for HMAC-SHA512, -SHA384 and -SHA256 (GVI Part 2 pp. 55-56). `mac_key_min_bits(profile, algorithm)` gives the minimum. At most 524288 bits, the module's tested maximum. A key shorter or longer is refused with `CryptoError::MacKeyLength`. No profile sizes a key to the data it protects: SP 800-107 r1 §5.3.2 (pp. 13-14) says a key "shall have a security strength that meets or exceeds the security strength required to protect the data", and that is the caller's to meet.
- **Tags are full length.** `hmac::Key::verify` refuses a tag of any other length; the crate offers no truncation.
- **Module approval.** On the 3.x line the HMAC cells are `Approved` (Table 5 of each certificate's security policy). On 4.x they are `Approved` the same way (Table 5, #5596 pp. 9-10, #5595 p. 12). So `assert_admitted_approved(&admitted, &[Family::Mac])` passes every profile but `kcmvp` on both lines, `unrestricted` included: the empty-`info` refusal applies only when `Family::Kdf` is named (section 11). It refuses `kcmvp` with `NoKcmvpValidation` (section 6).

## 11. Key derivation

HKDF (RFC 5869; SP 800-56C Rev. 2 §5) and the one-step KDF (SP 800-56C Rev. 2 §4.1, with a hash) are governed outside TLS. `admit(profile, options)` gives an `Admitted` whose `kdfs()` are the profile's KDFs on this backend's module, independently of `resolve`. `kdf::derive(&admitted, secret, &spec, len)` takes `kdf::Spec::Hkdf { algorithm, salt, info }` or `kdf::Spec::OneStep { algorithm, fixed_info }`. It refuses an algorithm that is not of the specification's kind (`CryptoError::KdfSpecMismatch`), then a KDF the profile does not admit (`CryptoError::NotInProfile`, or `CryptoError::Unavailable` for one the module line lacks), then an empty `info` or `fixed_info` under any profile but `unrestricted` (`CryptoError::KdfInfoEmpty`), then under `kcmvp` a salt that is too short (`CryptoError::KdfSaltLength`), then an output length outside the KDF's bounds (`CryptoError::KdfOutputLength`), then an empty secret (`CryptoError::KdfSecretEmpty`). `assert_admitted_approved(&admitted, &[Family::Kdf])` refuses `unrestricted` with `CryptoError::KdfInfoMayBeEmpty`, after the FIPS-mode check and before any cell: `unrestricted` admits an empty `info`, which the module does not approve. It promises no approval; it also admits entries no module approves (X25519, ChaCha20-Poly1305), so `assert_module_approves` could never pass it either. `kdf::derive` under `unrestricted` still derives with an empty `info`. The assertion refuses `kcmvp` with `NoKcmvpValidation` before the FIPS-mode check (section 6), and for every other profile walks the KDF cells ([decision 0010](decisions/0010-hkdf.md), [decision 0011](decisions/0011-ecdh-and-one-step-kdf.md)).

| Profile | HKDF, in preference order | One-step KDF, after the HKDFs | Source |
|---|---|---|---|
| `unrestricted` | HKDF-SHA512, HKDF-SHA384, HKDF-SHA256 | SHA-512, SHA-384, SHA-256 | The inventory |
| `preferred` | HKDF-SHA512, HKDF-SHA384, HKDF-SHA256 | SHA-512, SHA-384, SHA-256 | ISM p. 13 cites SP 800-56C Rev. 2, which specifies both methods; SHA-2 output of at least 224 bits, ISM-1766 (p. 11). SHA-256 "will not be approved beyond 2030" (section 4, item 9) |
| `cnsa2` | HKDF-SHA384, HKDF-SHA512 | none | CNSSP 15 (December 2024) ¶8a (p. 5): RFC 9151 §4, which reaches HKDF only; Annex B (p. B-1): SHA-384 or SHA-512 |
| `cnsa1` | HKDF-SHA384; HKDF-SHA256 with `Options::cnsa1_unclassified_nss` | none | CNSSP 15 (2016) Annex B (p. B-1): SHA-384; RFC 9151 §4, which reaches HKDF only; ¶2b (p. B-2) for the option |
| `bsi` | HKDF-SHA512, HKDF-SHA384, HKDF-SHA256 | none | TR-02102-1 Table B.1 and §B.1.1 (p. 73), which recommend HKDF and the two-step KDF only, with the hashes of Table 4.1 (p. 47) |
| `fips1403` | HKDF-SHA512, HKDF-SHA384, HKDF-SHA256 | SHA-512, SHA-384, SHA-256 | SP 800-56C Rev. 2 §4 (pp. 11-16) and §5 (pp. 17-20); SP 800-131A Rev. 2 §6 (p. 12) |
| `fips1402` | HKDF-SHA512, HKDF-SHA384, HKDF-SHA256 | SHA-512, SHA-384, SHA-256 | FIPS 140-2 Annex D (p. 1), items 12 and 13; the one-step KDF through item 12 (SP 800-56C Rev. 1) and IG D.8 Scenario X1 (p. 241) |
| `kcmvp` | HKDF-SHA512, HKDF-SHA384, HKDF-SHA256 | SHA-512, SHA-384, SHA-256 | GVI Part 1 C.5 (pp. 80-81) and D.2 (p. 85): a derivation built on approved HMAC or hashes, with the input secret as the message; the hashes of Part 2 p. 3 |

SHA-1, SHA-224, SHA-512/t and SHA3 are not offered, nor the HMAC-based or KMAC-based one-step KDF.

- **Salt.** HKDF only. `None` and an empty salt both become HashLen zero bytes before the module is called: RFC 5869's default, the same bytes as SP 800-56C Rev. 2's one-block default, and the module's approved path. Under `kcmvp` any other salt must be at least the hash's output length, 64, 48 or 32 bytes, or it is refused with `CryptoError::KdfSaltLength`, after the empty-`info` check: the salt is the key of extract's HMAC, which the GVI requires to be an approved one (Part 1 C.5, pp. 80-81; Part 2 pp. 55-56). The GVI also has the module set that key itself or generate it with its DRBG when the input secret is the message (Part 1 D.2, p. 85). The crate cannot tell where a caller's salt came from, so that is the caller's to meet; `None` leaves it to the crate. `hkdf_salt_min_len(profile, algorithm)` gives the minimum, 0 under every other profile.
- **`info` and `fixed_info`.** Put in them what the key is bound to: a purpose label, the parties' identifiers, the public keys each contributed (SP 800-56A Rev. 3 §5.8.2, p. 54). The one-step KDF hashes `fixed_info` as given; the caller encodes it (SP 800-56C Rev. 2 §4.1 item c, pp. 13-14, which leaves its format to SP 800-56A and SP 800-56B; RFC 7518 §4.6.2 for JOSE). Only `unrestricted` derives with an empty one (section 4, item 12).
- **Lengths.** HKDF: output 1 to 8160, 12240 or 16320 bytes for SHA-256, SHA-384 and SHA-512. One-step: output 1 to 2^30 bytes, AWS-LC's bound on both module lines. Any non-empty secret. The certificates' narrower tested ranges are section 4, items 11 and 15.
- **No extract.** HKDF's pseudorandom key is never returned (SP 800-56C Rev. 2 §5).
- **Module approval.** On the 3.x line the HKDF and one-step cells are `Approved` (Table 5, p. 10, of each certificate's security policy; the one-step row names no hash, and its certificates A6288 and A6176 list SHA2-256, SHA2-384 and SHA2-512). On 4.x they are `Approved` the same way (Table 5, #5596 p. 10, #5595 p. 13). #5596's one-step rows name no hash either, and A7903 lists SHA2-256, SHA2-384 and SHA2-512; #5595's second row, whose first certificate is A7856, names them itself. So `assert_admitted_approved(&admitted, &[Family::Kdf])` passes every profile but `unrestricted` and `kcmvp` on both lines, refuses `unrestricted` with `KdfInfoMayBeEmpty`, and refuses `kcmvp` with `NoKcmvpValidation` (section 6).

## 12. Key agreement

ECDH outside TLS is governed through `ecdh` ([decision 0011](decisions/0011-ecdh-and-one-step-kdf.md)). `admit(profile, options)` gives an `Admitted` whose `key_agreements()` are the profile's curves on this backend's module, independently of `resolve` and of the TLS groups. `ecdh::EphemeralKey::generate(&admitted, algorithm)`, `ecdh::StaticKey::from_pkcs8_der` and `ecdh::StaticKey::from_scalar` refuse a curve the profile does not admit with `CryptoError::NotInProfile`; `agree` derives through `kdf` under the same profile, so its KDF must be admitted too (section 11).

| Profile | ECDH, in preference order | Source |
|---|---|---|
| `unrestricted` | P-384, P-521, P-256, X25519 | The inventory |
| `preferred` | P-384, P-521, P-256 | ISM-1761 (p. 8), "preferably the NIST P-384 curve". X25519 excluded: ISM-1761 names only the NIST curves |
| `cnsa2` | none | CNSSP 15 (December 2024) Annex B ¶1 (p. B-1): ML-KEM-1024 is the only key establishment |
| `cnsa1` | P-384 | CNSSP 15 (2016) Annex B ¶1 (p. B-1). `Options::cnsa1_unclassified_nss` does not widen it: ¶2b (p. B-2) requires NSA consultation for any other curve |
| `bsi` | none | TR-02102-1 Table B.3 (p. 75) recommends only Brainpool curves, which no backend implements. The NIST curves appear only in the Appendix C.2 MLS suites and, for TLS, in TR-02102-2 |
| `fips1403` | P-384, P-521, P-256 | SP 800-56A Rev. 3 Appendix D, Table 24 (p. 132); IG C.A (p. 135); IG D.F Scenario 2 (pp. 187-188). X25519 excluded: IG C.K Resolution 5 (p. 160) |
| `fips1402` | P-384, P-521, P-256 | FIPS 140-2 Annex D item 3 (SP 800-56A Rev. 3), Table 24; IG D.8 Scenario X1 (p. 241). X25519 excluded: not in Table 24 |
| `kcmvp` | P-256 | GVI Part 2 p. 6. P-384, P-521 and X25519 excluded: not listed. Cofactor multiplication: section 4, item 46 |

- **One-pass Diffie-Hellman, both roles.** The party that generates a key for one agreement uses `EphemeralKey`, whose `agree` consumes it; the party whose key is imported uses `StaticKey` (SP 800-56A Rev. 3 §6.2.2.2). Static-static agreement is not offered.
- **DHKEM.** `kdf::Spec::Dhkem { algorithm }` gives RFC 9180 §4.1's KEM shared secret, for the RFC 9180 §7.1 Table 2 pairings only (P-256 and X25519 with HKDF-SHA256, P-384 with HKDF-SHA384, P-521 with HKDF-SHA512); its HKDF must be admitted too. Under `kcmvp` that is DHKEM(P-256, HKDF-SHA256) only.
- **Strength.** Every admitted curve and KDF pair meets SP 800-56C Rev. 2 §7 (p. 26): SHA-256 covers P-521's 256 bits.
- **End dates.** Section 7 gives each text's dates for ECDH: deprecated after 2030 and disallowed after 2035 (NIST IR 8547), not approved beyond 2030 (the ISM), recommended alone to the end of 2031 (TR-02102-1), CNSA 1.0 algorithms "are acceptable in all products through 31 December 2025" (CNSSP 15 (2024) ¶18). Nothing is removed before a text's date.
- **The sealed boxes.** The version-1 box, `sealbox`, is ECDH on P-384 with HKDF-SHA384 and AES-256-GCM, so it refuses unless the profile admits all three: `bsi`, `cnsa2` and `kcmvp` refuse it (section 13). `cnsa2` admits the ML-KEM box, `sealbox::mlkem` (section 16).
- **Module approval.** On every module the ECDH cells are `NotApproved`: the security policy makes its SP 800-56A Rev. 3 assurances conditional on the TLS protocol and ephemeral keys, and "does not support static keys" (p. 20 on 3.x; #5596 p. 22, #5595 pp. 29-30). Inside TLS those conditions hold, which `capability::handling` names for the secp256r1 and secp384r1 groups ([decision 0020](decisions/0020-4x-security-policies-and-handling.md) §7). X25519 is `NotApproved` everywhere (IG C.K Resolution 5), as it is as a TLS group. So `assert_admitted_approved(&admitted, &[Family::KeyAgreement])` refuses every profile that admits ECDH, on both lines, `kcmvp` with `NoKcmvpValidation` (section 6); it passes `bsi` and `cnsa2`, which admit none.

## 13. AEAD

AES-GCM and ChaCha20-Poly1305 outside TLS are governed through `aead` ([decision 0013](decisions/0013-aead.md)). `admit(profile, options)` gives an `Admitted` whose `aeads()` are the profile's AEADs on this backend's module, independently of `resolve` and of the TLS cipher suites. `aead::Key::new(&admitted, algorithm, key)` refuses an AEAD the profile does not admit (`CryptoError::NotInProfile`, or `CryptoError::Unavailable` for one the module line lacks), then a key of the wrong length (`CryptoError::AeadKeyLength`), then a key the module refuses (`CryptoError::AeadKey`).

| Profile | AEADs, in preference order | Source |
|---|---|---|
| `unrestricted` | AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305 | The inventory |
| `preferred` | AES-256-GCM, AES-128-GCM | ISM p. 6: "The only approved symmetric cryptographic algorithm is … AES"; ISM-1769 (p. 11), AES-128, AES-192 or AES-256, "preferably AES-256"; GCM is named on p. 11, preferred by ISM-1771 (p. 15) and ISM-0998 (p. 16), and required for TLS by ISM-1369 (p. 20). ChaCha20-Poly1305 excluded: p. 6 and ISM-0471 (p. 7) |
| `cnsa2` | AES-256-GCM | CNSSP 15 (December 2024) Annex B ¶1 (p. B-1), AES "Use 256 bit keys"; ¶8a and footnote 1 (p. 5): RFC 9151 §4 (AES-256 in GCM) and RFC 9206 as protocol guidance |
| `cnsa1` | AES-256-GCM | CNSSP 15 (2016) Annex B ¶1 (p. B-1), "Use 256 bit keys"; RFC 9151 §4. `Options::cnsa1_unclassified_nss` does not widen it: ¶2b (p. B-2) names RSA, DH and SHA-256 only |
| `bsi` | AES-256-GCM, AES-128-GCM | TR-02102-1 Table 3.1 (p. 40), Table 3.2 (p. 42) and §3.1.2 (pp. 42-43). ChaCha20-Poly1305 excluded: §3.2 (p. 44), "no dedicated stream ciphers are recommended" |
| `fips1403` | AES-256-GCM, AES-128-GCM | The CMVP SP 800-140C list §6.2.2.1 (FIPS 197-upd1, SP 800-38D), through SP 800-140C r2 §6.2 (p. 2); SP 800-131A r2 Table 1 (p. 7). ChaCha20-Poly1305 excluded: SP 800-140C r2 §6.1 (p. 2) precludes every function not on the §6.2 list |
| `fips1402` | AES-256-GCM, AES-128-GCM | FIPS 140-2 Annex A (pp. 1, 3); IV rules in FIPS 140-2 IG A.5. ChaCha20-Poly1305 excluded: Annex A |
| `kcmvp` | AES-256-GCM, AES-128-GCM | GVI Part 2 p. 3; AES is allowed from 1 January 2026, Part 1 p. 77. IV rules in Part 1 C.1 (pp. 74-75), against which section 4, item 45 sets the crate's construction. ChaCha20-Poly1305 excluded: not listed |

- **Nonces.** A seal never takes a caller's nonce. AES-GCM seals under a 96-bit IV the module draws from its DRBG inside the seal (FIPS 140-3 IG C.H Scenario 2, p. 151); ChaCha20-Poly1305 seals under 12 bytes the crate draws from the module's DRBG. Opening takes the nonce stored beside the ciphertext, which IG C.H Additional Comment 7 (pp. 154-155) allows.
- **The seal limit.** Each key refuses its 2^32 + 1th seal with `CryptoError::AeadLimit` (SP 800-38D §8.3, p. 21; RFC 7518 §8.4; TR-02102-1 §3.1.2, p. 42), whatever the algorithm. A seal that passes the length and limit checks counts even if the module then fails it; a seal refused with `AeadPlaintextLength` or `AeadLimit` does not. Opening does not count. The count is per key object (section 4, item 18).
- **Lengths.** A 16-byte tag, always (SP 800-38D §5.2.1.2, p. 9; RFC 7518 §5.3; RFC 8439 §4). A plaintext of at most 2^36 − 32 bytes for AES-GCM (SP 800-38D §5.2.1.1, p. 8) and 274,877,906,879 bytes for ChaCha20-Poly1305 (one byte below RFC 8439 §2.8's P_MAX, because the module refuses that length); longer is `CryptoError::AeadPlaintextLength`, before the count and the module.
- **End dates.** AES-128 "will not be approved beyond 2030" under the ISM (p. 11); `preferred` keeps AES-128-GCM until a later transition point, with a warning first (section 7). NIST (IR 8547 §4.1.3, Table 6, p. 18) and BSI set no end date for AES. Nothing is removed before a text's date.
- **The sealed boxes.** `sealbox` builds its AES-256-GCM key through `aead::Key`, and refuses unless the profile admits ECDH on P-384, HKDF-SHA384 and AES-256-GCM (section 12). Every profile that admits the first two admits the third. `sealbox::mlkem` also builds its key through `aead::Key`, and refuses unless the profile admits ML-KEM-1024, HKDF-SHA384 and AES-256-GCM (section 16).
- **Module approval.** On the 3.x line AES-128-GCM and AES-256-GCM are `Approved`: Table 5 (p. 8) lists AES-GCM with internal IV generation, mode 8.2.2, keys 128 and 256, and §2.7's Scenario 2 (pp. 18-19 of #5314, p. 19 of #5298) names the random-nonce functions the crate calls. §2.11 (p. 21) limits GCM with internal IV generation to TLS; it describes the TLS IV construction, and the crate reads Scenario 2 as the protocol-independent claim it is (decision 0013). ChaCha20-Poly1305 is `NotApproved`, absent from both policies. 4.x reads the same: Table 5 (#5596 p. 8, #5595 p. 10), §2.7 Scenario 2 (#5596 pp. 20-21, #5595 p. 28) and §2.11 (#5596 p. 25, #5595 p. 32); ChaCha20-Poly1305 is absent. So `assert_admitted_approved(&admitted, &[Family::Aead])` passes every profile but `unrestricted` and `kcmvp` on both lines, and refuses `kcmvp` with `NoKcmvpValidation` (section 6).

## 14. Hashing

SHA-2 (FIPS 180-4) and SHA-3 (FIPS 202) outside TLS are governed through `digest` ([decision 0014](decisions/0014-hashing.md)). `admit(profile, options)` gives an `Admitted` whose `hashes()` are the profile's hash functions on this backend's module, independently of `resolve` and of the hashes inside TLS. `digest::digest(&admitted, hash, data)` and `digest::Hasher::new(&admitted, hash)` refuse a hash the profile does not admit (`CryptoError::NotInProfile`, or `CryptoError::Unavailable` for one the module line lacks), then one the backend does not implement (`CryptoError::Unavailable`).

| Profile | Hashes, in preference order | Source |
|---|---|---|
| `unrestricted` | SHA-512, SHA-384, SHA-256, SHA3-512, SHA3-384, SHA3-256 | The inventory |
| `preferred` | SHA-512, SHA-384, SHA-256 | ISM p. 6: "The only approved hashing algorithm for general-purpose use is Secure Hashing Algorithm 2 (SHA-2)"; ISM-1767 (rev. 1, December 2024, SECRET), p. 11: "an output size of at least 256 bits is used, preferably SHA-384 or SHA-512". SHA-3 excluded: "approved exclusively for use within ML-DSA and ML-KEM" (p. 6), "restricted to use within internal steps of ML-DSA and ML-KEM" (p. 11) |
| `cnsa2` | SHA-384, SHA-512 | CNSSP 15 (December 2024) Annex B ¶1 (p. B-1): "Use SHA-384 or SHA-512 to protect up to TOP SECRET". SHA3 excluded: SHA3-384 or SHA3-512 "allowed for internal hardware functionality (e.g. boot-up integrity checks) only" (p. B-2). Annex B governs over RFC 9206 §4's SHA-384 alone: footnote 1 (p. 5) says the RFCs "will need to be updated for CNSA 2.0 algorithms" |
| `cnsa1` | SHA-384; SHA-256 with `Options::cnsa1_unclassified_nss` | CNSSP 15 (2016) Annex B ¶1 (p. B-1): "Use SHA-384"; ¶2b (p. B-2), "SHA-256 in the near term", for the option. SHA-512 and SHA3 excluded: the edition names neither (decision 0008) |
| `bsi` | SHA-512, SHA-384, SHA-256, SHA3-512, SHA3-384, SHA3-256 | TR-02102-1 Table 4.1 (p. 47), "Recommended hash functions" |
| `fips1403` | SHA-512, SHA-384, SHA-256, SHA3-512, SHA3-384, SHA3-256 | The CMVP SP 800-140C list §6.2.4.1 (FIPS 180-4) and §6.2.4.2 (FIPS 202), through SP 800-140C r2 §6.2 (p. 2); SP 800-131A r2 Table 8 (pp. 18-19); FIPS 140-3 IG C.C Resolution 1 (p. 138), SHA-3 "as the standalone functions" |
| `fips1402` | SHA-512, SHA-384, SHA-256, SHA3-512, SHA3-384, SHA3-256 | FIPS 140-2 Annex A (p. 2); FIPS 140-2 IG A.11 Resolution 1 (p. 216) |
| `kcmvp` | SHA-512, SHA-384, SHA-256, SHA3-512, SHA3-384, SHA3-256 | GVI Part 2 p. 3 |

- **Full length only.** `digest` and `Hasher::finish` return the whole digest: 32, 48 or 64 bytes (`HashAlgorithm::output_len`). The crate offers no truncation, so FIPS 140-3 IG C.L (p. 163) and SP 800-107 Rev. 1 §5.1 (p. 9), which set the rules for a truncated digest, do not apply.
- **Strength is the caller's.** `preferred` follows the ISM's SECRET-level control. The TOP SECRET control ISM-1768 (p. 11) asks for an output of at least 384 bits, and TR-02102-1 (p. 46) advises 384 bits where collision resistance matters for long-lived systems; neither is a profile rule.
- **Input length.** No check: a slice cannot reach SHA-256's limit of 2^64 bits (FIPS 180-4 §1, p. 3) on a supported platform, and FIPS 202 sets none; a SHA-256 `Hasher` fed 2^61 bytes or more then gives a non-conforming digest from `finish`, because the module's bit count wraps silently, and aws-lc-rs panics in `Hasher::update` only once the bytes fed pass `u64::MAX` (section 4, item 28; [decision 0014](decisions/0014-hashing.md)).
- **End dates.** The ISM says "SHA-224 and SHA-256 will not be approved beyond 2030" (p. 11); `preferred` keeps SHA-256 until a later transition point, with a warning first (section 7). CNSA 1.0 algorithms "are acceptable in all products through 31 December 2025", and CNSA 2.0 algorithms "are mandated for all protocol use by 31 December 2031" (CNSSP 15 (2024) ¶18, p. 8; section 3). NIST sets no end date for SHA-256 or SHA-3 (IR 8547). Nothing is removed before a text's date.
- **Inside TLS and signatures.** The provider's own hashes, and the hash inside a signature or certificate, are not governed here: TLS follows `resolve`. A certificate signed with a SHA-3 hash is refused, because the crate's verifiers name no SHA-3 signature algorithm and no peer-certificate rule lists a SHA-3 one.
- **Module approval.** On the 3.x line all six hashes are `Approved`: Table 5 (p. 11 of both security policies) lists SHA2-256, SHA2-384 and SHA2-512 and SHA3-256, SHA3-384 and SHA3-512, the latter on A6294 (#5314) and A6183 (#5298), and each policy calls SHA-3 "a standalone message digest algorithm" (#5314 p. 20, #5298 p. 21). 4.x reads the same: Table 5 (#5596 p. 12, #5595 p. 16), and SHA-3 is "a standalone message digest algorithm" (#5596 p. 23, #5595 p. 30). So `assert_admitted_approved(&admitted, &[Family::Hash])` passes every profile but `kcmvp` on both lines, and refuses `kcmvp` with `NoKcmvpValidation` (section 6).

## 15. Signatures outside TLS

Signing and verification outside TLS are governed through `signature` for keys made by `signature::KeyPair::generate` or `KeyPair::from_pkcs8_der`, and for `signature::verify` and `signature::verify_fixed` ([decision 0015](decisions/0015-signatures.md)). `admit(profile, options)` gives an `Admitted` whose `signatures()` are the profile's signature algorithms on this backend's module, independently of `resolve` and of the TLS key lists (section 3). `signature::KeyPair::generate(&admitted, alg)`, `KeyPair::from_pkcs8_der(&admitted, alg, der)` and `signature::verify(&admitted, alg, public_key, msg, sig)`, with `signature::verify_fixed` of the same arguments, refuse an algorithm the profile does not admit (`CryptoError::NotInProfile`, or `CryptoError::Unavailable` for one the module line lacks), then an input of the wrong shape (`CryptoError::SignaturePublicKey`, `CryptoError::SignaturePrivateKey`), then what the module refuses.

| Profile | Signatures, in preference order | Source |
|---|---|---|
| `unrestricted` | ML-DSA-87; ECDSA P-384, P-521 with SHA-512, P-521 with SHA-384, P-256; Ed25519; RSA 4096, 3072 and 2048 with PSS, then with PKCS#1 v1.5 | The inventory |
| `preferred` | ML-DSA-87; ECDSA P-384, P-521 with SHA-512, P-256; RSA 4096 and 3072 with PSS, then with PKCS#1 v1.5 | ISM-1991 (p. 9), "preferably ML-DSA-87"; ISM-1763 (p. 8), P-256, P-384 or P-521, "preferably the NIST P-384 curve"; ISM-1765 (p. 10), "a modulus of at least 3072 bits". The ISM names no RSA padding, so both are admitted. Ed25519 excluded: not on the approved list (pp. 5-6). P-521 with SHA-384 excluded, below |
| `cnsa2` | ML-DSA-87 | CNSSP 15 (December 2024) Annex B ¶1 (p. B-1), "ML-DSA-87 to protect up to TOP SECRET" |
| `cnsa1` | ECDSA P-384; RSA 4096 and 3072 with PSS, then with PKCS#1 v1.5; RSA 2048 with PSS and with PKCS#1 v1.5 with `Options::cnsa1_unclassified_nss` | CNSSP 15 (2016) Annex B ¶1 (p. B-1): ECDSA "Use Curve P-384", RSA "Minimum 3072 bit-modulus", both under FIPS 186-4, whose §5.5 (p. 24) approves both paddings; ¶2b (p. B-2) for the option. ECDSA P-256 is not added by the option: ¶2b requires NSA consultation for "curves other than P-384" |
| `bsi` | RSA 4096 and 3072 with PSS | TR-02102-1 Table 5.4 (p. 52), EMSA-PSS; §5.3.1 (p. 52), "The length of the modulus n should be at least 3000 bits"; §1.5 (p. 22), PKCS#1 v1.5 not recommended "in new systems, neither for encryption nor for signature generation". ECDSA excluded: Table B.3 (p. 75) recommends Brainpool curves only. ML-DSA excluded: §5.3.4 (p. 54) recommends it "only in combination with a classic signature scheme". Ed25519 excluded: not in Table 5.3 (p. 51) |
| `fips1403` | the `unrestricted` list without P-521 with SHA-384 | The CMVP SP 800-140C list §6.2.3.1 (FIPS 186-5, FIPS 204), through SP 800-140C r2 §6.2 (p. 2); FIPS 186-5 §5.1 (p. 16), §5.4 (p. 18), §7.1 (p. 26); SP 800-131A r2 Table 2 (p. 9). P-521 with SHA-384 excluded, below |
| `fips1402` | ECDSA P-384, P-521 with SHA-512, P-521 with SHA-384, P-256; RSA 4096, 3072 and 2048 with PSS, then with PKCS#1 v1.5 | FIPS 140-2 Annex A (p. 2), FIPS 186-4 §5.5 (p. 24); RSA 4096 under FIPS 140-2 IG A.14 (p. 221). ML-DSA and Ed25519 excluded: not in Annex A |
| `kcmvp` | ECDSA P-256 | GVI Part 2 p. 5. RSA excluded: the text lists RSA-PSS with SHA2-224 and SHA2-256 only, and the crate's RSA variants use SHA-384. ML-DSA and Ed25519 excluded: not listed |

- **One list for every operation.** No profile's text splits generation from verification for these algorithms; SP 800-131A r2 Table 2's legacy-use split covers keys below 112 bits and DSA only.
- **P-521 with SHA-384.** FIPS 186-5 §6.1.1 (p. 21): "A hash function that provides a lower security strength than is associated with the bit length of n shall not be used." So `fips1403` and `preferred` exclude it. FIPS 186-4's signature text says only that such a hash "ordinarily should not be used" (§6.4, p. 30), so `fips1402` and `unrestricted` keep it.
- **RSA-PSS** is RSASSA-PSS with SHA-384, MGF1 with SHA-384 and a 48-byte salt (RFC 8017 §9.1; RFC 4055 §3.1; FIPS 186-5 §5.4(g), p. 18), and verification takes that salt length only. The PSS variants are not TLS key algorithms: `SignatureAlgorithm::tls_scheme()` is `None` for them, and `tls::CertificateKey::generate`, `CertificateKey::from_pkcs8_der` and `Resolved::admit_key` refuse them with `KeyNotInProfile`.
- **ECDSA encodings.** `sign` and `verify` use DER `Ecdsa-Sig-Value` (RFC 3279 §2.2.3). `KeyPair::sign_fixed` and `verify_fixed` use the fixed-width form of RFC 7518 §3.4: R then S, each big-endian and zero-padded to the curve's length, so 64 bytes for P-256 with SHA-256 (`ES256`), 96 for P-384 with SHA-384 (`ES384`) and 132 for P-521 with SHA-512 (`ES512`). The encoding is not part of the algorithm a profile admits, so the table above and the module cells govern both forms alike. The module computes the signature; the conversion between the forms is outside it. Every other algorithm, P-521 with SHA-384 included, has no fixed-width form and is refused with `CryptoError::SignatureFixedWidth`, after admission. Neither pair takes the other's encoding.
- **Key input.** `from_pkcs8_der` takes one DER OneAsymmetricKey (RFC 5958 §2) of the algorithm's form and nothing else: RFC 5480 and RFC 5915 for ECDSA, RFC 8410 for Ed25519, RFC 8017 A.1.2 for RSA (two primes, the variant's modulus, exponent 65537), RFC 9881 §6 for ML-DSA-87 (the seed, or the seed and the expanded key, which must be byte for byte the one the seed expands to, RFC 9881 §8.2). A carried public key must be the key's own. `verify` and `verify_fixed` take the raw public key only: an uncompressed SEC 1 point, a 32-byte Ed25519 key, a 2,592-byte ML-DSA-87 key (FIPS 204 Table 2) or an `RSAPublicKey`.
- **End dates.** ECDSA, EdDSA and RSA are deprecated after 2030 and disallowed after 2035 (NIST IR 8547 §4.1.1 Table 2). The ISM says ECDSA and RSA "will not be approved beyond 2030" (pp. 8, 10). TR-02102-1 recommends classic signatures "only … until the end of 2035" (§2.1, p. 28), and says "Signatures with RSA are expected to be recommended until 2035" (§5.3.1, p. 52). CNSA 1.0 algorithms "are acceptable in all products through 31 December 2025" (CNSSP 15 (2024) ¶18, p. 8). Nothing is removed before a text's date (section 7).
- **Module approval.** On 3.x the RSA-PSS cells are `Approved` under Table 5 of both security policies, whose RSA certificates show SHA2-384 with MGF1 and a 48-byte salt. On 3.x static, Ed25519 is `NotApproved`: #5314's Approved Services table (Table 12, pp. 24-25) lists RSA and ECDSA signature services and no EdDSA one; #5298 lists EdDSA (pp. 25-26). On 4.x every signature cell is `Approved` under Table 5 (FIPS 186-5 RSA and ECDSA, EDDSA, FIPS 204 ML-DSA), and Table 14 lists EDDSA for signature generation and verification (#5596 p. 31, #5595 p. 39). So `assert_admitted_approved(&admitted, &[Family::Signature])` refuses `kcmvp` with `NoKcmvpValidation` on every build (section 6), passes every other profile on 4.x, refuses `unrestricted` and `fips1403` on 3.x static, and passes every other profile on 3.x; `cnsa2` passes there because it admits no signature on 3.x, which is not a refusal.

## 16. Key encapsulation

ML-KEM (FIPS 203) is governed through `kem` ([decision 0021](decisions/0021-ml-kem.md)). `admit(profile, options)` gives an `Admitted` whose `kems()` are the profile's ML-KEM parameter sets and whose `kem_direct()` are those it admits as a direct AEAD key, in preference order. `kem::DecapsulationKey` and `kem::EphemeralDecapsulationKey` generate a key pair, `kem::EncapsulationKey` encapsulates to a peer's key, and decapsulation gives a `kem::SharedKey`. The shared secret K never leaves the crate: `SharedKey` has no byte accessor, and K leaves only through one of two exits, each admitted per profile.

| Profile | `kems` | `kem_direct` | Source |
|---|---|---|---|
| `unrestricted` | ML-KEM-1024, -768, -512 | 1024, 768, 512 | The inventory |
| `preferred` | ML-KEM-1024, -768 | 1024, 768 | ISM p. 5: ML-KEM approved "for encapsulating encryption session keys (and similar keys)"; p. 10: "The use of ML-KEM-768 and ML-KEM-1024 is approved", and ML-KEM-768 "will not be approved beyond 2030"; ISM-1995 (p. 10), "preferably ML-KEM-1024". The direct exit is this crate's reading of "encapsulating encryption session keys": K is the session key |
| `cnsa2` | ML-KEM-1024 | none | CNSSP 15 (December 2024) Annex B ¶1 (p. B-1): ML-KEM-1024 is the only key establishment. The direct exit is refused under the silence rule ([decision 0008](decisions/0008-silence-rule.md)): CNSSP 15 names no use of the KEM output and cites no guidance that does |
| `cnsa1` | none | none | CNSA 1.0 names no post-quantum algorithm |
| `bsi` | none | none | TR-02102-1 (2026-01) §2 (p. 26): "currently only recommends the hybrid use"; §2.4.3, Table 2.7 (p. 38) lists ML-KEM-768 and -1024 only. Pure ML-KEM is refused |
| `fips1403` | ML-KEM-1024, -768, -512 | 1024, 768, 512 | IG D.S Scenario 1 (19 August 2026 edition, p. 223) and the CMVP SP 800-140D list §6.2.10 name all three parameter sets. The direct exit is SP 800-227 §4.1 step 5 (p. 16) and §4.3 (pp. 19-20) |
| `fips1402` | none | none | Annex A and Annex D name no ML-KEM |
| `kcmvp` | none | none | ML-KEM is not listed. In SecP256r1MLKEM768 it is only the non-security component, which GVI Part 1 C.5 (pp. 79-81) allows without naming an algorithm |

- **The two exits.**
  - `SharedKey::derive` runs `kdf::derive` with K as the secret, under `kdf::Spec::Hkdf` or `Spec::OneStep` (SP 800-227 §4.3, SP 800-56C Rev. 2). It is admitted wherever the parameter set is in `kems` and the chosen KDF is in `kdfs`. Under `cnsa2` that is HKDF-SHA384 and -SHA512 only, because decision 0011 refuses the one-step KDF there. `Spec::Dhkem` is refused with `CryptoError::KdfSpecMismatch`, being DHKEM-only. Every `kdf` refusal applies unchanged.
  - `SharedKey::into_aead_key` makes K an AEAD key (SP 800-227 §4.1 step 5). It needs the parameter set in `kem_direct` and the AEAD in `aeads`. AES-256-GCM and ChaCha20-Poly1305 take K whole (32 bytes); AES-128-GCM takes its first 16 bytes (§4.3). The key is built through `aead::Key::new`, so the AEAD's own rules apply.
- **The preferred order** is ML-KEM-1024, -768, -512. `preferred`'s ML-KEM-768 ends after 2030 (section 7); there is no runtime mechanism, only the warning in these docs.
- **Refusal order.** Every operation that takes `&Admitted` refuses, in this order: a key or `SharedKey` used through another profile or options than it was made under (`CryptoError::KemBindingMismatch`); a parameter set the profile does not admit (`CryptoError::NotInProfile`) or the module line lacks (`CryptoError::Unavailable`); a wrong length (`CryptoError::KemEncapsulationKey`, `KemDecapsulationKey`, `KemCiphertext`); then the key checks. A module-internal failure is `CryptoError::Primitive`, whatever the input.
- **The binding.** A key and a `SharedKey` remember the profile and options of the `Admitted` they were made under. Any other `Admitted`, the same profile with different options included, is refused first, before admission. A key object made under `fips1403` cannot be used through an `unrestricted` `Admitted`. The binding covers the object: key material exported (a decapsulation key's `to_bytes` or an encapsulation key's `as_bytes`) and imported again with `from_bytes` is governed by the `Admitted` it is imported under.
- **Key checks.** `EncapsulationKey::from_bytes` takes the exact length and runs the FIPS 203 §7.2 modulus check: a coefficient of 3329 or more is refused, 3328 is accepted. `DecapsulationKey::from_bytes` takes the exact length of the expanded FIPS 203 form (Algorithm 16: `dk_PKE`, `ek`, `H(ek)`, `z`), runs the §7.3 hash check with the module's SHA3-256, then the §7.2 check on its embedded `ek`, both failing as `KemDecapsulationKey`. The crate runs them itself because neither module line refuses a bad `ek` or a stale `H(ek)` when the key is imported (probed on all four builds); each refuses it only later, at encapsulation or decapsulation (probed on the static build of each line, #5596 and #5314) ([decision 0021](decisions/0021-ml-kem.md)).
- **Decapsulation** checks only the ciphertext length. A ciphertext of the right length that was tampered with decapsulates to the implicit-rejection secret, with no error that tells it apart.
- **Ephemeral keys.** `EphemeralDecapsulationKey` has no serialization, and `decapsulate(self)` consumes it, so a second key establishment does not compile. That is SP 800-227 RS6 ([decision 0020](decisions/0020-4x-security-policies-and-handling.md) §7). `DecapsulationKey` is the static key: `to_bytes` returns the expanded form in `Zeroizing`, and `from_bytes` takes it back.
- **Module approval.** `assert_admitted_approved(&admitted, &[Family::Kem])` passes every profile but `kcmvp` on all four builds, and refuses `kcmvp`, which admits no ML-KEM, with `NoKcmvpValidation` (section 6). A caller that uses `derive` names `Family::Kem`, `Family::KemDerive` and `Family::Kdf`, which passes on 4.x for `cnsa2`, `fips1403` and `preferred`, and is refused on 3.x for `KemDerive`'s `Unverified` cells; `unrestricted` is refused on both with `CryptoError::KdfInfoMayBeEmpty`, as for every `Family::Kdf` assertion. A caller that uses `into_aead_key` names `Family::KemDirect` and `Family::Aead`, for the AEAD the key is used with; `Family::KemDirect` is refused on every build, for a profile that admits a direct parameter set, for its `Unverified` cells. A caller is never refused for an exit it does not name. The cells are in section 6.
- **Not offered.** Hybrids (X-Wing, composites, CatKDF or KeyCombine for `bsi`), the 64-byte seed form of a decapsulation key, SPKI and PKCS#8 encodings, KBKDF as an exit, key confirmation (SP 800-227 §4.4) and proof-of-possession checking (§4.5). Assurance that an external static encapsulation key's owner holds its decapsulation key is the integrator's (section 4, item 37).
- **The ML-KEM sealed box.** `sealbox::mlkem::{seal, open}` is ML-KEM-1024 with HKDF-SHA384 and AES-256-GCM, and refuses unless the profile admits all three: `cnsa2`, `fips1403`, `preferred` and `unrestricted` do, and `cnsa1`, `bsi`, `fips1402` and `kcmvp`, which admit no ML-KEM, do not. A recipient key of another parameter set is `CryptoError::SealKemAlgorithm`, after the profile check. The box uses the `SharedKey::derive` exit's families, `&[Family::Kem, Family::KemDerive, Family::Kdf, Family::Aead]`, and no direct exit ([`usage.md`](usage.md) §20).

## 17. Key transport

RSA-OAEP key transport (RFC 8017 §7.1; SP 800-56B Rev. 2, KTS-OAEP) is governed through `key_transport` ([decision 0022](decisions/0022-rsa-oaep.md)): a sender wraps a key to an RSA public key, and the holder of the private key unwraps it. `admit(profile, options)` gives an `Admitted` whose `key_transports()` are the profile's variants on this backend's module, independently of `resolve`. A variant is a modulus (2048, 3072 or 4096 bits) and a hash (SHA-1, SHA-256, SHA-384 or SHA-512), with MGF1 of the same hash and an empty label. Every capability cell is `NotApproved` (section 6): the crate claims no approval for any variant.

| Profile | `key_transports`, in preference order | Source |
|---|---|---|
| `unrestricted` | 4096, 3072, 2048, each with SHA-512, SHA-384, SHA-256, SHA-1 | The inventory: both aws-lc-rs pins expose all four OAEP algorithms |
| `preferred` | 4096 and 3072, each with SHA-384, SHA-512, SHA-256 | ISM (December 2026) p. 6, the approved list: RSA "for digital signatures and transporting encryption session keys (and similar keys)"; ISM-1765 (p. 10), "a modulus of at least 3072 bits is used, preferably 3072 bits"; ISM-1767 (p. 11), SHA-2 "preferably SHA-384 or SHA-512". The ISM names no RSA padding, so OAEP is admitted on [decision 0015](decisions/0015-signatures.md)'s reading. 4096 is listed before 3072, as in section 15, although ISM-1765 prefers 3072 bits. RSA ends after 2030 (p. 10; section 7) |
| `cnsa2` | none | CNSSP 15 (December 2024) Annex B ¶1 (p. B-1): ML-KEM-1024 is the only key establishment |
| `cnsa1` | RSA-OAEP 4096 and 3072 with SHA-384; with `Options::cnsa1_unclassified_nss`, 2048 with SHA-384 last | CNSSP 15 (2016) Annex B ¶1 (p. B-1): RSA, "Minimum 3072-bit modulus", under SP 800-56B Rev 1, and SHA-384 only; RFC 9151 §4, SHA-384 "as the hash algorithm for mask generation". Rev 1 sets no maximum, so 4096 is admitted as in section 15. The option rests on ¶2b (p. B-2), "continue to use RSA … at the 2048 bit level" |
| `bsi` | 4096 and 3072, each with SHA-512, SHA-384, SHA-256 | TR-02102-1 (2026-01) Table 2.2 (p. 30), RSA "recommended until 2031"; §2.3.2 and Table 2.4 (p. 33), EME-OAEP, "at least 3000 bit"; hashes from Table 4.1 (p. 47) through Remark 2.1 (p. 27). The text names no OAEP hash |
| `fips1403` | 4096, 3072, 2048, each with SHA-512, SHA-384, SHA-256, SHA-1 | SP 800-56B Rev. 2 §6.3 (p. 38), §7.2.2.1 (p. 66), §9.2 (p. 89); §5.1 (p. 22), "an approved hash function"; SP 800-131A r2 Table 5 (p. 15), Table 8 (p. 18); FIPS 140-3 IG D.G (pp. 191-192) |
| `fips1402` | the `fips1403` list | FIPS 140-2 Annex D item 6 (p. 1) names SP 800-56B Rev. 2 (March 2019), and item 7 the August 2009 edition; FIPS 140-2 IG D.9 (pp. 243-244); SP 800-131A r2 Tables 5 and 8; SHA-1 as for `fips1403`, below |
| `kcmvp` | RSA-OAEP 3072, then 2048, with SHA-256 | GVI Part 2 p. 4. 4096 is excluded: RSA is listed at 2048 and 3072 bits. SHA-1, SHA-384 and SHA-512 are excluded: not listed for RSA encryption |

- **SHA-1 exists for interoperability, and is not a hash this crate offers.** OpenTDF's key-access service wraps keys with RSA-OAEP and SHA-1 (`opentdf/platform`, `lib/ocrypto/asym_encryption.go:273`, `rsa.EncryptOAEP(sha1.New(), …)`), and the SHA-1 variants are here for that peer and no other purpose. SHA-1 is used only inside OAEP padding; `HashAlgorithm` has no SHA-1, and `digest`, `hmac` and `kdf` do not take it. It is `NotApproved`, like every RSA-OAEP cell. `preferred`, `bsi`, `cnsa1`, `cnsa2` and `kcmvp` refuse it with `CryptoError::NotInProfile`, and it is last at each modulus in every list that has it.
- **Why `fips1403` and `fips1402` admit SHA-1.** SP 800-56B Rev. 2 requires only "an approved hash function" for OAEP and its mask-generation function (§5.1, p. 22; §7.2.2.1, p. 66). SP 800-131A r2 Table 8 (pp. 18-19) says SHA-1 is acceptable for applications that do not require collision resistance, and OAEP's MGF and its hash of the fixed empty label do not. For `fips1402` the chain runs through FIPS 140-2 Annex D item 6 (p. 1), which names SP 800-56B Rev. 2 (item 7 names the August 2009 edition), and IG D.9 (pp. 243-244), which makes it the approved RSA key-transport scheme. No text names SHA-1 for OAEP explicitly, for `fips1403` or `fips1402`: this is the crate's reading of those texts, and the maintainer may revisit it. NIST IR 8547 Table 8, footnote 4 (p. 18), says SHA-1 will be disallowed in FIPS-validated modules after 2030 (section 7).
- **The `cnsa1` option is a current ruling.** `Options::cnsa1_unclassified_nss` adds RSA-2048 OAEP with SHA-384, last, on CNSSP 15 (2016) Annex B ¶2b, the reading decisions 0010, 0014 and 0015 took for SHA-256 and RSA-2048 signatures. The maintainer's ruling is "For now, yes. Later? Maybe not.": it is recorded as revisitable. The caller makes the claim that its system qualifies.
- **Keys.** `key_transport::PublicKey::from_spki_der` takes one SubjectPublicKeyInfo with `rsaEncryption` and NULL parameters, and refuses `id-RSASSA-PSS` keys and anything after the structure; `from_rsa_public_key` takes a raw RFC 8017 `RSAPublicKey`, the form `signature::KeyPair::public_key` returns. `PrivateKey::from_pkcs8_der` takes the PKCS#8 form `signature::KeyPair::from_pkcs8_der` takes for RSA. Each key is loaded for one variant and refused unless its modulus is exactly the variant's size and its exponent is 65537 (`CryptoError::KeyTransportPublicKey` or `KeyTransportPrivateKey`). The crate generates no RSA key for key transport. SP 800-56B Rev. 2 §6.3 (p. 38) permits other even moduli; the variants name three.
- **Refusal order.** The profile first (`CryptoError::NotInProfile`, or `CryptoError::Unavailable` for a variant the module line lacks), at load and again on every `encrypt` and `decrypt`; then the key checks above; then a plaintext longer than the variant's maximum, k − 2·hLen − 2 bytes (SP 800-56B Rev. 2 §7.2.2, p. 66), with `CryptoError::KeyTransportPlaintextLength`. An empty plaintext is accepted. Every `decrypt` failure after admission, whatever its cause (wrong key, altered ciphertext, wrong length, a ciphertext made under a label), is the one error `CryptoError::KeyTransportDecrypt` (§7.2.2.4, pp. 72-73).
- **Keys are not bound to a profile.** As with `signature`, and unlike `kem`, whose `SharedKey` crosses calls, a key carries its variant only, and each call admits against the `Admitted` it is given ([decision 0022](decisions/0022-rsa-oaep.md)).
- **The transported key is the caller's.** `decrypt` returns the sender's chosen bytes in `Zeroizing`. Key transport does not authenticate the sender, and the crate does not give assurance that a peer's public key is valid and owned (SP 800-56B Rev. 2 §9.2.1 item 6, p. 90); both are the integrator's. ISM-0477 (p. 10) asks for a different key pair for signatures and for transporting session keys, which the crate cannot tell apart (section 4, item 36).
- **End dates.** RSA key establishment at 112 bits or more is deprecated after 2030 and disallowed after 2035 (NIST IR 8547 §4.1.2 Table 4, pp. 16-17). The ISM says RSA "will not be approved beyond 2030" (p. 10), and TR-02102-1 recommends it until 2031 (Table 2.2, p. 30). Nothing is removed before a text's date (section 7).
- **Not offered.** RSAES-PKCS1-v1_5 (SP 800-131A r2 Table 5, p. 15: disallowed after 2023), SHA-3 and SHA-224 OAEP (the backend exposes none; [#140](https://github.com/crypto-profile/crypto-profile/issues/140) tracks SHA-3), OAEP labels, other moduli, and RSA key generation for key transport.
- **Module approval.** Every cell is `NotApproved` (section 6), so `assert_admitted_approved(&admitted, &[Family::KeyTransport])` refuses every profile that admits a variant, with `CryptoError::NotApproved`, except `kcmvp`, which it refuses first with `CryptoError::NoKcmvpValidation`; it passes `cnsa2`, which admits none, and that is not a refusal.
