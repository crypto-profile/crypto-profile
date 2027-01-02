# Using the `kcmvp` profile

This guide takes a developer from an empty project to a TLS 1.3 server and client, and the functions outside TLS, under the `kcmvp` profile. It covers only what is particular to `kcmvp`; [`usage.md`](usage.md) and [`profiles.md`](profiles.md) have the depth. A Korean translation is in [`ko/kcmvp.md`](ko/kcmvp.md); where the two differ, this text governs.

## 1. What `kcmvp` is, and what it is not

**`kcmvp` is an algorithm set, not a KCMVP validation.** It is what the KCMVP *Cryptographic Module Implementation Guide* (암호모듈 구현안내서, GVI), Part 1 (December 2025) and Part 2 (October 2025), approves, less what the crate does not implement. Use it to interoperate with Korean peers.

**No KCMVP validation is known for either AWS-LC FIPS module.** The crate has found no evidence that the 3.x or the 4.x module holds one, and its capability cells record CMVP evidence only. So `assert_module_approves` and `assert_admitted_approved` always refuse `kcmvp`, with `CryptoError::NoKcmvpValidation` (section 9).

**Who needs more than this.** Interoperability needs an algorithm set; compliance needs a KCMVP-validated module under the crate, and no profile can supply one. A deployment that must use a KCMVP-validated module cannot meet that obligation with this crate ([decision 0025](decisions/0025-kcmvp-profile.md)).

**Where the crate reads the texts itself.** Neither GVI part has a TLS rule. That `kcmvp` has TLS 1.3 only, that TLS 1.3's HKDF fits the GVI's key derivation, and that the hybrid's ML-KEM-768 is covered as a non-security component are the crate's reading, not a KCMVP ruling (section 10).

**The editions.** The 2025 editions were read from a copy the issuer did not publish. The issuer's copy of each, with its link and SHA-256, is still pending ([sources](sources.md#south-korea)).

## 2. Choosing a backend and linkage

Depend on exactly one backend. `kcmvp` has the same lists on both.

| Backend | Module line |
|---|---|
| `crypto-profile-awslc4` | AWS-LC FIPS 4.x |
| `crypto-profile-awslc3` | AWS-LC FIPS 3.x |

```sh
cargo add crypto-profile-awslc4
```

The profile is in the releases after 0.10.4.

Write `use crypto_profile_awslc4 as crypto;`, as the samples below do, so that a change of module line is one line of `Cargo.toml` and one `use`. On Linux x86_64 and aarch64 the module is linked statically by default; `AWS_LC_FIPS_SYS_STATIC=0` links it dynamically, the only linkage on macOS. Each linkage is a separate module with its own CMVP certificate, and a CMVP certificate says nothing about KCMVP. Details: [`usage.md`](usage.md) sections 1 and 2.

## 3. Build prerequisites

The build compiles the AWS-LC FIPS module from source, so the build host needs a C and C++ compiler, CMake, Go, Perl, clang (libclang) where bindings are generated, and Rust 1.99.1 or later ([`usage.md`](usage.md) section 4).

## 4. Selecting `kcmvp`

`resolve` gives the TLS policy and key list, and `admit` the families outside TLS. The name is matched exactly: `"kcmvp"` parses, `"KCMVP"` and `"kcmvp "` do not.

```rust
use crypto_profile_awslc4 as crypto;
use crypto::{Admitted, Options, Profile, Resolved, admit, resolve};

pub fn select(name: &str) -> Result<(Resolved, Admitted), Box<dyn std::error::Error>> {
    let profile: Profile = name.parse()?;
    let options = Options::default();
    Ok((resolve(profile, options)?, admit(profile, options)))
}
```

With `Options::default()`, `resolve(Profile::Kcmvp, ..)` gives, on both lines and with nothing in `excluded`:

| Family | Entries, in preference order |
|---|---|
| Versions | TLS 1.3 |
| Cipher suites | TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256 |
| Key-exchange groups | SecP256r1MLKEM768, secp256r1 |
| Signature schemes | ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256 |
| This side's key | ECDSA P-256 (`SignatureAlgorithm::EcdsaP256Sha256`) |

## 5. A TLS 1.3 server and client

This side's key is made under the profile, and its certificate request goes to your CA:

```rust
use crypto_profile_awslc4 as crypto;
use crypto::{CryptoError, Resolved, SignatureAlgorithm, csr, tls};

pub fn new_key(r: &Resolved, dns_name: &str) -> Result<(tls::CertificateKey, String), CryptoError> {
    let key = tls::CertificateKey::generate(r, SignatureAlgorithm::EcdsaP256Sha256)?;
    let mut params = csr::CsrParams::default();
    params.dns_names = vec![dns_name.to_string()];
    let request = csr::generate_csr(&key, &params)?;
    Ok((key, request))
}
```

Keep `key.to_pkcs8_der()` to load the key again with `tls::CertificateKey::from_pkcs8_der`. With the chain the CA returns, the server is:

```rust
use crypto_profile_awslc4 as crypto;
use crypto::rustls::ServerConfig;
use crypto::rustls::pki_types::CertificateDer;
use crypto::rustls::sign::SingleCertAndKey;
use crypto::{CryptoError, Resolved, tls};
use std::sync::Arc;

pub fn server(
    r: &Resolved,
    chain: Vec<CertificateDer<'static>>,
    key: &tls::CertificateKey,
) -> Result<ServerConfig, CryptoError> {
    let certified = r.certified_key(chain, key)?;
    Ok(tls::server_builder(&r.tls)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))))
}
```

and the client, given the PEM bundle of roots it trusts:

```rust
use crypto_profile_awslc4 as crypto;
use crypto::rustls::ClientConfig;
use crypto::{Resolved, tls};

pub fn client(r: &Resolved, roots_pem: &[u8]) -> Result<ClientConfig, Box<dyn std::error::Error>> {
    let roots = tls::roots_from_pem(roots_pem)?;
    let verifier = tls::server_cert_verifier_builder(roots, &r.tls)?.build()?;
    Ok(tls::client_config(&r.tls, verifier, None)?)
}
```

`read_chain` turns the CA's PEM chain into what `server` takes, and the other two use the configurations on a TCP connection, one exchange each:

```rust
use crypto_profile_awslc4 as crypto;
use crypto::rustls::pki_types::pem::{self, PemObject};
use crypto::rustls::pki_types::{CertificateDer, ServerName};
use crypto::rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, Stream};
use std::io::{Error, Read, Result, Write};
use std::net::TcpStream;
use std::sync::Arc;

pub fn read_chain(chain_pem: &[u8]) -> std::result::Result<Vec<CertificateDer<'static>>, pem::Error> {
    CertificateDer::pem_slice_iter(chain_pem).collect()
}

pub fn answer(config: Arc<ServerConfig>, mut tcp: TcpStream) -> Result<()> {
    let mut conn = ServerConnection::new(config).map_err(Error::other)?;
    let mut request = [0; 4];
    let mut tls = Stream::new(&mut conn, &mut tcp);
    tls.read_exact(&mut request)?;
    tls.write_all(b"pong")?;
    conn.send_close_notify();
    conn.complete_io(&mut tcp).map(|_| ())
}

pub fn ask(config: Arc<ClientConfig>, host: &str, mut tcp: TcpStream) -> Result<Vec<u8>> {
    let name = ServerName::try_from(host.to_string()).map_err(Error::other)?;
    let mut conn = ClientConnection::new(config, name).map_err(Error::other)?;
    let mut tls = Stream::new(&mut conn, &mut tcp);
    tls.write_all(b"ping")?;
    let mut reply = Vec::new();
    tls.read_to_end(&mut reply)?;
    Ok(reply)
}
```

The configurations are ordinary rustls configurations, used through the re-exported `crypto::rustls`; do not declare `rustls` as a dependency of your own except as [`usage.md`](usage.md) section 5 describes. With `tokio-rustls`, set `default-features = false`: its defaults add rustls's stock provider. `client_config` sets the key-share selector itself.

- **Between two `kcmvp` peers** the handshake is TLS 1.3 on SecP256r1MLKEM768, with TLS_AES_256_GCM_SHA384 and an ecdsa_secp256r1_sha256 signature.
- **A peer that offers only secp256r1** connects on it. A peer cannot connect if every group it offers is one of P-384, X25519, X25519MLKEM768, SecP384r1MLKEM1024 and MLKEM1024, or if it offers only ChaCha20-Poly1305 or only TLS 1.2.
- **A peer's RSA-2048 or RSA-3072 certificate** can sign the handshake with rsa_pss_rsae_sha256. With the option of section 6 off, which is the default, other RSA sizes the baseline verifier accepts, such as RSA-4096, connect too. This side's own key is ECDSA P-256 only.

## 6. Peer certificates

With `Options::peer_certificates_match_profile` off, which is the default, a peer's certificate chain is checked with the baseline chain algorithms ([`usage.md`](usage.md) section 9). Turn it on to hold the peer's leaf key and every signature and issuer key on the verified path to the `kcmvp` rule:

- **Keys**, leaf and issuer alike: P-256, or RSA of exactly 2048 or 3072 bits with an odd public exponent 2^16 < e < 2^256.
- **Signatures on the path:** ECDSA P-256 with SHA-256, or RSA-PSS with SHA-256.

**So the rule refuses a chain signed with RSA PKCS#1 v1.5, which most public RSA chains are,** and any path with a P-384, P-521 or RSA-4096 key on it. Check what your peers' CAs sign with before you turn it on. A refusal carries `TlsError::PeerCertificate`, with the profile and the violation.

A policy with the rule takes the strict builders. `tls::client_config` takes it as it is. This server requires a client certificate and holds it to the rule:

```rust
use crypto_profile_awslc4 as crypto;
use crypto::rustls::ServerConfig;
use crypto::rustls::pki_types::CertificateDer;
use crypto::rustls::sign::SingleCertAndKey;
use crypto::{Options, Profile, resolve, tls};
use std::sync::Arc;

pub fn mutual_tls_server(
    client_roots_pem: &[u8],
    chain: Vec<CertificateDer<'static>>,
    key: &tls::CertificateKey,
) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    let mut options = Options::default();
    options.peer_certificates_match_profile = true;
    let r = resolve(Profile::Kcmvp, options)?;
    let roots = tls::roots_from_pem(client_roots_pem)?;
    let verifier = tls::client_cert_verifier_builder(roots, &r.tls)?.build()?;
    let certified = r.certified_key(chain, key)?;
    Ok(tls::strict_server_builder(&r.tls, verifier)?
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))))
}
```

Its client passes its own certificate as `identity`, from the same policy:

```rust
use crypto_profile_awslc4 as crypto;
use crypto::rustls::ClientConfig;
use crypto::rustls::pki_types::CertificateDer;
use crypto::{Options, Profile, resolve, tls};

pub fn mutual_tls_client(
    roots_pem: &[u8],
    chain: Vec<CertificateDer<'static>>,
    key: &tls::CertificateKey,
) -> Result<ClientConfig, Box<dyn std::error::Error>> {
    let mut options = Options::default();
    options.peer_certificates_match_profile = true;
    let r = resolve(Profile::Kcmvp, options)?;
    let roots = tls::roots_from_pem(roots_pem)?;
    let verifier = tls::server_cert_verifier_builder(roots, &r.tls)?.build()?;
    let identity = r.certified_key(chain, key)?;
    Ok(tls::client_config(&r.tls, verifier, Some(identity))?)
}
```

A key made under one `Resolved` is admitted again by `certified_key` under another, so the key from section 5 serves here too. The rule in full, and the other profiles' rules: [`profiles.md`](profiles.md#9-impact-of-peer-certificate-enforcement).

## 7. Outside TLS

`admit(Profile::Kcmvp, options)` admits, in preference order:

| Family | Admitted | Refused, among others |
|---|---|---|
| MAC (`hmac`) | HMAC-SHA512, HMAC-SHA384, HMAC-SHA256; a key at least as long as the hash's output: 64, 48 and 32 bytes | a shorter key, `MacKeyLength` |
| Key derivation (`kdf`) | HKDF and the one-step KDF, each with SHA-512, SHA-384, SHA-256 | an empty `info` or `fixed_info`, `KdfInfoEmpty`; an HKDF salt that is not empty and is shorter than the hash's output, `KdfSaltLength` |
| Key agreement (`ecdh`) | ECDH on P-256; DHKEM(P-256, HKDF-SHA256) | P-384, P-521, X25519 |
| AEAD (`aead`) | AES-256-GCM, AES-128-GCM | ChaCha20-Poly1305 |
| Hash (`digest`) | SHA-512, SHA-384, SHA-256, SHA3-512, SHA3-384, SHA3-256 | |
| Signatures (`signature`) | ECDSA P-256 with SHA-256, DER or fixed-width (ES256) | RSA, Ed25519, ML-DSA |
| Key encapsulation (`kem`) | none | every ML-KEM parameter set |
| Key transport (`key_transport`) | RSA-OAEP 3072, then 2048, with SHA-256 | RSA-4096; SHA-1, SHA-384, SHA-512 |

A refused algorithm is `CryptoError::NotInProfile`. An HKDF salt of `None`, or an empty one, is RFC 5869's default of HashLen zero bytes, as the samples below use. The GVI also has the module set the key of a derivation like this or generate it with its DRBG, and in HKDF that key is the salt (Part 1 D.2, p. 85); the crate cannot check where your salt came from, and sets the zeros itself rather than in the module. An HMAC key must come from one of the GVI's SSP generation methods, such as an approved DRBG (Part 2 p. 56), which is yours to meet. Neither sealed box is admitted: `sealbox` needs ECDH on P-384 and `sealbox::mlkem` needs ML-KEM-1024.

A sender that agrees a key with a recipient's P-256 public key, derives an AES-256-GCM key with HKDF-SHA256, and seals a message:

```rust
use crypto_profile_awslc4 as crypto;
use crypto::{AeadAlgorithm, CryptoError, KdfAlgorithm, KeyAgreementAlgorithm, Options, Profile};
use crypto::{admit, aead, ecdh, kdf};

pub struct Sealed {
    pub ephemeral_public: Vec<u8>,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

pub fn seal_to(recipient_public: &[u8], aad: &[u8], message: &[u8]) -> Result<Sealed, CryptoError> {
    let a = admit(Profile::Kcmvp, Options::default());
    let ephemeral = ecdh::EphemeralKey::generate(&a, KeyAgreementAlgorithm::EcdhP256)?;
    let ephemeral_public = ephemeral.public_key().to_vec();
    let mut info = b"example-app v1 message key".to_vec();
    info.extend_from_slice(&ephemeral_public);
    info.extend_from_slice(recipient_public);
    let spec = kdf::Spec::Hkdf { algorithm: KdfAlgorithm::HkdfSha256, salt: None, info: &info };
    let derived = ephemeral.agree(recipient_public, &spec, 32)?;
    let key = aead::Key::new(&a, AeadAlgorithm::Aes256Gcm, derived.as_bytes())?;
    let mut ciphertext = message.to_vec();
    let (nonce, tag) = key.seal_in_place(aad, &mut ciphertext)?;
    ciphertext.extend_from_slice(&tag);
    Ok(Sealed { ephemeral_public, nonce, ciphertext })
}
```

The recipient holds a static P-256 key, imported with `ecdh::StaticKey::from_pkcs8_der`, and derives the same key from the same `info`. Make that key outside the crate, for example with `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -outform DER`, and give senders `StaticKey::public_key()`, the 65-byte uncompressed point:

```rust
use crypto_profile_awslc4 as crypto;
use crypto::{AeadAlgorithm, CryptoError, KdfAlgorithm, KeyAgreementAlgorithm, Options, Profile};
use crypto::{admit, aead, ecdh, kdf};

pub fn open_from(
    recipient_pkcs8: &[u8],
    ephemeral_public: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let a = admit(Profile::Kcmvp, Options::default());
    let recipient =
        ecdh::StaticKey::from_pkcs8_der(&a, KeyAgreementAlgorithm::EcdhP256, recipient_pkcs8)?;
    let mut info = b"example-app v1 message key".to_vec();
    info.extend_from_slice(ephemeral_public);
    info.extend_from_slice(recipient.public_key());
    let spec = kdf::Spec::Hkdf { algorithm: KdfAlgorithm::HkdfSha256, salt: None, info: &info };
    let derived = recipient.agree(ephemeral_public, &spec, 32)?;
    let key = aead::Key::new(&a, AeadAlgorithm::Aes256Gcm, derived.as_bytes())?;
    let mut buf = ciphertext.to_vec();
    Ok(key.open_in_place(nonce, aad, &mut buf)?.to_vec())
}
```

The seal draws the nonce inside the module; there is no way to seal under a nonce of your own. Authenticate the recipient's public key before you seal to it: `ecdh` does not. Each family in depth: [`usage.md`](usage.md) sections 13 to 21, and [`profiles.md`](profiles.md) sections 10 to 17.

## 8. The options

- **`pq_key_exchange_required`** leaves SecP256r1MLKEM768 as the only group, so a peer that offers only secp256r1 cannot connect. Nothing else changes.
- **`peer_certificates_match_profile`** turns on the rule of section 6.
- **`refuse_256_bit_curves`** removes ECDSA P-256, the only key, so `resolve` refuses `kcmvp` with `CryptoError::EmptyProfile` for the key algorithms, and outside TLS `kcmvp` is left with no key agreement and no signature. Do not combine it with `kcmvp`.
- **`cnsa1_unclassified_nss`** has no effect.

## 9. Module approval, and what the FIPS calls say

`assert_module_approves(&r)` and `assert_admitted_approved(&a, families)` refuse `kcmvp` with `CryptoError::NoKcmvpValidation`, "no KCMVP validation is known for the running module", as their first check: before the FIPS-mode check, with or without the post-quantum option, and for every family list, the empty one included. `requires_kcmvp_validation(profile)` is true for `kcmvp` only.

A deployment with a validation obligation stops at that refusal. One with none can log it and go on, but must still return every other refusal. Under `kcmvp` this refusal comes first and hides the others, `NotFips` included, so call `fips::assert_fips_module()` as well:

```rust
use crypto_profile_awslc4 as crypto;
use crypto::{Admitted, CryptoError, Family, Resolved};
use crypto::{assert_admitted_approved, assert_module_approves};

pub fn report_approval(r: &Resolved, a: &Admitted, families: &[Family]) -> Result<(), CryptoError> {
    for result in [assert_module_approves(r), assert_admitted_approved(a, families)] {
        match result {
            Err(e @ (CryptoError::NoKcmvpValidation | CryptoError::NotApproved { .. })) => {
                eprintln!("{} ({}): {e}", r.profile, r.options);
            }
            other => other?,
        }
    }
    Ok(())
}
```

The profile's algorithm set still governs every handshake and every call, and peer certificates only with the option of section 6 on; nothing then says the module is approved for it.

**The FIPS calls answer CMVP questions only.** `fips::approval`, `fips::certificate`, `fips::assert_fips_client_config` and `fips::assert_fips_server_config` take no profile, and a `tls::Policy` carries none. A configuration built from `kcmvp` passes `assert_fips_client_config` and `assert_fips_server_config` in FIPS mode, and that says nothing about KCMVP. Call `fips::assert_fips_module()` at start-up all the same: it is what refuses a module that is not in FIPS mode ([`usage.md`](usage.md#8-two-different-fips-questions)).

## 10. Residuals

These are in [`profiles.md`](profiles.md#4-named-residuals), section 4, items 42 to 47:

- **No KCMVP validation is known** for either module (item 42).
- **TLS 1.3 only is the crate's reading.** TLS 1.3's HKDF-Extract takes the (EC)DHE shared secret as the HMAC message, as the GVI's key derivation does (Part 1 D.2, p. 85), and SecP256r1MLKEM768 puts the ECDH secret first, as Part 1 C.5's example does. TLS 1.2's PRF takes the premaster secret as the HMAC key, which the GVI allows only for a CSP meant for deriving keys; the crate does not claim that for the premaster secret, so TLS 1.2 is left out until a text or a test lab says otherwise. This is not a KCMVP ruling (item 43).
- **No security is claimed for ML-KEM-768.** Part 1 C.5 (pp. 79-81) treats the post-quantum half of a hybrid as a non-security component and names no algorithm; that it covers ML-KEM-768 is the crate's reading. In SecP256r1MLKEM768 the claim rests on ECDH P-256 (item 44).
- **GCM IVs.** Part 1 C.1 (pp. 74-75) sets how a GCM IV is built and restored, and a limit of 2^32 calls per key, and has the key changed after 2^32 − 1 encryptions. `AeadLimit` comes one seal later than that, so a caller who follows C.1 replaces the key after 2^32 − 1 seals. Item 45 sets out the crate's construction against it, and claims no conformance with C.1. Outside TLS, the module draws a 96-bit nonce inside every seal, and one `aead::Key` object refuses its 2^32 + 1th seal with `CryptoError::AeadLimit`; two objects made from the same key bytes each get 2^32. The random bits come from the module's DRBG, for which the crate knows of no KCMVP validation. In TLS 1.3 records the nonce is the connection's IV XOR the record sequence number. QUIC packets are sealed under a nonce the caller builds, outside the module's TLS 1.3 IV unit. Tags are 128 bits.
- **The ECDH cofactor** of P-256 is 1, so Part 2's cofactor option changes nothing (item 46).

## 11. Korean algorithms not yet offered

ARIA, SEED, LEA, HIGHT, LSH, KCDSA and EC-KCDSA are on the KCMVP approved list, but AWS-LC implements none of them, so `kcmvp` cannot interoperate with a peer that offers only those ([`profiles.md`](profiles.md#4-named-residuals) section 4, item 47). A backend built on a KCMVP-validated module, with the Korean algorithms, needs a decision of its own ([decision 0025](decisions/0025-kcmvp-profile.md)).
