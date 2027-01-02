# crypto-profile

[![CI](https://github.com/crypto-profile/crypto-profile/actions/workflows/ci.yml/badge.svg)](https://github.com/crypto-profile/crypto-profile/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/crates/msrv/crypto-profile?logo=rust&label=rust)](Cargo.toml)
[![License](https://img.shields.io/crates/l/crypto-profile)](#licensing)

Named cryptographic profiles for Rust: a policy layer and a [rustls](https://github.com/rustls/rustls) `CryptoProvider` over [aws-lc-rs](https://github.com/aws/aws-lc-rs).

## What it is

One reviewed place for an application's cryptographic choices:

- **Profiles.** Named, inspectable algorithm sets an application selects at start-up that report unavailable module-line entries in `Resolved::excluded` and refuse any empty family. See [Profiles](#profiles).
- **A rustls provider** whose key-exchange groups, cipher suites and signature schemes follow a `tls::Policy` (a server takes the listed group rustls ranks highest, and a client sends the policy's key shares only with `tls::KEY_SHARES` set; see [`docs/usage.md`](docs/usage.md) §6), and `fips::assert_fips_module`, which an application calls at start-up to refuse to run unless the loaded module reports FIPS mode.
- **`fips::self_test`,** which re-runs the module's known-answer self-tests on demand on the 4.x backend, for an application that needs to re-test without restarting; the 3.x backend refuses it. See [`docs/usage.md`](docs/usage.md) §8.
- **The functions applications need beside TLS,** each implemented once:
  - hashing (SHA-2 and SHA-3) under a profile, through `digest::digest` and `digest::Hasher`;
  - random bytes;
  - AEAD (AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305) under a profile, through `aead::Key`, with nonces chosen inside the crate, never by the caller (AES-GCM by the module's seal, ChaCha20-Poly1305 from the module's DRBG), and a limit of 2^32 seals per `aead::Key`;
  - HMAC under a profile, admitted with `admit` outside TLS and keyed through `hmac::Key`;
  - key derivation (HKDF and the one-step KDF) under a profile, admitted with `admit` and derived through `kdf::derive`;
  - ECDH key agreement under a profile, through `ecdh::EphemeralKey` and `ecdh::StaticKey`, each completing into `kdf` (HKDF, the one-step KDF, or RFC 9180's DHKEM) so the shared secret never leaves the crate;
  - ML-KEM key encapsulation (ML-KEM-512, -768 and -1024) under a profile, through `kem`, where the shared secret never leaves the crate: it reaches a key only through `kdf` or as an AEAD key, each exit admitted per profile;
  - RSA-OAEP key transport (RSA-2048, -3072 and -4096 with SHA-1, SHA-256, SHA-384 and SHA-512) under a profile, through `key_transport`; SHA-1 is there for interoperability with OpenTDF's KAS, is used only inside OAEP padding, is never offered as a hash, and is refused by `preferred`, `bsi`, `cnsa1`, `cnsa2` and `kcmvp`; every variant is `NotApproved` by the module's security policies (`docs/profiles.md` section 17);
  - sealed boxes under a profile: ECDH on P-384 (`sealbox::seal`) and ML-KEM-1024 (`sealbox::mlkem::seal`);
  - signing and verification (ML-DSA-87, ECDSA, Ed25519, RSA with PKCS#1 v1.5 or PSS), under a profile for keys made through `signature::KeyPair::generate` or `KeyPair::from_pkcs8_der` and for `signature::verify`, ECDSA in DER or in the fixed-width form JOSE uses (`sign_fixed`, `verify_fixed`), with private keys taken only in the PKCS#8 structure their RFCs define and public keys only raw;
  - certificate requests for a `tls::CertificateKey`, a key of the profile's TLS key list that has no `sign`; it signs through the TLS key provider with the policy's TLS schemes, and its PKCS#8 export is the private key, which imports as a `signature::KeyPair` only under an `Admitted` whose signatures admit the algorithm (decision 0016, residuals 2 and 4).
- **A capability table** that records, for each certified module and each algorithm, whether the backend implements it and what the module's security policy says about it, cited by table and page for every sourced cell. Alongside it, `capability::handling` names the conditions a policy places on the calling application that the crate meets when the module is used through its APIs ([decision 0020](docs/decisions/0020-4x-security-policies-and-handling.md)).

## What it is not

- **Not new cryptography.** Every primitive is AWS-LC's, through aws-lc-rs.
- **Not a validated module, not FIPS-certified, and not KCMVP-validated.** The validation status that matters is the AWS-LC FIPS module's, which this crate builds on; it does not change it or claim it. See the [CMVP lists](https://csrc.nist.gov/projects/cryptographic-module-validation-program) and the table below.
- Not affiliated with AWS or the rustls project.

## AWS-LC FIPS module lines

Cargo resolves one `aws-lc-rs` 1.x per lockfile, so each module line gets its own backend crate. Your `Cargo.toml` then shows which line you are on.

| Backend | Module line | Status |
|---|---|---|
| `crypto-profile-awslc4` | AWS-LC FIPS 4.x, through aws-lc-rs 1.20 | Built from AWS-LC 4.3.0; the 4.0.0 release carries the certificates below. |
| `crypto-profile-awslc3` | AWS-LC FIPS 3.x, through aws-lc-rs 1.17 | Built from AWS-LC 3.6.0; the 3.1.0 release carries the certificates below. |

Select exactly one backend per build. Both declare `links = "crypto-profile-backend"`. Today their exact aws-lc-rs pins refuse a combined graph first; the shared links key also refuses it if those pins become compatible. Each backend exposes `awslc_version()` for the exact runtime-linked release, separately from `certificate(MODULE)`.

AWS-LC 3.6.0 and 4.3.0 are later revisions of the AWS-LC FIPS 3.x and 4.x lines whose 3.1.0 and 4.0.0 releases have the certificates below. The crate treats each as covered by its line's certificates; that is the crate's reading, not a CMVP statement ([decision 0020](docs/decisions/0020-4x-security-policies-and-handling.md) §6).

The modules' certificate status, as recorded when this file was last updated (2026-11-30). The [CMVP lists](https://csrc.nist.gov/projects/cryptographic-module-validation-program) are authoritative.

| Module | Status |
|---|---|
| AWS-LC FIPS 3.1.0 | Validated: certificate [#5314](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5314) (static) and [#5298](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5298) (dynamic). |
| AWS-LC FIPS 4.0.0 | Validated 2026-11-19: certificate [#5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596) (static) and [#5595](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595) (dynamic). |

aws-lc-rs 1.17.4 with its `fips` feature compiles ML-DSA out, so the 3.x backend refuses ML-DSA with a typed error rather than fall back. It also has no safe wrapper for the module's on-demand self-test, so `fips::self_test` refuses with `CryptoError::SelfTestUnavailable` on 3.x. See [`docs/usage.md`](docs/usage.md) for linkage, what the crate claims, and its limits.

## Profiles

A profile is an algorithm set, not a validation claim.

- `unrestricted`: every algorithm in the inventory. Not a government profile.
- `preferred`: the crate's recommendation, as [`docs/profiles.md`](docs/profiles.md) defines it. Not a government profile.
- `cnsa2`: CNSSP 15 (December 2024) Annex B, on TLS 1.3 as the crate maps it.
- `cnsa1`: CNSSP 15 (20 October 2016) Annex B in RFC 9151's TLS profile; a transition profile for CNSA 1.0 counterparts, with its gaps named in [`docs/profiles.md`](docs/profiles.md).
- `bsi`: BSI TR-02102-2 and TR-02102-1, version 2026-01.
- `fips1403`: what FIPS 140-3 approves under the published texts, with SP 800-52r2 governing TLS.
- `fips1402`: what FIPS 140-2 approved, for peers whose boundary is 140-2.
- `kcmvp`: the algorithm set of the Korean KCMVP Cryptographic Module Implementation Guide (GVI), Part 1 (December 2025) and Part 2 (October 2025), less what the crate does not implement, with TLS 1.3 only as the crate's reading. Not a KCMVP validation: the crate has found no evidence that either AWS-LC FIPS module holds one, and the module-approval calls always refuse it. See [`docs/profiles.md`](docs/profiles.md#kcmvp).

Resolution intersects the published profile set with module-line availability after Options, preserving preference order and reporting every line exclusion. This changes neither the governing text nor the module approval claim. See [per-line resolution](docs/decisions/0006-per-line-profile-resolution.md).

The option "post-quantum key exchange required" (`pq_key_exchange_required`, set on `Options::default()`) keeps only ML-KEM and hybrid key exchange on any profile, and so TLS 1.3 only. Whether the running module is validated for a resolved profile is a separate call, `assert_module_approves`, which fails closed. Today it refuses every profile: `kcmvp` always, with `CryptoError::NoKcmvpValidation`, because the crate knows of no KCMVP validation for any module it links ([decision 0025](docs/decisions/0025-kcmvp-profile.md)), and the others because the evidence for the AWS-LC FIPS modules this crate links shows no TLS 1.2 (RFC 7627) or TLS 1.3 key-derivation test ([decision 0019](docs/decisions/0019-protocol-version-needs-its-kdf-cvl.md)).

The option "refuse 256-bit curves" (`refuse_256_bit_curves`) removes P-256, X25519 and Ed25519 from any profile and refuses them in a TLS peer's certificates. It is off by default, and a precaution: no break of these curves is published. See [`docs/usage.md`](docs/usage.md) §6 and [decision 0023](docs/decisions/0023-refusing-256-bit-curves.md).

## Documentation

- [`docs/usage.md`](docs/usage.md): choosing a backend, linkage, what the crate claims, TLS policies, limits and residuals.
- [`docs/kcmvp.md`](docs/kcmvp.md): a developer guide to the `kcmvp` profile, from the build to a TLS 1.3 server and client.
  - [`docs/ko/kcmvp.md`](docs/ko/kcmvp.md): 같은 안내서의 한국어 번역 (the same guide in Korean).
- [`docs/profiles.md`](docs/profiles.md): the profiles, their governing texts and contents, the post-quantum option, module approval, named residuals and the after-2030 table.
- [`docs/sources.md`](docs/sources.md): every document the profiles, citations and capability cells depend on, with edition, issuer link and SHA-256.
- [`docs/decisions/`](docs/decisions/): the decision records.
- [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md) and [`CHANGELOG.md`](CHANGELOG.md).

## Licensing

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

AWS-LC, which this crate links, carries its own terms, including the OpenSSL licence for parts of the FIPS module. Anyone distributing binaries is responsible for its notices.

The provider ports code from rustls (MIT) and rustls-webpki (ISC); their notices are in [`crypto-profile/LICENSE-THIRD-PARTY`](crypto-profile/LICENSE-THIRD-PARTY), and each published package carries an identical copy.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
