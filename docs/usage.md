# Using crypto-profile

This guide covers the core crate `crypto-profile` and the backends `crypto-profile-awslc3` and `crypto-profile-awslc4`. The named profiles are in [`profiles.md`](profiles.md). For the `kcmvp` profile, [`kcmvp.md`](kcmvp.md) is a shorter guide, in English and in Korean ([`ko/kcmvp.md`](ko/kcmvp.md)).

Citations of the form `crate-x.y.z/path:line` refer to that crate's published source at that version. Paths without a version refer to this repository.

## 1. Choosing a backend

There is one backend crate per AWS-LC FIPS module line:

| Backend | aws-lc-rs | Module line |
|---|---|---|
| `crypto-profile-awslc4` | 1.20.0 (`fips`), which builds aws-lc-fips-sys 0.14.6 | AWS-LC FIPS 4.x |
| `crypto-profile-awslc3` | 1.17.4 (`fips`), which builds aws-lc-fips-sys 0.13.17 | AWS-LC FIPS 3.x |

Cargo resolves one aws-lc-rs 1.x per lockfile, so a single crate cannot offer both lines, even behind separate features. Each backend therefore pins its own aws-lc-rs, and an application depends on exactly one. Its `Cargo.toml` then shows which module line it builds. Both backends declare `links = "crypto-profile-backend"`. Their exact aws-lc-rs pins currently refuse a combined graph first; the links key refuses it if the pins ever become compatible. `ci/backend-links-negative.sh` checks the declarations and refusal.

Call `crypto::awslc_version()` for the exact runtime-linked AWS-LC release. This is separate from `certificate(MODULE)`, which reports the certified release and status.

Every backend exposes the same module paths (`aead`, `csr`, `digest`, `ecdh`, `fips`, `hmac`, `kdf`, `random`, `sealbox`, `signature`, `tls`), re-exports the core crate, and declares `pub const MODULE: Module`. Writing `use crypto_profile_awslc4 as crypto;` keeps a later change of module line to one line of `Cargo.toml`.

ML-DSA is available only on the 4.x backend: aws-lc-rs 1.17.4 compiles its `pqdsa` module out under `fips` (`aws-lc-rs-1.17.4/src/lib.rs:283-284`), while 1.20.0 exposes `signature::ML_DSA_87_SIGNING` unconditionally (`aws-lc-rs-1.20.0/src/signature.rs:1214`). The capability table marks ML-DSA unavailable on 3.x, so the 3.x backend refuses it with `CryptoError::Unavailable` (`crypto-profile/src/capability.rs`, `ml_dsa_available` and `ensure_available`).

## 2. Static or dynamic linkage

**Selecting it.** aws-lc-fips-sys reads the environment variable `AWS_LC_FIPS_SYS_STATIC`, or the target-scoped `AWS_LC_FIPS_SYS_STATIC_<target_triple_with_underscores>`, which it checks first (`aws-lc-fips-sys-0.14.6/builder/main.rs:189-210,968`). The value is read case-insensitively: one beginning `0`, `n`, `off` or `f` means dynamic; one beginning with any other digit, or with `y`, `on` or `t`, means static (`builder/main.rs:272-292`). There is no Cargo feature for it.

**The default when it is unset** (`aws-lc-fips-sys-0.14.6/builder/main.rs:294-312`):
- static on Linux and the BSDs, on x86_64 and aarch64;
- dynamic everywhere else, macOS included.

AWS-LC supports static FIPS builds only on Linux ("Static FIPS builds are only supported on Linux platforms", AWS-LC `crypto/fipsmodule/FIPS.md:50-54`, at commit `add9bcbc`), and the aws-lc-fips-sys README calls a shared `libcrypto` "the required form for FIPS on macOS and Windows" (`aws-lc-fips-sys-0.14.6/README.md:186`).

**Each linkage is a separate module, with its own certificate or submission.**

| Module | Static | Dynamic |
|---|---|---|
| AWS-LC FIPS 3.1.0 | certificate #5314 | certificate #5298 |
| AWS-LC FIPS 4.0.0 | certificate #5596 | certificate #5595 |

Sources: the CMVP certificate pages for [#5314](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5314), [#5298](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5298), [#5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596) and [#5595](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595).

**How the crate knows.** aws-lc-fips-sys 0.14.6 reports `link_kind` (`static` or `dylib`) as build metadata (`aws-lc-fips-sys-0.14.6/README.md:11-24`), and aws-lc-rs re-exports it under its own `links` key (`aws-lc-rs-1.20.0/build.rs:53-124`). The backend's build script (`crypto-profile-awslc4/build.rs`) reads the variable matching `DEP_AWS_LC_RS_*_SYS_LINK_KIND`, found by prefix because the name embeds the aws-lc-rs version. If the variable is absent or holds anything other than `static` or `dylib`, the build fails; the crate never guesses a linkage.

A dynamic build loads the library the build reports: aws-lc-rs re-exports the module's library name as link metadata (`DEP_AWS_LC_RS_*_SYS_LIBCRYPTO`), the build script passes it on as `test_support::FIPS_LIBRARY`, and the build fails unless it is the bundled, version-prefixed name (section 10). On Linux that is today `libaws_lc_fips_0_14_6_crypto.so`. The conformance test `conformance_linkage_matches_the_binary` (`crypto-profile/src/conformance/mod.rs`) checks `/proc/self/maps` for that library against `MODULE.linkage`. On macOS the test looks for `lib{FIPS_LIBRARY}.dylib` in `otool -L`; that name has not yet been observed on a macOS build.

**Reading it at run time.**
- `crypto_profile_awslc4::MODULE` is the `Module { line, linkage }` this build links (`crypto-profile-awslc4/src/lib.rs`).
- `crypto_profile_awslc4::fips::certificate()` returns that module's `Certificate`: its name, its number, its status as recorded when this crate version was released, and its security-policy URL (`crypto-profile/src/capability.rs`, `certificate`).

**The non-FIPS `aws-lc-sys`.** Two things turn on `aws-lc-rs/aws-lc-sys`: aws-lc-rs's default features, which the backend keeps (`aws-lc-rs-1.20.0/Cargo.toml`, `[features] default`), and rcgen's `aws_lc_rs` feature, which the `csr` module needs (`rcgen-0.14.12/Cargo.toml`, `[features]`); rustls no longer does, because the backend builds it without a provider feature (`ci/shipped-graph.sh`). So `aws-lc-sys` 0.48.0 is in the lockfile and is compiled. With `fips` on, aws-lc-rs binds the FIPS library instead (`extern crate aws_lc_fips_sys as aws_lc`, `aws-lc-rs-1.20.0/src/lib.rs:248-251`). None of the test binaries, static or dynamic, contains a symbol from the non-FIPS library. Each library's symbols carry a version prefix, so the check is repeatable: `nm <test binary> | grep -c aws_lc_0_48_0_` gives 0 on every test binary and either linkage, while the aws-lc-sys library itself defines about 3,700 functions with that prefix (`nm libaws_lc_0_48_0_crypto.a | grep -c ' T aws_lc_0_48_0_'`). On the backend's library test binary, `grep -c aws_lc_fips_0_14_6_` gives about 2,370 when it is linked statically, where the module's symbols are defined, and about 165 when it is linked dynamically, all undefined (`U`), because they are resolved from the shared library at load time; smaller test binaries give fewer. The 3.x backend has the same shape: aws-lc-rs 1.17.4's default features and rcgen 0.14.9 keep `aws-lc-sys` 0.45.0 in its graph, and no 3.x test binary contains an `aws_lc_0_45_0_` symbol (`grep -c aws_lc_0_45_0_` gives 0 on both linkages; on its library test binary `grep -c aws_lc_fips_0_13_17_` gives about 1,550 when it is linked statically and about 150 when it is linked dynamically, all undefined).

## 3. What the crate claims, and what it doesn't

The crate claims two things:
- which module a build links, as `MODULE`;
- that module's certificate status as of the crate version's release, as `certificate()`, with the source behind every capability cell: a security policy's table and page.

The [CMVP validated and Modules In Process lists](https://csrc.nist.gov/projects/cryptographic-module-validation-program) are authoritative. A status recorded in a released crate does not move when the CMVP list does.

The crate never claims:
- that it is validated or certified itself;
- a KCMVP validation, of the crate or of either module. The capability cells record CMVP evidence only, the `kcmvp` profile is an algorithm set ([profiles](profiles.md#kcmvp)), and `assert_module_approves` and `assert_admitted_approved` always refuse it (§8);
- that a deployment's operating system or processor is a tested operational environment. Both 3.x certificates list Amazon Linux 2023 only, on Graviton4 and Xeon Platinum 8375C, each with and without PAA (#5314 and #5298 security policies, Table 3, p. 7); the vendor-affirmed list is empty. Whether a deployment falls inside a certificate's operational environments is the deployer's determination.

**The 4.x modules**, static and dynamic, are validated: certificates #5596 and #5595, 2026-11-19, AWS-LC FIPS 4.0.0. Each build's cells cite its own security policy and pages ([decision 0020](decisions/0020-4x-security-policies-and-handling.md)). Both test the same operational environments as 3.x on Amazon Linux 2023, adding c7a.metal (AMD EPYC Genoa): #5596 and #5595 security policies, Table 3 (p. 7 and p. 9).

Per build, of the 84 cells:

| | Approved | NotApproved | Unverified |
|---|---|---|---|
| 4.x, static and dynamic | 55 | 22 | 7 |
| 3.x dynamic | 50 | 24 | 10 |
| 3.x static | 48 | 26 | 10 |

- 4.x has every 3.x dynamic verdict except `KemDerive`, which is `Unverified` on 3.x and `Approved` on 4.x, and ML-DSA-87, as a key and as a scheme, is available and `Approved`.
- On 3.x static, Ed25519, as a key and as a scheme, is `NotApproved` ([decision 0015](decisions/0015-signatures.md)).
- `NotApproved` on every module:
  - TLS 1.2 ([decision 0019](decisions/0019-protocol-version-needs-its-kdf-cvl.md));
  - ChaCha20-Poly1305, in the three suites and outside TLS;
  - ECDH outside TLS;
  - X25519, as a TLS group and in key agreement;
  - RSA-OAEP key transport, all twelve variants ([decision 0022](decisions/0022-rsa-oaep.md)).
- `Unverified` on every module: TLS 1.3 and the three hybrid groups. The certificate alone does not settle them, and an integrator can assess the composition (decision 0020 §§3-4).
- `Unverified` for ML-KEM's exits: `KemDirect` on every module, and `KemDerive` on 3.x, whose SSP table names no user of the shared secret. `KemDerive` is `Approved` on 4.x, whose table names HKDF and KDA OneStep ([decision 0021](decisions/0021-ml-kem.md)). `Kem` is `Approved` on every module.

No cell is `AlgorithmTested`; the variant stays for a module with CAVP certificates and no security policy ([decision 0004](decisions/0004-algorithm-tested.md)). Neither `AlgorithmTested` nor `Unverified` is ever treated as approved (`Approval::is_approved`).

**Handling.** A security policy places some conditions on the application that calls the module, and the crate is that application when the module is used through its APIs. `capability::handling(module, algorithm)` lists, per cell, each condition the crate enforces, with the policy text that imposes it (decision 0020 §7). The record and IV conditions are pinned by tests, EMS on the client configuration, and the two TLS-group conditions hold by construction:
- the NIST-curve TLS groups: an application that implements TLS, and ephemeral keys from the module's key pair generation;
- TLS 1.2: the extended master secret;
- the AES-GCM suites: TLS 1.2 records through the module's TLS 1.2 GCM implementation (IG C.H Scenario 1), TLS 1.3 records through its TLS 1.3 one (Scenario 5);
- AES-GCM outside TLS: the IV drawn inside the module's seal (Scenario 2);
- ML-KEM on 4.x (`Condition::KemEphemeralSingleUse`): an ephemeral key pair is used for one key establishment and destroyed (SP 800-227 RS6, #5596 §2.7 p. 23, #5595 §2.7 p. 31). `kem::EphemeralDecapsulationKey::decapsulate` consumes the key, which a `compile_fail` doc test pins.

It does not list conditions the crate leaves to rustls's design (abort or re-key at IV-counter exhaustion; new keys after power loss, since session keys live in memory only) or that fall on a cell the certificate does not settle (ML-KEM's "remaining steps", which in TLS 1.3 are the `Unverified` key schedule).

**The consumer boundary.** The crate's claims stop at its own APIs. It claims nothing for:
- direct use of aws-lc-rs or AWS-LC;
- a rustls configuration edited after the crate built it, or the provider's components (a key-exchange group's `start`, an AEAD) called outside a rustls connection;
- kernel TLS. The provider refuses to export TLS 1.2 AES-GCM traffic keys (`dangerous_extract_secrets` fails with `UnsupportedOperationError`): the explicit nonce is the record sequence number, which the key block cannot give, so an exported IV could repeat a nonce already sent. TLS 1.3 and ChaCha20-Poly1305 keys export as before;
- anything the module's own evidence lacks: the TLS 1.2 RFC 7627 test, the TLS 1.3 KDF CVL, a hybrid claim;
- an operating environment outside a certificate's tested list;
- SSPs loaded from outside the module, which each certificate's caveat excludes ("No assurance of minimum security of SSPs ... that are externally loaded");
- an integrator's assessment of a composition, such as TLS 1.3 or the hybrids;
- RM3 (#5596 §2.7 p. 23, #5595 §2.7 p. 31; SP 800-227 §4.2 item 1, p. 18): assurance that the owner of an external static ML-KEM encapsulation key holds its decapsulation key. It is not a `handling` entry, because the crate cannot meet it. Obtain it before you encapsulate to a key you did not generate ([profiles](profiles.md), section 4, item 37);
- RM4 and RM5 (#5596 §2.7 p. 23, #5595 §2.7 p. 31): that the module runs in no operating environment "using tools such as ptrace, gdb, strace, ftrace, systemtap, or userspace live patching", and channel integrity, which "is the responsibility of the calling application". Both are the integrator's ([profiles](profiles.md), section 4, item 38).

QUIC packet protection seals AES-GCM under a nonce the caller builds, which meets no GCM scenario of either line's policy. It is a named residual ([profiles](profiles.md), section 4).

## 4. Build prerequisites

The FIPS build compiles AWS-LC from source, so the build host needs:
- a C and C++ compiler toolchain (`aws-lc-rs-1.20.0/README.md:22`);
- CMake and Go, which FIPS builds require (`aws-lc-rs-1.20.0/README.md:29`);
- Perl, a hard dependency of the AWS-LC FIPS build (`aws-lc-fips-sys-0.14.6/README.md:234-237`);
- clang (libclang), when the target platform needs bindings generated with bindgen (`aws-lc-rs-1.20.0/README.md:29,97`).

AWS-LC's [`BUILDING.md`](https://github.com/aws/aws-lc/blob/main/BUILDING.md) is the full reference.

## 5. Using rustls

Use the re-exported crate: `crypto_profile_awslc4::rustls`. Don't declare `rustls` as a dependency of your own, except to add `custom-provider` (below).

- The backend builds rustls 0.23.49 with `default-features = false` and the features `std` and `tls12` (`crypto-profile-awslc4/Cargo.toml`). There is no provider feature, so the re-exported crate has no `rustls::crypto::aws_lc_rs` module (and so no `Ticketer` or `hpke` from it) and no `rustls::crypto::default_fips_provider`.
- Cargo unifies rustls's features across the whole dependency graph, so any crate that depends on rustls, yours or another, adds its own. A direct dependency with rustls's defaults adds `aws_lc_rs`, `logging`, `prefer-post-quantum`, `std` and `tls12` (`rustls-0.23.49/Cargo.toml`, `[features] default`); an async TLS adapter with its default features adds `aws_lc_rs`, `logging` and `tls12` (`tokio-rustls-0.26.6/Cargo.toml`, `[features] default`). Only the rustls version is fixed, by the backend's `=0.23.49` pin.
- **What a unified provider feature does differs by module line**, because rustls's `aws_lc_rs` and `fips` features need aws-lc-rs `^1.18` (`rustls-0.23.49/Cargo.toml`) and each backend pins its own aws-lc-rs exactly:

  | Feature unified onto rustls | 4.x (aws-lc-rs `=1.20.0`) | 3.x (aws-lc-rs `=1.17.4`) |
  |---|---|---|
  | `aws_lc_rs`, or a feature that implies it (`aws-lc-rs`, `fips`, `prefer-post-quantum`) | Resolves, and adds rustls's stock aws-lc-rs provider. It runs on the module, and rustls may classify it FIPS, but it carries rustls's defaults, not your `Policy` | **Fails to resolve**: "failed to select a version for `aws-lc-rs`" |
  | `ring` | Resolves, and adds rustls's stock *ring* provider, which is not FIPS | The same |

  So on 3.x the visible hazard is a build error, and the silent one is `ring`: a dependency that enables it builds cleanly and brings a non-FIPS provider into the build. On 4.x both are silent. (Observed with `cargo generate-lockfile` on a crate depending on each backend and on `rustls = "=0.23.49"` with `default-features = false` and each feature, 2026-12-22; #73, #112, #139.)
- **Check your build:** `cargo tree -e features -i rustls@0.23.49 --target all` lists the rustls features enabled on any target, dev and build dependencies included, so a hit from a dev-dependency only affects tests. In a workspace, run it per member (`-p`). Neither `rustls feature "ring"` nor `rustls feature "aws_lc_rs"` should appear. Another rustls version in the graph is a separate TLS stack that this check and the crate do not cover.
- **Where one appears and cannot be removed,** add rustls's `custom-provider` feature, with no defaults: `rustls = { version = "=0.23.49", default-features = false, features = ["custom-provider"] }`. The exact version matches the backend's pin, so it has to move with each backend upgrade. With it rustls never installs a built-in provider as the process default implicitly, even when `ring` or `aws_lc_rs` is unified onto it (`rustls-0.23.49/src/crypto/mod.rs:261-289`, `from_crate_features`). It does not remove the stock provider from the build: `rustls::crypto::ring` stays callable by any code that names it. A dependency that installs one explicitly makes `tls::install_default` fail with `CryptoError::Tls(TlsError::DefaultProviderInstalled)`.
- Build configurations through `tls::client_config`, `tls::client_builder`, `tls::server_builder`, `tls::install_default` and the two verifier builders, which all take a `Policy`. rustls's own `ClientConfig::builder()`, `ServerConfig::builder()` and the WebPKI verifiers' `builder()` take the process-default provider. With no provider feature in the build they no longer install one: they panic unless a default is installed (`tls::install_default`). They install rustls's stock provider only when the features unified onto rustls name exactly one of `aws_lc_rs` and `ring` and do not include `custom-provider` (`rustls-0.23.49/src/crypto/mod.rs:245-289`); that provider carries rustls's defaults, not your policy. rustls 0.23.49 deprecates `ClientConfig::builder()`, `ServerConfig::builder()`, both `builder_with_protocol_versions()` and both WebPKI verifiers' `builder()` in favour of `builder_with_provider()`. The crate calls none of them: its own builders use `builder_with_provider()` with the policy's provider, and `clippy.toml` refuses all of them in the crate's code.

**What the provider covers.** `tls::crypto_provider` and the builders use the crate's own `CryptoProvider`, written once in core and instantiated by the backend ([decision 0005](decisions/0005-provider-source.md)). It implements the key-exchange groups, cipher suites, signing keys and certificate verifiers of the inventory; loads ML-DSA-87 keys on 4.x and refuses ML-DSA-44 and ML-DSA-65 keys, which no policy signs with; 3.x loads no ML-DSA key; and derives keys with the module's HKDF and TLS PRF. Its TLS 1.3 suites carry QUIC packet and header protection (RFC 9001) as rustls's built-in suites did, so `rustls::quic` connections, as HTTP/3 uses, work under a policy that admits TLS 1.3 and `TLS13_AES_128_GCM_SHA256`. RFC 9001 (§5, §5.2) protects Initial packets with AES-128-GCM, and rustls from 0.23.48 refuses a QUIC client or server whose provider lacks that suite. `cnsa2` and `cnsa1` admit only `TLS13_AES_256_GCM_SHA384` at TLS 1.3, so under them `rustls::quic::ClientConnection::new` and `ServerConnection::new` return `Error::General("a QUIC-compatible TLS13_AES_128_GCM_SHA256 is required for initial packets")`; TLS over TCP is unaffected. Its `fips()` classification is in section 8.

**Residual: provider internals are reachable.** `rustls::crypto::CryptoProvider` has public fields: the cipher suites, the key-exchange groups, the signature verification algorithms, the random source and the key provider. Code holding a provider can call the primitives behind them directly. This repository's `clippy.toml` refuses the entry points it lists (`disallowed-methods`), such as key-exchange `start`, the HPKE functions, `SecureRandom::fill` and `KeyProvider::load_private_key`, in the crate's own code. That list does not cover every primitive reachable this way, and the lint does not apply to your crate. The provider is the crate's own (`crypto-profile/src/provider/`): the cryptography is AWS-LC through aws-lc-rs, and rustls supplies only the TLS protocol, state machine, record layer and chain validation.

**Residual: `aws-lc-sys` stays in the graph.** rcgen's `aws_lc_rs` feature, which `csr` needs, keeps the non-FIPS `aws-lc-sys` in the build graph, though no test binary links a symbol from it (section 2).

## 6. TLS policies

`tls::Policy` (`crypto-profile/src/backend_body/tls.rs`) lists what a TLS configuration may use: versions, cipher suites and key-exchange groups in preference order, and signature schemes, a set unless `keep_scheme_order` is set:

| Field | Meaning |
|---|---|
| `versions` | protocol versions |
| `cipher_suites` | cipher suites; a suite whose version is not in `versions` is not offered |
| `kx_groups` | key-exchange groups |
| `signature_schemes` | the handshake signature schemes this side accepts from its peer, and those its own key signs with |
| `peer_certificate_rule` | the peer-certificate rule, or none ("Peer certificate rules" below) |
| `refuse_256_bit_curves` | refuse P-256, X25519 and Ed25519, in a peer's certificates too ("Refusing 256-bit curves" below) |
| `keep_scheme_order` | carry `signature_schemes` in the order listed, not in preference order; `false` by default and from `resolve` |

`tls::crypto_provider(&Policy)` builds a provider carrying exactly the policy's suites and groups, in the policy's order, and its signature schemes in the order `TlsSignatureScheme::preference` gives (core), the order every profile lists them in: ML-DSA-87, ECDSA P-384, P-256 and P-521, Ed25519, RSA-PSS with SHA-384, SHA-512 and SHA-256, then RSA PKCS#1 v1.5 in the same hash order. Two policies naming the same schemes in different orders build the same provider, unless the policy keeps its order. With `keep_scheme_order` set, the provider and both verifier builders carry the schemes in the order listed, which is the order a client's `signature_algorithms` and a server's CertificateRequest list them in. Only the order changes: the schemes accepted, every refusal below and the peer-certificate rule stay the same, and rustls's signer still picks the scheme this side's key signs with from the peer's offer. It refuses:
- an empty `versions`, `kx_groups` or `signature_schemes` list, or a cipher-suite list left empty once suites of unlisted versions are dropped, with `CryptoError::PolicyEmpty(family)`;
- a duplicate entry in any list, with `CryptoError::PolicyDuplicate(alg)`, naming the first one found, checking versions, suites, groups, then schemes; this is checked before availability, so a duplicated entry the module lacks is refused as a duplicate; the client, server and strict builders, `client_config`, `install_default`, `assert_provider_matches`, `load_private_key` and both verifier builders refuse it the same way;
- with `refuse_256_bit_curves` set, a listed group, then a listed scheme, on a 256-bit curve, with `CryptoError::PolicyRefusesCurve(alg)`, at the same entry points;
- an algorithm the backend's module does not have, with `CryptoError::Unavailable(alg)`;
- a listed version with no suite, no group usable at it, or no scheme a suite at it can sign with, with `CryptoError::PolicyVersionUnusable { version, family }`, checking each listed version in policy order and, within a version, suites, groups, then schemes. TLS 1.2 has no ML-KEM or hybrid group and no ML-DSA, and a TLS 1.2 suite fixes ECDSA or RSA authentication; TLS 1.3 has no RSA PKCS#1 v1.5 handshake signature. The client, server and strict builders, `client_config`, `install_default`, `assert_provider_matches`, `load_private_key` and both verifier builders refuse it the same way.

`tls::assert_provider_matches(&provider, &policy)` refuses, with `CryptoError::PolicyDrift`, a provider that does not carry exactly the cipher suites, key-exchange groups, handshake schemes and their verifiers, certificate-chain verifiers (`WebPkiSupportedAlgorithms::all`), random source and key provider that `tls::crypto_provider(&policy)` carries, in its order. Each is compared by identity, so a substitute that reports the same codepoint or algorithm identifiers is refused (decision 0018).

**Narrowing the versions.** To offer fewer TLS versions than a policy lists, for example TLS 1.3 only on one deployment, set `versions` before you pass the policy to a builder:

```rust
let mut policy = r.tls.clone();
policy.versions = vec![TlsVersion::Tls13];
let builder = tls::server_builder(&policy)?;
```

The policy's suites for the other version are dropped, and the builder runs every check `tls::crypto_provider` makes on the narrowed policy. A policy with a peer-certificate rule takes the strict builder instead ("Peer certificate rules" below); give its verifier builder the same narrowed policy. Groups and signature schemes stay as listed, so a client narrowed to TLS 1.3 still lists the RSA PKCS#1 v1.5 schemes its profile has.

A profile's policy cannot gain a version this way: it carries no suite for a version the profile lacks, so the builders refuse it (test `setting_a_policys_versions_narrows_it_and_never_widens_it`).

Do not narrow with rustls's own `with_protocol_versions` on a provider built from the wider policy. The provider keeps the other version's suites, so a client still offers them, and `tls::assert_provider_matches` refuses that provider against the narrowed policy. That route also skips the refusal that sends a policy with a peer-certificate rule to the strict builders.

Narrowing does not make `assert_module_approves` pass: no module has either version `Approved` ([decision 0019](decisions/0019-protocol-version-needs-its-kdf-cvl.md)).

**Client key shares.** `tls::client_config(&policy, verifier, identity)` builds a client configuration and sets its key-share selector itself. It takes the crate's server-verifier handle and refuses one built from another policy, as `tls::strict_client_builder` does ("Peer certificate rules" below); `identity` is this side's `CertifiedKey` from `Resolved::certified_key` under the same policy, or `None` for no client certificate. Which policy it was loaded under is not checked: a key loaded under a wider policy signs with that policy's schemes. `tls::roots_from_pem` reads a PEM bundle of trust anchors, ignoring comments and refusing any section that is not a certificate, with `TlsError::RootBundleEmpty` or `TlsError::RootBundleEntry { index }`:

```rust
let roots = tls::roots_from_pem(&std::fs::read("roots.pem")?)?;
let verifier = tls::server_cert_verifier_builder(roots, &r.tls)?.build()?;
let mut cfg = tls::client_config(&r.tls, verifier, None)?;
cfg.alpn_protocols = vec![b"h2".to_vec()];
```

A rustls 0.23.49 client sends key shares in its first ClientHello for the groups its configuration's `kx_selector` chooses. rustls's default, `PostQuantumAndClassical`, chooses by rustls's own post-quantum classification, not by the policy. When you need the builder itself, set the selector on every client configuration once it is built; the builders cannot set it, because rustls fills it in their last step:

```rust
let mut cfg = tls::client_builder(&r.tls)?
    .with_root_certificates(roots)
    .with_no_client_auth();
cfg.kx_selector = tls::KEY_SHARES;
tls::assert_key_shares(&cfg)?;
```

`tls::KEY_SHARES` sends a share for rustls's `kx_hint` when the policy lists it: the group the server chose in the last TLS 1.3 handshake with the same server name, if the configuration's session store holds one. Otherwise it sends a share for the policy's first group. When that group is a hybrid and the policy also lists its classical component (P-384 for SecP384r1MLKEM1024, P-256 for SECP256R1MLKEM768, X25519 for X25519MLKEM768), it also sends the component's share, which rustls takes from the hybrid's share when the hybrid comes first. A server that picks another listed group answers with a HelloRetryRequest. These are the shares rustls 0.23.48 sent. `tls::assert_key_shares(&cfg)` refuses, with `CryptoError::KeyShareSelector`, a configuration whose selector does not have `tls::KEY_SHARES`'s address and size. A caller can overwrite the field after the check, as it can the provider.

**Server group choice.** A server's `kx_groups` order does not decide the group. rustls 0.23.49 takes, among the groups the client offers and the policy lists, the one it ranks highest, then the client's order ([profiles](profiles.md), section 4, item 39).

**What `signature_schemes` restricts:** the schemes this side's verifier accepts for the peer's handshake signature, and the schemes this side's own key signs with. The provider and both verifier builders carry the same list. A key loaded through the provider's key provider, which is what `with_single_cert`, `with_client_auth_cert`, `tls::load_private_key` and `Resolved::certified_key` use, signs only with a scheme that is both in the peer's offer and in the list; when none is, a server's handshake fails (`NoSignatureSchemesInCommon` on TLS 1.3) and a client sends an empty Certificate, which fails the handshake only if the server requires client authentication. Under `cnsa1`, an RSA-3072 key offered RSA-PSS with SHA-512 and SHA-384 signs with SHA-384 (test `cnsa1_signs_only_with_a_scheme_it_lists`). **What it does not restrict** is in section 9.

**Private keys.** The provider's key provider, which `with_single_cert`, `with_client_auth_cert`, `tls::load_private_key` and `Resolved::certified_key` use, checks a key's structure for its form before the module parses it ([decision 0015](decisions/0015-signatures.md); `crypto-profile/src/backend_body/signature.rs`, `tls_key_pair`). A `PrivateKeyDer::Pkcs8` key is taken as `signature::KeyPair::from_pkcs8_der` takes it, for ECDSA on P-256, P-384 or P-521 (scalar and point as below), Ed25519, RSA, or ML-DSA-87 on 4.x; a `Sec1` key as one RFC 5915 §3 `ECPrivateKey` on those curves with parameters naming its curve; a `Pkcs1` key as one two-prime RFC 8017 A.1.2 `RSAPrivateKey`. An RSA key must be 2048, 3072 or 4096 bits with public exponent 65537; a peer's RSA certificate of another size is still verified where the profile allows it, but this side cannot present one. An EC key's private scalar is exactly its curve's length and a carried public key is an uncompressed point. Anything else, a key followed by other bytes, a compressed point or an ECDSA PKCS#8 key passed as `Sec1` among them, is refused, by `load_private_key` with `CryptoError::Tls(TlsError::PrivateKey)` and by a builder with `rustls::Error::General`. The keys `openssl genpkey`, `openssl genrsa -traditional` and `openssl ecparam -genkey` write by default load, as do rcgen's and `KeyPair::to_pkcs8_der`'s; `PrivateKeyDer::from_pem_slice` skips the `EC PARAMETERS` block `ecparam -genkey` writes before the key without `-noout`. The module's consistency checks still run after the structure check, refusing a carried public key or RSA private values that are not the key's own; an ML-DSA-44 or ML-DSA-65 key is refused, because no policy signs with either.

Inspect `Resolved::excluded` after `resolve`: it records entries unavailable on the selected line after Options. On 3.x, `unrestricted`, `preferred` and `fips1403` record ML-DSA-87 as separate scheme and key entries; `cnsa2` returns `EmptyProfile` for signature schemes. Options can also leave a family empty. Resolution does not check approval: unmodified `fips1403` includes TLS 1.3 and hybrid cells that are `Unverified` on 3.x, so `assert_module_approves` refuses it, and a result narrowed to TLS 1.2 is refused too, because TLS 1.2 is `NotApproved` there (decision 0019).

`Resolved::certified_key(chain, &key)` is the way to install this side's certificate under a profile: it refuses a key the profile does not admit (`KeyNotInProfile`) and a chain whose end-entity certificate does not carry the key (`TlsError::KeyMismatch`), and returns a `rustls::sign::CertifiedKey` whose key signs only with the policy's schemes, for `rustls::sign::SingleCertAndKey` or a resolver of your own.

**TLS certificate keys.** The key is a `tls::CertificateKey` ([decision 0016](decisions/0016-tls-certificate-keys.md)):

```rust
let r = resolve(Profile::Bsi, Options::default())?;
let key = tls::CertificateKey::generate(&r, SignatureAlgorithm::EcdsaP384Sha384)?;
let request = csr::generate_csr(&key, &params)?; // PEM PKCS#10, for the CA
let stored = key.to_pkcs8_der()?; // zeroized on drop
// later, with the CA's chain for the request:
let key = tls::CertificateKey::from_pkcs8_der(&r, SignatureAlgorithm::EcdsaP384Sha384, &stored)?;
let certified = r.certified_key(chain, &key)?;
```

`generate` and `from_pkcs8_der` refuse an algorithm not in `Resolved::keys` (`KeyNotInProfile`), then one the module line lacks (`Unavailable`); `from_pkcs8_der` then refuses, with `SignaturePrivateKey`, any structure or key `signature::KeyPair::from_pkcs8_der` refuses. Every TLS key of every profile is made under that profile, among them `bsi`'s ECDSA keys, though `bsi`'s signatures outside TLS are RSA-PSS only, and ECDSA P-521 with SHA-384 under `preferred` and `fips1403`, whose signatures refuse it. A `CertificateKey` has no `sign`; it signs a certificate request through `csr::generate_csr`, and otherwise through the TLS key provider with the policy's TLS schemes, and its PKCS#8 export is the private key, which imports as a `signature::KeyPair` only under an `Admitted` whose signatures admit the algorithm (§19; §9). It is not `Clone`, and its `Debug` prints the algorithm only. Keep it, or its `to_pkcs8_der()`, to request again for the same key.

### Peer certificate rules

Set `Options::peer_certificates_match_profile` to `true` when resolving a profile to check the peer leaf and selected certificate path. It defaults to `false`. `resolve` carries the rule in `tls::Policy`; a hand-written policy defaults to no rule. For a rule-bearing policy, build the crate-owned server verifier with `tls::server_cert_verifier_builder` for a client, or the client verifier with `tls::client_cert_verifier_builder` for a server. Pass its built handle and the same policy to `tls::strict_client_builder` or `tls::strict_server_builder`, respectively. The strict builder installs the verifier. `tls::client_config` takes a policy with or without a rule, checks the handle as `tls::strict_client_builder` does, and installs it.

The old `tls::client_builder` and `tls::server_builder` refuse a rule-bearing policy with `TlsError::StrictBuilderRequired`. A strict builder refuses an opaque or incompatible handle with `TlsError::IncompatiblePeerVerifier`: both its rule and canonical handshake-scheme set must match the policy. It then refuses a handle built with another `refuse_256_bit_curves` setting with `TlsError::PeerVerifierCurves`, and one that carries the schemes in another order (`keep_scheme_order`) with `TlsError::PeerVerifierSchemeOrder`. `tls::client_builder` and `tls::server_builder` cannot see the order of a verifier installed on them, and the verifier's order is the one the wire carries. A certificate rule refusal carries `TlsError::PeerCertificate` with the profile and violation.

**Application identity checks.** When the peer is not identified by DNS name, pass a `tls::PeerIdentity` to `with_peer_identity` on either verifier builder ([decision 0009](decisions/0009-peer-identity-check.md)). It runs after the path, EKU, revocation and the policy's peer-certificate rule pass. On the client verifier it can only refuse. On the server verifier it replaces the name check, so it is the only identity decision: its `Ok` admits the peer whatever server name the client connected with. The check does not see the server name the client connected with, so a verifier handle, and the client configuration built on it, expect one identity; use one per expected peer. The strict builders accept the handle exactly as they accept one without a check. `PeerLeaf::uri_names` returns the leaf's URIs, refusing a leaf whose subjectAltName rustls-webpki cannot read in full, or whose URI entries the two parsers count differently. Compare the whole identity, and refuse more than one when your scheme allows one; the compiled example on [`tls::PeerIdentity`](https://docs.rs/crypto-profile-awslc4/latest/crypto_profile_awslc4/tls/trait.PeerIdentity.html) admits one workload's URI. To unit-test a check without a handshake, enable `test-support` in your dev-dependencies and call `test_support::check_peer_identity(&check, &leaf_der)` (`check.as_ref()` for the `Arc<dyn PeerIdentity>` you pass to the builder): it parses the leaf and runs the check as the verifiers do, but checks nothing else, so it says nothing about the path, validity, EKU, revocation, the peer-certificate rule or proof of possession.

`cnsa1` accepts exactly P-384 or RSA-3072/4096 leaves; `cnsa2` accepts only ML-DSA-87; `kcmvp` accepts exactly P-256 or RSA-2048/3072 leaves and issuer keys. The other profiles use minimum RSA sizes: 3072 for `preferred`, 3000 for `bsi`, and 2048 for `unrestricted`, `fips1403` and `fips1402`; `fips1403` also requires an even RSA bit length. `cnsa1`, `bsi`, `fips1403`, `fips1402` and `kcmvp` require every RSA key on the path, the leaf's included, to have an odd public exponent with 2^16 < e < 2^256, so a key with e = 3 is refused with `PeerKey::RsaExponentOutOfRange` in the violation. `kcmvp` accepts only ECDSA P-256 with SHA-256 and RSA-PSS with SHA-256 as signatures on the path, so it refuses a chain signed with RSA PKCS#1 v1.5, which most public RSA chains are. Their allowed key families and chain rules are in [profiles](profiles.md#9-impact-of-peer-certificate-enforcement).

### Refusing 256-bit curves

`Options::refuse_256_bit_curves` removes P-256, X25519 and Ed25519 from any profile, in TLS and outside it, and refuses them in a peer's certificates ([decision 0023](decisions/0023-refusing-256-bit-curves.md)). It is off by default. It is a precaution: no break of these curves is published, and no profile's text asks for it.

```rust
let mut options = Options::default();
options.refuse_256_bit_curves = true;
let r = resolve(Profile::Preferred, options)?; // TLS
let a = admit(Profile::Preferred, options);    // outside TLS
```

**Peers with a P-256 key, or a P-256 CA in their chain, will fail to connect.** Both are common on the public internet. Check what your peers present before you turn it on.

- **In TLS** it removes the `secp256r1` and `x25519` groups, the P-256 and Ed25519 handshake schemes, and those keys for this side. The hybrid groups stay, because ML-KEM protects them too, and `tls::KEY_SHARES` sends no separate P-256 or X25519 share beside them.
- **For a peer** it needs no other option. A chain in which a P-256 or Ed25519 key signed a certificate on the verified path, the trust anchor's key included, is refused with rustls's `CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext` or `UnsupportedSignatureAlgorithmContext`. A peer whose own key is on one of these curves cannot complete the handshake.
- **Outside TLS** `admit` refuses ECDH on P-256 and X25519, and P-256 and Ed25519 signatures, with `CryptoError::NotInProfile`.
- **Under `kcmvp`** it removes the only TLS certificate key, ECDSA P-256, so `resolve` refuses with `CryptoError::EmptyProfile` for the key algorithms, and outside TLS `kcmvp` is left with no key agreement and no signature ([profiles](profiles.md), section 4, item 41).
- **Build the verifier, this side's key and the configuration from the same policy.** The strict builders and `tls::client_config` refuse a verifier handle whose setting differs, with `TlsError::PeerVerifierCurves`. `tls::client_builder` and `tls::server_builder` cannot see which policy an installed verifier came from, and neither a builder nor `client_config` can see which policy a key came from, whether given to a certificate resolver or as `identity`.
- **When you turn it on for a server, use new session storage and new ticket keys,** and do not share them with a configuration that has it off: a resumed session is not verified again, and in TLS 1.2 it keeps the secret of the original key exchange, so this matters without client certificates too.

## 7. Compatibility limits

These follow from rustls; they apply to any configuration this crate builds.

- **Legacy applications that aren't TLS 1.3 capable** can connect over TLS 1.2 only with ECDHE key exchange and an AEAD cipher suite. The provider's TLS 1.2 suites are ECDHE with ECDSA or RSA authentication and AES-GCM or ChaCha20-Poly1305, the same six as rustls 0.23.49's built-in provider, and no others (`crypto-profile/src/provider/tls12.rs`).
- There are no CBC suites, no RSA key transport and no finite-field DHE. A peer that needs one of these cannot connect.
- **Interop is proven against two implementations,** not every one: rustls 0.23.49's built-in provider, for every group, suite and scheme both implement (`crypto-profile-awslc4/tests/differential.rs`), and OpenSSL, for SecP384r1MLKEM1024 in both directions on each backend (`crypto-profile-awslc4/tests/openssl_interop.rs`, `crypto-profile-awslc3/tests/openssl_interop.rs`, `ci/openssl-interop.sh`; the version is in [`sources.md`](sources.md)).
- **The hybrid groups stay `Unverified` on every module,** SecP384r1MLKEM1024 included: CAVP has no algorithm for hybrid key establishment, and no published security policy names one (section 3).
- **A FIPS provider refuses a TLS 1.2 peer without Extended Master Secret.** rustls sets `require_ems` from the provider's FIPS status (`rustls-0.23.49/src/client/builder.rs:166`, `src/server/builder.rs:104`) and enforces it in the TLS 1.2 handshake (`src/client/tls12.rs:110`, `src/server/tls12.rs:82`). The 3.x security policies list the TLS KDF "using non-extended master secret" as Non-Approved, Not Allowed (#5314 Table 8, p. 12). The test `tls12_fips_config_requires_ems` (`crypto-profile/src/backend_body/tls.rs`) pins this. The provider's AES suites report FIPS through the module's TLS PRF and HKDF (`Tls12Prf`, `AwsLcHkdf` in `crypto-profile/src/provider/{tls12,tls13}.rs`), so a FIPS provider requires EMS as rustls's built-in one did.

## 8. Two different FIPS questions

The backend answers two questions that are easy to confuse.

**rustls's FIPS-mode classification.** `fips::assert_fips_client_config` and `fips::assert_fips_server_config` (`crypto-profile/src/backend_body/fips.rs`) refuse a configuration for which rustls's `fips()` is false. That holds when the module reports FIPS mode and rustls classifies every cipher suite, key-exchange group and signature verification algorithm, the random source and the key provider as FIPS (`rustls-0.23.49/src/crypto/mod.rs:297-310`), with Extended Master Secret required where TLS 1.2 is enabled (`src/client/client_conn.rs:403-416`, `src/server/server_conn.rs:587-597`).
- X25519 and ChaCha20-Poly1305 report `false`; every other component, the HKDF and TLS PRF included, reports the module's FIPS mode; a hybrid reports its first group's (SecP384r1MLKEM1024 follows P-384), mirroring rustls's built-in provider (`crypto-profile/src/provider/{kx,tls13,tls12}.rs`; test `every_shared_component_classifies_fips_as_the_reference`). The ChaCha20-Poly1305 QUIC algorithm (`crypto-profile/src/provider/quic.rs`) reports `fips() == false` because ChaCha20 is not FIPS-approved, unlike rustls's built-in one, which reports the module's mode; the suite-level classification is identical (`false`), and the AES QUIC algorithms report the module's mode. That classification is rustls's, not an approval: QUIC packet protection meets no GCM scenario of either line's policy, and rustls folds a QUIC algorithm's `fips()` into its TLS 1.3 suite's, so reporting `false` would mark every FIPS TLS 1.3 configuration non-FIPS ([decision 0020](decisions/0020-4x-security-policies-and-handling.md) §8).
- A signature verifier reports `false` where the build's module refuses it (its capability cell is `NotApproved`): on the 3.x static build, the Ed25519 verifier, which #5314's Approved Services table (Table 12, pp. 24-25) leaves out of signature verification (`crypto-profile/src/provider/verify.rs`, `fips_given`; [decision 0018](decisions/0018-chain-verification-follows-capability.md)). No profile but `unrestricted` lists the Ed25519 scheme.
- So a policy with X25519 or ChaCha20-Poly1305, or on the 3.x static build one with the Ed25519 scheme, fails it, and one with the hybrid groups SecP384r1MLKEM1024, X25519MLKEM768 or SECP256R1MLKEM768 passes it. rustls does not require Extended Master Secret for a configuration it does not classify as FIPS.

**The crate's approval report.** `fips::approval(alg)` returns the capability cell's `Approval` for this build's module, as the module's security policy states it. It is void (`Unverified`) unless the module reports FIPS mode at the time of the call (`crypto-profile/src/backend_body/fips.rs`, `approval` and `approval_given`).
- On both lines, the hybrid groups are `Unverified`: no policy claims hybrid key establishment (IG D.S Scenario 2), and the combination runs outside the module. So is TLS 1.3, because the policies' TLS KDF row lists v1.0/1.1 and v1.2 only (`crypto-profile/src/capability.rs`, `capability`; decision 0020 §§3-4). TLS 1.2 is `NotApproved`. The policies' KDF TLS row is the SP 800-135 test, with no "TLS v1.2 KDF RFC7627" test of the extended master secret, and Table 8 disallows the KDF without it. FIPS 140-3 IG D.Q says an untested TLS 1.2 KDF "shall not be used in the approved mode" ([decision 0019](decisions/0019-protocol-version-needs-its-kdf-cvl.md)).
- The 4.x cells follow the same rules on #5596 and #5595, as §3 lists.

`assert_module_approves(&resolved)` refuses `kcmvp` with `NoKcmvpValidation` first (below). For every other profile it refuses with `NotFips` unless the module reports FIPS mode, and with `PolicyEmpty` if a family of the resolved profile is empty. Otherwise it checks the capability cell of every algorithm the resolved profile names, as `fips::approval` reports it in FIPS mode, and refuses every cell that is not `Approved` ([`profiles.md`](profiles.md) §6).

**Neither question is about KCMVP.** The capability cells, `fips::approval`, `fips::certificate` and both `assert_fips_*` calls record or report CMVP facts only. They take no profile, and a `tls::Policy` carries none, so a configuration built from `kcmvp` passes `assert_fips_client_config` or `assert_fips_server_config` in FIPS mode, and that says nothing about KCMVP. The two calls that see a profile, `assert_module_approves` and `assert_admitted_approved`, refuse `kcmvp` with `CryptoError::NoKcmvpValidation` ("no KCMVP validation is known for the running module") as their first check, before `NotFips`, whatever families are named, the empty list included: the crate knows of no KCMVP validation for any module it links ([`profiles.md`](profiles.md) §6; [decision 0025](decisions/0025-kcmvp-profile.md)). `requires_kcmvp_validation(profile)` is true for `kcmvp` only. A `kcmvp` deployment that must use a KCMVP-validated module cannot meet that obligation with this crate.

**Passing the first is not the second.** A configuration that rustls classifies as FIPS can include algorithms whose approval this crate cannot source. Use `assert_fips_*` to refuse X25519, ChaCha20 and non-EMS TLS 1.2; use `approval` for the cell and its source, which is `Approved` only where a security policy says so.

`fips::assert_fips_module()` is a third, narrower check: it refuses unless the loaded AWS-LC module reports FIPS mode. Both sealed boxes call it on every seal and open. It is the check meant to be called on its own to confirm that the module in the process is in FIPS mode, and nothing runs it at start-up: **an application must call `fips::assert_fips_module()` at start-up and refuse to run if it fails.** On a dynamic build this is what refuses a non-FIPS library that the dynamic loader found in place of the FIPS one.

aws-lc-fips-sys has a start-up check that aborts the process if the runtime library is not in FIPS mode, but it links that check only when it links a system-installed AWS-LC FIPS module (`aws-lc-fips-sys-0.14.6/builder/main.rs:1442-1443`, whose only caller is `builder/system_library.rs:437`; `README.md:95,172-182`). It builds the bundled source, as this crate's builds do, unless it finds a system-installed module: through `AWS_LC_FIPS_SYS_SYSTEM_DIR`, or by automatic detection from the `OPENSSL_*` variables and pkg-config, which `AWS_LC_FIPS_SYS_USE_SYSTEM=0` turns off (`README.md:95-154`). A bundled-source build, static or dynamic, links no start-up check.

**The on-demand self-test.** `fips::self_test()` re-runs the module's known-answer self-tests (its CASTs), for an application that has to re-test without restarting the process. It answers in this order:

- **`CryptoError::SelfTestUnavailable`** where the backend does not expose the self-test. On the 3.x line, the module has `BORINGSSL_self_test` (`aws-lc-fips-sys-0.13.17/aws-lc/crypto/fipsmodule/self_check/self_check.c:2058-2070`), but aws-lc-rs 1.17.4 has no safe wrapper for it, and the crate forbids `unsafe`. This check comes before the FIPS-mode check, unlike the crate's other checks, which refuse `NotFips` first ([decision 0012](decisions/0012-api-coherence-and-non-exhaustive.md)), the `kcmvp` refusal above excepted: it is a fixed property of the backend, so a 3.x caller gets the same answer either way.
- **`CryptoError::NotFips`** when the module is not in FIPS mode.
- **Otherwise, on 4.x,** the result of aws-lc-rs's `try_fips_self_test()` (`aws-lc-rs-1.20.0/src/lib.rs:388-411`).

**`Ok(())`** means every CAST group in AWS-LC's `BORINGSSL_self_test` re-ran and passed, in a FIPS-mode module. Those groups are the fast KATs, then RSA, ECC, FFDH, ML-KEM, ML-DSA, EdDSA and HashEdDSA (`aws-lc-fips-sys-0.14.6/aws-lc/crypto/fipsmodule/self_check/self_check.c:2993-3007`). The module's integrity test is not re-run, because aws-lc-rs does not expose `BORINGSSL_integrity_test`.

**Failure** takes two routes:

- **A known-answer mismatch aborts the process by default,** before the call returns. `AWS_LC_FIPS_failure` loops on `abort()` (`aws-lc-fips-sys-0.14.6/aws-lc/crypto/fipsmodule/bcm.c:407-414`), unless a static build of the module sets `AWSLC_FIPS_FAILURE_CALLBACK` and the application supplies the callback (`bcm.c:401-406`; `aws-lc-fips-sys-0.14.6/aws-lc/CMakeLists.txt:1095-1097`).
- **`CryptoError::SelfTest`** is a failure the module reported instead, such as an operation that failed during a test, which aws-lc-rs reports as an error (`aws-lc-rs-1.20.0/src/lib.rs:394-397`). Some operation failures abort too: a failed AES-GCM open in its decrypt KAT reaches `AWS_LC_FIPS_failure` (`self_check.c:2776`). Treat it as a failed module: stop using cryptography and restart. The crate does not remember the failure.

**When to call it.** At start-up, after `fips::assert_fips_module()`, or from an operator action. **Never on a request path:** a failure ends the whole process by default. Every CAST runs, so it takes time. FIPS 140-3 IG 10.3.E (p. 122) says that at security levels 1 and 2, "acceptable means for initiating the periodic self-tests include a provided service, resetting, rebooting or power cycling"; this call is such a service for a deployment that wants one. The crate makes no claim about a deployment's periodic self-testing.

## 9. What a policy or profile does not restrict

- **Certificate-chain signature algorithms with `peer_certificates_match_profile` off.** The verifiers keep the list of algorithms for signatures on certificates (`WebPkiSupportedAlgorithms::all`; `crypto-profile/src/provider/verify.rs` and the 4.x arms, `crypto-profile-awslc4/src/provider_arms.rs`) that rustls 0.23.49's built-in provider carries (tests `the_verification_tables_match_the_reference`, `every_verifier_accepts_and_refuses_as_the_reference`), less every algorithm whose capability cell is `NotApproved` on the build's module: on the 3.x static build, Ed25519 ([decision 0018](decisions/0018-chain-verification-follows-capability.md); `crypto-profile/src/provider/assembly.rs`, `verification`). A rule-less `Policy` narrows only the handshake-signature mapping, unless `refuse_256_bit_curves` is set, which also removes every P-256 and Ed25519 verifier from the chain list (§6); `Options::peer_certificates_match_profile` enables the separate path rule (`crypto-profile/src/backend_body/tls.rs`, `tables`).
- **A signing key built outside the policy's provider.** A `rustls::sign::SigningKey` that did not come through the provider's key provider, `tls::load_private_key` or `Resolved::certified_key` signs with whatever scheme rustls picks from the peer's offer and the key's type.
- **The algorithm of a key passed to `tls::load_private_key` or a builder.** Its schemes are narrowed, but its algorithm is not checked against any profile; `Resolved::certified_key` checks it (`crypto-profile/src/backend_body/tls.rs`, `load_private_key`).
- **The peer's key values.** The length of a peer's EC public key, which the webpki verifier checks, and the peer's TLS key share, which rustls's key-exchange validator checks, are taken as rustls-webpki and rustls define them; the crate's strict input (§6, "Private keys") covers the keys it loads, not the values a peer sends ([decision 0015](decisions/0015-signatures.md)).
- **A TLS key's signatures outside TLS.** A `tls::CertificateKey` is admitted against the profile's TLS key list (`Resolved::keys`), not its signatures outside TLS (§19), and has no `sign` (§6, "TLS certificate keys"). Its `to_pkcs8_der()` is the private key. It imports as a `signature::KeyPair` only under an `Admitted` whose signatures admit the algorithm: a `bsi` ECDSA key does not come back as a `KeyPair` under `bsi`, and does under a profile whose signatures admit it (§19). Any other library that holds the bytes signs with them under no profile ([decision 0016](decisions/0016-tls-certificate-keys.md), residual 2).
- **One key, more than one use.** The EC export of a `tls::CertificateKey` also imports as an `ecdh::StaticKey` or a `sealbox::PrivateKey` under an `Admitted` that admits that key agreement, and an EC private key in the PKCS#8 form `ecdh::StaticKey::from_pkcs8_der` takes (P-256, P-384 or P-521), or a `sealbox::PrivateKey` export, imports as a `CertificateKey` under a `Resolved` whose `keys` hold it: the crate does not separate key usage across those types ([decision 0016](decisions/0016-tls-certificate-keys.md), residual 4). A `kem::DecapsulationKey` serves both raw `kem` use and `sealbox::mlkem`, and nothing keeps one from serving both.
- **What the TLS signer signs.** The rustls signer that `Resolved::certified_key` and `tls::load_private_key` give for a `CertificateKey` signs whatever bytes it is handed, under a scheme in the policy's `signature_schemes` only: the policy bounds the algorithm, not the message ([decision 0016](decisions/0016-tls-certificate-keys.md), residual 2).
- **The peer leaf's key size and curve.** See [`profiles.md`](profiles.md) §4, item 1.
- **A certificate request's contents.** `csr::generate_csr` takes a `tls::CertificateKey`, so its key's algorithm is the profile's; the names and usages in `CsrParams` are the caller's, except that a key usage the key type's RFC does not allow is refused with `CsrError::KeyUsage` ([`profiles.md`](profiles.md) §5).
- **The sealed boxes' empty domain.** A profile governs the version-1 box's ECDH on P-384, HKDF-SHA384 and AES-256-GCM, and the ML-KEM box's ML-KEM-1024, HKDF-SHA384 and AES-256-GCM, and refuses a box unless it admits all three of its algorithms. `sealbox::seal`, `sealbox::open`, `sealbox::mlkem::seal` and `sealbox::mlkem::open` also refuse an empty `domain` with `CryptoError::SealDomainEmpty`: the domain is the box's HKDF salt, and the module does not mark an HKDF call with an empty salt approved.
- **Server session resumption and identity checks.** A resumed server session is not re-verified, so a configuration whose client verifier carries an identity check must not share `session_storage` or a `ticketer` with one whose check differs. Default stores are per configuration ([decision 0009](decisions/0009-peer-identity-check.md)). The same holds for a configuration with `refuse_256_bit_curves` and one without, whether or not clients authenticate ([decision 0023](decisions/0023-refusing-256-bit-curves.md)).
- **Identity checks that change over time.** A resumed session does not call the check again, so a check whose answer can change, such as a revocable allow-list, needs a new verifier and configuration when it changes, or resumption disabled ([decision 0009](decisions/0009-peer-identity-check.md)).
- **Unauthenticated clients and identity checks.** With `allow_unauthenticated`, a client that presents no certificate is admitted without the identity check. A client whose only certificate `refuse_256_bit_curves` rules out presents none.
- **What `refuse_256_bit_curves` does not reach.** A verifier on `client_builder` or `server_builder` that was not built from this policy's provider; a signing key made under another policy; a resumed session; a leaf key when only `verify_server_cert` or `verify_client_cert` is called; a certificate that signs nothing on the verified path; and the CAs that signed this side's own chain ([decision 0023](decisions/0023-refusing-256-bit-curves.md), residuals).

## 10. Which module a build is

The 4.x backend compiles aws-lc-fips-sys 0.14.6, which bundles AWS-LC 4.3.0 source (`AWSLC_VERSION_NUMBER_STRING "4.3.0"`, `aws-lc-fips-sys-0.14.6/aws-lc/include/openssl/base.h:125`). The 4.x certificates validate AWS-LC FIPS 4.0.0, built from aws/aws-lc at `1276fc7d9cd0f509000294e9657914c3a23e65d2` (#5596 security policy, §11.1, p. 85; #5595, p. 106). That section allows "no additions, deletions, or alterations of this set as used during module build" and expects `awslc_version_string` to return "AWS-LC FIPS 4.0.0"; this build reports 4.3.0. The crate treats 4.3.0 as a later revision of the AWS-LC FIPS 4.x line whose 4.0.0 release is CMVP #5596 (static) / #5595 (dynamic), and so covered by that line's certificates, as it treats 3.6.0 below ([decision 0020](decisions/0020-4x-security-policies-and-handling.md) §6). That is the crate's reading, not a CMVP statement.

Each backend's build refuses any module but its bundled source build. aws-lc-fips-sys can instead link a system-installed AWS-LC, one named by `AWS_LC_FIPS_SYS_SYSTEM_DIR` or one it detects through `OPENSSL_DIR`, `OPENSSL_INCLUDE_DIR`/`OPENSSL_LIB_DIR` or pkg-config (`aws-lc-fips-sys-0.14.6/builder/main.rs:807-866`). The backend's build script requires the one library name aws-lc-rs reports to be the bundled build's prefixed name (`aws_lc_fips_0_14_6_crypto` on 4.x, `aws_lc_fips_0_13_17_crypto` on 3.x), and otherwise fails. On a host with a system AWS-LC installed, build with `AWS_LC_FIPS_SYS_USE_SYSTEM=0`. A bundled build with `AWS_LC_FIPS_SYS_NO_PREFIX` set to a true value is refused too, because an unprefixed module's names can collide with another libcrypto in the process. On 4.x its reported name cannot be told apart from a system module's, so the name check refuses it. 0.13.17 reports the prefixed name either way, so the 3.x build script reads `AWS_LC_FIPS_SYS_NO_PREFIX` itself, by the builder's own rules (`aws-lc-fips-sys-0.13.17/builder/main.rs:197-204,260-287,793`), and refuses it (#83). `ci/module-guard-negative.sh` checks both refusals end to end, and `ci/build-script-tests.sh` tests the guards.

The 3.x backend compiles aws-lc-fips-sys 0.13.17, which bundles AWS-LC 3.6.0 source (`aws-lc-fips-sys-0.13.17/aws-lc/include/openssl/base.h:125`). The 3.x certificates validate the source tag AWS-LC-FIPS-3.1.0 (#5314 security policy, §11.1, p. 72). The crate treats 3.6.0 as a later revision of the AWS-LC FIPS 3.x line whose 3.1.0 release is CMVP #5314 (static) / #5298 (dynamic), and so covered by that line's certificates. It reports both releases: `awslc_version()` the one it links, `certificate(MODULE)` the one certified. It never claims to be validated itself.

## 11. Secret-handling residuals

The crate holds secret material in zeroizing buffers that are sized at allocation and never grow. A `signature::KeyPair` holds the module's parsed key and no copy of its encoding; `KeyPair::to_pkcs8_der` encodes it on each call into a `Zeroizing` buffer the caller owns ([decision 0015](decisions/0015-signatures.md)). aws-lc wipes its own allocations, the key structure among them, when it frees them, unless an application has installed its own allocator (`aws-lc-fips-sys-0.14.6/aws-lc/crypto/mem.c:224-248`). These places fall outside that, and a contributor must not widen them. They are the ones found by reading the source; the list does not claim to cover every stack slot and register the module uses:

- **Keys handed to rustls.** A `PrivateKeyDer` passed to `tls::load_private_key`, or to a rustls configuration, is rustls's to hold and drop; so is the copy of a `tls::CertificateKey`'s PKCS#8 encoding that `Resolved::certified_key` loads. A caller that copies `to_pkcs8_der()` out of its `Zeroizing` buffer owns that copy.
- **HMAC key state.** An `hmac::Key` holds the module's HMAC context, which `HMAC_CTX_cleanup` clears with `OPENSSL_cleanse` when the key drops (`aws-lc-fips-sys-0.14.6/aws-lc/crypto/fipsmodule/hmac/hmac.c:331-334`; 0.13.17 `:310-313`). On 4.x, aws-lc-rs 1.20.0 allocates that context on the heap when it creates the key and keeps it there (`aws-lc-rs-1.20.0/src/hmac.rs:214-226`, `:355-374`), so moving the key, as `hmac::Key::new` does, moves a pointer and leaves no copy of the keyed hash state. Each `sign` and `verify` copies the context into a stack `HMAC_CTX` that it cleans up on every exit (`:256-262`, `:538-556`), and `verify` wipes the tag it computes (`:636-643`). On 3.x, aws-lc-rs 1.17.4 builds the context on the stack and moves it into its key (`aws-lc-rs-1.17.4/src/hmac.rs:297-321`), and `hmac::Key::new` moves it again. Each `sign` and `verify` clones it into a stack local and moves that into a signing context (`:183-195`, `:378-382`, `:488-492`), and `verify` leaves the tag it computes on the stack (`:545-547`). On 3.x each of those moves can leave a copy of the keyed hash state, which nothing clears. The `hmac::Tag` that `sign` returns is not wiped on either line (`aws-lc-rs-1.20.0/src/hmac.rs:27-33`, `:577-586`; 1.17.4 `:488-492`). The slice passed to `hmac::Key::new` stays the caller's.
- **HKDF inside the module.** `kdf::derive` returns a `kdf::DerivedKey` that is `Zeroizing` from allocation. aws-lc-rs copies the secret into a buffer it wipes on drop (`aws-lc-rs-1.20.0/src/hkdf.rs:183`, `:336-340`; 1.17.4 `:181`, `:293-297`), and the pseudorandom key exists only inside the module's one-shot `HKDF()`. SP 800-56C Rev. 2 §5 requires that key to "be destroyed (along with all other sensitive, locally stored data) after its use" (p. 20). The 4.x module meets that: `HKDF()` calls `OPENSSL_cleanse` on it on every exit (`aws-lc-fips-sys-0.14.6/aws-lc/crypto/fipsmodule/hkdf/hkdf.c:50`). The 3.x module does not: `HKDF()` returns with it still in a stack buffer it never cleanses (`aws-lc-fips-sys-0.13.17/aws-lc/crypto/fipsmodule/hkdf/hkdf.c:32-56`), and its `HKDF_expand` leaves the last output block in another (`:91`, `:124`, `:138-146`), which 4.x cleanses (0.14.6 `:142`). The crate cannot fix either without changing the validated module. aws-lc-rs copies `info` into a buffer it does not wipe, on both lines (`aws-lc-rs-1.20.0/src/hkdf.rs:471-497`; 1.17.4 `:440-466`). It copies the salt too: on 4.x into buffers it wipes on drop (`aws-lc-rs-1.20.0/src/hkdf.rs:100`, `:134`, `:183`), on 3.x into one it does not (`aws-lc-rs-1.17.4/src/hkdf.rs:98`, `:132`). SP 800-56C Rev. 2 §5.1 and RFC 5869 §3.1 allow a secret salt, but this crate supports only a non-secret salt and a non-secret `info`: put no secret in either. The crate's own TLS 1.3 key schedule is the exception: it passes secret salts (next item). The secret slice stays the caller's.
- **TLS secrets.** The TLS 1.3 `expand_block` derives each secret into a buffer the crate wipes. rustls holds every secret the provider returns, and does not wipe all of them: it frees the TLS 1.2 key block, both write keys included, unwiped (`rustls-0.23.49/src/tls12/mod.rs:157-160`, `:193-211`), its TLS 1.3 `expand` leaves record keys and IVs in a stack array (`rustls-0.23.49/src/crypto/tls13.rs:213-222`), and its `Iv` has no wiping drop (`src/crypto/cipher.rs:174-176`). The module and aws-lc-rs leave these copies, which the crate cannot reach:
  - *TLS 1.2 PRF output, on both lines.* `tls1_P_hash` leaves the last HMAC block it computes on the stack (`aws-lc-fips-sys-0.14.6/aws-lc/crypto/fipsmodule/tls/kdf.c:93`, `:129-134`; 0.13.17 is the same file). That block is output: with SHA-384 it is the whole 48-byte master secret, with SHA-256 its last 16 bytes, and for the key block its last bytes.
  - *TLS 1.3 HKDF, on 3.x.* The module leaves the pseudorandom key (the Early, Handshake or Master Secret) and the last output block (for a 32- or 48-byte traffic secret, all of it) on the stack, as for `kdf::derive` above.
  - *TLS 1.3 HKDF salts, on 3.x.* The salt of the Master Secret extract is secret, and so is the Handshake Secret extract's when a PSK is used (RFC 8446 §7.1). aws-lc-rs 1.17.4 frees its copy of the salt unwiped (`aws-lc-rs-1.17.4/src/hkdf.rs:98`, `:132`, `:182`). 1.20.0 wipes it.
  - *TLS 1.3 secrets used as HKDF-Expand keys, on 3.x.* 1.17.4 holds the secret inline in its `Prk` and wipes only the last place the `Prk` is moved to (`aws-lc-rs-1.17.4/src/hkdf.rs:350-361`, `:306-315`), so each move can leave a copy on the stack. 1.20.0 keeps it on the heap and wipes it on drop (`aws-lc-rs-1.20.0/src/hkdf.rs:382-392`, `:336-340`).
  - *TLS 1.3 Finished and PSK binder keys, on 3.x.* They are HMAC keys, with the 3.x copies described under HMAC key state.
  - *QUIC header-protection keys.* aws-lc-rs builds the key on the stack and moves it, and wipes only the last place. On 3.x that is the AES key schedule or the ChaCha20 key (`aws-lc-rs-1.17.4/src/cipher/key.rs:91-116`, `:142-153`). On 4.x it is the ChaCha20 key only (`aws-lc-rs-1.20.0/src/cipher/key.rs:153-164`): 1.20.0 expands AES key schedules in place on the heap (`:77-105`).
  - *Key exchange.* The P-256 and P-384 groups, alone or in a hybrid, leave the shared secret where the next item says `ecdh` does. X25519 does not use that module buffer; on 3.x it leaves the aws-lc-rs heap copy. The ML-KEM groups use the same aws-lc-rs calls as `kem`, below.

- **The ECDH shared secret inside the module.** `ecdh`'s `agree` hands the shared secret Z straight to `kdf`, and no function returns it. The module's `pkey_ec_derive` leaves Z in a stack buffer it never cleanses, on both lines (`aws-lc-fips-sys-0.14.6/aws-lc/crypto/fipsmodule/evp/p_ec.c:144-175`; 0.13.17 `:145-176`), and aws-lc-rs 1.17.4 frees an unwiped heap copy on the 3.x line (`aws-lc-rs-1.17.4/src/evp_pkey.rs:532-540`); 1.20.0 wipes its copy (`aws-lc-rs-1.20.0/src/evp_pkey.rs:525-552`). SP 800-56A Rev. 3 §5.8 requires each copy of Z to be "destroyed immediately following its use" (p. 53); the crate cannot fix the module's copies ([decision 0011](decisions/0011-ecdh-and-one-step-kdf.md)). The crate treats the one-step KDF's `fixed_info` as non-secret: put no secret in it. The `test-support` feature adds `test_support::ecdh_shared_secret`, which returns Z: enabling `test-support` outside test builds exposes the raw shared secret, so a production dependency graph must not enable it. A static key's private scalar is cleansed by the module when the key drops; the slice passed to `StaticKey::from_scalar` or `from_pkcs8_der` stays the caller's.

- **ML-KEM keys and the shared key.** A `kem::SharedKey` holds K in a 32-byte `Zeroizing` buffer on the heap, allocated once and copied from aws-lc-rs's `SharedSecret`, which wipes its own buffer on drop (`aws-lc-rs-1.20.0/src/kem.rs:530-542`); K moves with the `SharedKey` only as a pointer. A `kem::DecapsulationKey` holds the module's key and its expanded encoding in a `Zeroizing` buffer; `kem::EphemeralDecapsulationKey` holds the module's key only and never marshals its encoding out of the module. When the module's `EVP_PKEY_encapsulate` or `EVP_PKEY_decapsulate` fails, aws-lc-rs returns without wiping the shared-secret buffer it gave the module and frees it (`aws-lc-rs-1.20.0/src/kem.rs:325-344`, `:402-420`), so what the module wrote there before failing stays in freed memory; the crate cannot reach that buffer. The `test-support` feature adds `test_support::kem_shared_secret`, which returns K: enabling `test-support` outside test builds exposes it, so a production dependency graph must not enable it. The slices passed to `EncapsulationKey::from_bytes` and `DecapsulationKey::from_bytes` stay the caller's.

- **AEAD keys and per-call state.** An `aead::Key` holds its key schedule in the module's AEAD contexts, which the module cleanses when the key drops (`OPENSSL_free`). Each AES-GCM seal and open copies the GHASH key table into a stack context the module never cleanses, and ChaCha20-Poly1305 leaves its one-time Poly1305 key on the stack, on both lines ([decision 0013](decisions/0013-aead.md), residual 5). The slice passed to `aead::Key::new` stays the caller's. The `test-support` feature adds `test_support::aead_set_invocations`, which resets a key's seal count: a production dependency graph must not enable it.

A further residual holds no secret material:

- **Per-set verifier tables and key providers.** rustls takes both by `'static` reference, so each distinct set of signature schemes, for each peer-certificate rule and each setting of `refuse_256_bit_curves`, leaks one verification-algorithm table and one key provider, cached for the life of the process (`crypto-profile/src/backend_body/tls.rs`, `tables`). The cache is keyed by the set, not the list, so for one rule (or none) it holds one entry per distinct non-empty set of signature schemes, at most 2^n − 1 for the n schemes in the inventory (2,047 for today's eleven), however many policies an application builds (test `retained_cache_state_is_bounded_by_the_distinct_scheme_sets`). Policies with `refuse_256_bit_curves` set have entries of their own, at most 511, because they leave nine schemes to choose from. A policy with `keep_scheme_order` set whose list is not in preference order takes an entry of its own for that order, for each rule and each setting of `refuse_256_bit_curves`, in a second cache keyed by the order: it grows with the distinct orders an application lists, so build policies from configuration, not from per-connection values. A kept list already in preference order shares the set's entry.

RSA keys must have the public exponent 65537. `signature::KeyPair::from_pkcs8_der` refuses any other with `CryptoError::SignaturePrivateKey`, and `signature::verify` refuses a public key with any other with `CryptoError::SignaturePublicKey` (`crypto-profile/src/backend_body/signature.rs`, tests `an_rsa_key_whose_exponent_is_not_65537_is_refused` and `verify_refuses_an_rsa_key_whose_exponent_is_not_65537`).

An RSA key's modulus must be exactly the algorithm's bit length: 2048, 3072 or 4096. `signature::KeyPair::from_pkcs8_der` refuses any other length with `CryptoError::SignaturePrivateKey`, and `signature::verify` with `CryptoError::SignaturePublicKey`, even one bit off (tests `from_pkcs8_der_refuses_an_rsa_key_one_bit_off_its_size` and `verify_refuses_an_rsa_key_one_bit_off_its_size`). `signature::matches_spki` checks only the encoded length of the public key, so it does not tell a 3,072-bit modulus from a 3,073-bit one.

## 12. Known-answer coverage

The conformance suite (`crypto-profile/src/conformance/`, run by every backend) checks the backend against these vectors. Their provenance and SHA-256 digests are in `crypto-profile/src/conformance/vectors/SOURCES.md`.

| Area | Vectors |
|---|---|
| ECDSA verification | Wycheproof P-256/SHA-256, P-384/SHA-384, P-521/SHA-512, with DER signatures (`verify`) and with fixed-width ones (`verify_fixed`; 173 valid and 89 invalid cases, 193 and 87, and 231 and 87) |
| Ed25519 verification | Wycheproof, and RFC 8032 §7.1 tests 1 to 3 |
| RSA PKCS#1 v1.5 SHA-384 verification | Wycheproof at 2048, 3072 and 4096 bits |
| RSA-PSS SHA-384, MGF1 SHA-384, 48-byte salt, verification | Wycheproof at 2048 and 4096 bits; and the cases of Wycheproof's miscellaneous PSS file, of which only those with SHA-384, MGF1 SHA-384 and a 48-byte salt verify |
| ML-DSA-87 verification | Wycheproof, the cases with an empty context only; the backend verifies under the empty context |
| AES-128-GCM, AES-256-GCM | Wycheproof, 128- and 256-bit keys with 96-bit nonces and 128-bit tags (40 valid and 27 invalid cases at 128 bits, 39 and 27 at 256), opening only; the other groups, with other nonce lengths or 192-bit keys, are skipped |
| ChaCha20-Poly1305 | Wycheproof, 96-bit nonces (256 valid and 60 invalid cases), opening only; the 9 cases with other nonce lengths are skipped |
| HMAC-SHA256, HMAC-SHA384, HMAC-SHA512 | Wycheproof: full-length tags sign and verify, or are refused when invalid; truncated tags are refused, and the valid ones match the leading bytes of the full tag |
| HKDF-SHA256, HKDF-SHA384, HKDF-SHA512 | RFC 5869 Appendix A cases 1-3 (SHA-256); Wycheproof: every valid case derives under `unrestricted`, and under every other profile that admits the hash when `info` is non-empty (empty-`info` cases are refused with `KdfInfoEmpty`, and under `kcmvp` salts shorter than the hash's output with `KdfSaltLength`), and outputs over 255 × HashLen are refused |
| One-step KDF, SHA-256, SHA-384, SHA-512 | NIST ACVP sample cases (KDA OneStep for SHA2-512; the one-step KDF of the KAS-IFC sample for SHA2-256 and SHA2-384); RFC 7518 Appendix C (Concat KDF) |
| ECDH on P-256, P-384, P-521 | Wycheproof raw-point files: every valid case agrees, through HKDF and the one-step KDF, to what the vector's shared secret derives, and the test hook returns that shared secret; every compressed or invalid point is refused, identically on both lines. RFC 7518 Appendix C (`ECDH-ES`, both parties) |
| X25519 | Wycheproof: every case derives what its shared secret derives, except the 31 whose shared secret is all zeros, which are refused |
| HPKE DHKEM | RFC 9180 Appendix A.1.1 (X25519), A.3.1 (P-256) and A.6.1 (P-521), base mode: the KEM shared secret through `StaticKey::agree` with `kdf::Spec::Dhkem`, and `EphemeralKey::agree` agreeing with it |
| SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512 | NIST CAVP byte-oriented short messages, every length from 0 to the block size, in one call and streamed; NIST's example values: `"abc"` and the two-block message for SHA-2, SHA-2's additional messages up to 1,000,000 bytes (the empty message among them for SHA-384 and SHA-512), and the empty and 1600-bit messages for SHA-3 |
| ML-KEM decapsulation, ML-KEM-512, -768, -1024 | NIST ACVP sample (ACVP-Server commit c719d09, `mlkem_acvp.json`), 10 decapsulation cases per parameter set, half of them modified ciphertexts whose implicit-rejection secret the module reproduces: each key imports through `DecapsulationKey::from_bytes`, and the test hook's K equals the vector's |
| ML-KEM key checks, ML-KEM-512, -768, -1024 | The same ACVP sample: 10 `encapsulationKeyCheck` cases (FIPS 203 §7.2) and 10 `decapsulationKeyCheck` cases (§7.3) per parameter set, half of them failing, each accepted or refused by `EncapsulationKey::from_bytes` and `DecapsulationKey::from_bytes` as its `testPassed` says, with `KemEncapsulationKey` or `KemDecapsulationKey` |
| ML-KEM decapsulation, semi-expanded keys | Wycheproof `mlkem_{512,768,1024}_semi_expanded_decaps_test.json` (commit cb2308f), 9 cases per parameter set vendored byte for byte: 3 valid (two of them malleable ciphertexts), 2 wrong ciphertext lengths, 2 wrong decapsulation key lengths, 2 invalid decapsulation keys |
| RSA-OAEP decryption, 2048 bits with SHA-1, SHA-256, SHA-384 and SHA-512; 3072 and 4096 bits with SHA-256 and SHA-512 | Wycheproof `rsa_oaep_{2048,3072,4096}_sha*_mgf1sha*_test.json`, empty label only: 10 valid cases per file, 18 or 19 invalid ones, each decrypted or refused with `KeyTransportDecrypt` as its result says; labelled cases, mixed MGF1 hashes and other key sizes are skipped |
| RSA-OAEP, 3072 and 4096 bits with SHA-384 and SHA-1 | Wycheproof `rsa_oaep_misc_test.json`: 36 valid cases in all, over the pairs it holds (the pairs the per-size files lack included), no invalid ones; 359 cases skipped |
| Sealed box | a version-1 known-answer blob from an independent implementation, and a blob sealed by crypto-profile 0.9.0, each of which must open unchanged |
| ML-KEM sealed box (version 2) | a blob sealed by crypto-profile, with its key, which must open unchanged: crate-produced, independently verified (OpenSSL 3.5.9 decapsulation and a Go standard-library HKDF-SHA384 and AES-256-GCM open, before it was recorded; `vectors/SOURCES.md`) |

**A module refusal on aarch64 ([#24](https://github.com/crypto-profile/crypto-profile/issues/24)).** On every aarch64 target, both module lines refuse two valid Wycheproof P-256/SHA-256 signatures: tcId 483 (s = 2^128) and tcId 484 (s = n - 2^128), which are tcId 261 and 262 of the fixed-width file. An honest signature lands on either value with probability about 2^-255, and no invalid vector is accepted on any target. The cause is the module's variable-time inverse modulo the P-256 group order, which only verification uses; signing is not affected ([aws/aws-lc#3715](https://github.com/aws/aws-lc/issues/3715)). AWS-LC's maintainers say a wrong inverse can also make the module accept a signature a correct verifier refuses, that such a signature can be transformed into one a correct verifier accepts, and that the analysis found no meaningful way to forge with it. AWS-LC fixed it outside its FIPS branches in 5.6.0 and does not plan to backport it to the existing ones, so neither module line has the fix. The conformance tests assert the refusals on aarch64, so they fail once a module fixes them.

Gaps, and what covers them instead:
- **ECDSA P-521/SHA-384** has no Wycheproof file. Its signatures are checked by the CSR test, which verifies every algorithm's CSR signature (`crypto-profile/src/backend_body/csr.rs`, `every_algorithm_signs_a_request_for_its_own_key`): on 4.x with rustls-webpki, on 3.x with the crate's own verifiers, because rustls-webpki's aws-lc-rs verifiers need aws-lc-rs 1.18. The 3.x check is therefore not independent; independence rests on the 4.x differential test, which compares the shared verifiers with the upstream ones.
- **ML-DSA** has no 3.x known answers: every ML-DSA operation is refused as unavailable.
- **RSA-PSS at 3072 bits** has no Wycheproof file with SHA-384 and a 48-byte salt; only the crate's own round trip covers `signature::verify` with `Rsa3072Sha384Pss`. The TLS handshakes sign RSA-PSS at 3072 bits through the provider with an `Rsa3072Sha384` key, and do not reach this variant.
- **ML-KEM encapsulation** has no known answers, because `encapsulate` draws its own randomness and takes no `m` ([decision 0021](decisions/0021-ml-kem.md)). Round trips under every profile that admits a parameter set, and the decapsulation vectors, cover it. The Wycheproof seed-form key files are not used: the backend cannot import a seed. The ACVP encapsulation groups and Wycheproof's encapsulation files are not used either: they need a caller-chosen `m`.
- **RSA-OAEP encryption** has no known answers, because OAEP draws its own seed. Round trips under every variant, the decryption vectors and the refusals cover it. Wycheproof has no 3072-bit or 4096-bit file with SHA-1 or SHA-384, which includes `cnsa1`'s cells; for those pairs, the miscellaneous file's valid cases and the crate's round trips stand in, and no invalid-padding case is checked.
- **AEAD sealing** has no known answers, because sealing never takes a caller's nonce: the module chooses it (`crypto-profile/src/backend_body/aead.rs`). Round trips, a check that 2^16 seals never repeat a nonce, and refusals cover sealing.

## 13. HMAC under a profile

```rust
use crypto_profile_awslc4::{Family, MacAlgorithm, Options, Profile, admit, assert_admitted_approved, hmac};

let admitted = admit(Profile::Cnsa2, Options::default());
assert_admitted_approved(&admitted, &[Family::Mac])?; // passes on both lines; see profiles.md §10
let key = hmac::Key::new(&admitted, MacAlgorithm::HmacSha384, &key_bytes)?;
let tag = key.sign(message);
key.verify(message, tag.as_ref())?;
```

- **Admission.** `admit` gives the profile's MACs on the module, independently of `resolve`, and never refuses. `hmac::Key::new` refuses a MAC the profile does not admit with `CryptoError::NotInProfile`, then a key outside the profile's range with `CryptoError::MacKeyLength` ([`profiles.md`](profiles.md) §10). A MAC the module line lacks is refused with `CryptoError::Unavailable`. `cnsa2` refuses HMAC-SHA256. `kcmvp` admits HMAC-SHA512, -SHA384 and -SHA256, with keys of at least 64, 48 and 32 bytes.
- **Comparing tags.** `Key::verify` compares in constant time, and refuses a tag of any other length with `CryptoError::MacVerify`, whatever the cause. It is the only constant-time comparison: comparing `Tag::as_ref()` bytes directly is not one, and `Tag` has no `==`.
- **Full-length tags only.** The crate offers no truncation.
- **The near-term option.** `Options::cnsa1_unclassified_nss` admits HMAC-SHA256, HKDF-SHA256, SHA-256 hashing, RSA-2048 signatures and RSA-2048 OAEP key transport with SHA-384 under `cnsa1` for systems that protect only UNCLASSIFIED NSS data or separate communities of interest, under CNSSP 15 (2016) Annex B ¶2b. Setting it is the caller's claim that the system qualifies. The key-transport reading is a current maintainer ruling that may be revisited ([`profiles.md`](profiles.md) §17).
- **`Admitted` is read-only.** Unlike `Resolved`, its fields are private and `admit` is its only constructor, so a caller cannot add a MAC or KDF the profile does not admit. Read it through `profile()`, `options()`, `macs()`, `kdfs()`, `key_agreements()`, `aeads()`, `hashes()`, `signatures()`, `kems()`, `kem_direct()`, `key_transports()` and `excluded()`.
- **Asserting approval.** Name the families you use: `assert_admitted_approved(&admitted, &[Family::Mac])` walks the MAC cells only. Under `unrestricted` it passes the MACs wherever the module approves them; the empty-`info` refusal (§14) applies only when `Family::Kdf` is named. A TLS family is refused with `CryptoError::FamilyNotAdmitted`, because `assert_module_approves` checks TLS, and an empty list approves nothing. `kcmvp` is refused with `CryptoError::NoKcmvpValidation` whatever families are named, the empty list included (§8).
- **Panics.** `Key::new`, `sign` and `verify` panic only if the module's HMAC context fails, as aws-lc-rs's do.

## 14. Key derivation

```rust
use crypto_profile_awslc4::{Family, KdfAlgorithm, Options, Profile, admit, assert_admitted_approved, kdf};

let admitted = admit(Profile::Fips1403, Options::default());
assert_admitted_approved(&admitted, &[Family::Kdf])?; // passes on both lines; see profiles.md §11
let mut info = b"example-app v1 session key".to_vec();
info.extend_from_slice(&client_public_key);
info.extend_from_slice(&server_public_key);
let spec = kdf::Spec::Hkdf { algorithm: KdfAlgorithm::HkdfSha384, salt: None, info: &info };
let key = kdf::derive(&admitted, &shared_secret, &spec, 32)?;
let key_bytes: &[u8] = key.as_bytes();
```

- **Two KDFs.** `kdf::Spec::Hkdf` is RFC 5869 HKDF, extract and expand in one call; the pseudorandom key is never returned. `kdf::Spec::OneStep { algorithm, fixed_info }` is the one-step KDF of SP 800-56C Rev. 2 §4.1 with a hash, `H(counter ‖ secret ‖ fixed_info)`, which is RFC 7518's Concat KDF. `kdf::Spec::Dhkem` is RFC 9180's DHKEM and works only in `ecdh`'s `agree` (§16); `kdf::derive` refuses it. There is no separate extract or expand.
- **The specification.** `kdf::Spec` carries the KDF and every input but the secret. It is `#[non_exhaustive]`: a later KDF is a new variant, so a `match` on it needs a `_` arm. An algorithm that does not match its variant, such as a one-step `KdfAlgorithm` in `Spec::Hkdf`, is refused with `CryptoError::KdfSpecMismatch` before anything else.
- **What belongs in `info` and `fixed_info`.** What the key is for and who it is between: a purpose label, the parties' identifiers, and the public keys each contributed (SP 800-56A Rev. 3 §5.8.2). The one-step KDF hashes `fixed_info` as given, so encode it as your protocol says (RFC 7518 §4.6.2 for JOSE). Every profile but `unrestricted` refuses an empty one with `CryptoError::KdfInfoEmpty`, because the module does not mark such a call approved.
- **Salt.** HKDF only. Pass `None` unless the protocol defines a salt; `None` and an empty salt both mean RFC 5869's default, HashLen zero bytes. `kcmvp` refuses any other salt shorter than the hash's output with `CryptoError::KdfSaltLength`. The standards allow a secret salt, but `info` and `fixed_info` are copied without wiping, and on 3.x the salt is too; the rule holds on both backends, so pass none of them a secret (§11).
- **Lengths.** HKDF: 1 to 255 × HashLen bytes of output. One-step: 1 to 2^30 bytes. `CryptoError::KdfOutputLength` otherwise; any non-empty secret (`CryptoError::KdfSecretEmpty` for an empty one).
- **The derived key** is zeroized on drop, and its `Debug` prints only its length.
- **Refusals** come in order: specification, admission, `info`, output length, secret.
- **Which profiles admit the one-step KDF.** `unrestricted`, `preferred`, `fips1403`, `fips1402` and `kcmvp`; `cnsa1`, `cnsa2` and `bsi` refuse it ([`profiles.md`](profiles.md) §11).
- **`assert_admitted_approved(&admitted, &[Family::Kdf])` refuses `unrestricted`** with `CryptoError::KdfInfoMayBeEmpty`, on both module lines: `unrestricted` admits an empty `info`, which the module does not approve. It promises no approval; it also admits entries no module approves (X25519, ChaCha20-Poly1305), so `assert_module_approves` could never pass it either. `derive` under `unrestricted` still derives with an empty `info`. Use another profile where approval matters, and not `kcmvp`, which the assertion refuses with `NoKcmvpValidation` (§8).

## 15. Migrating from 0.9

0.10.0 is the last release that breaks the API on purpose ([decision 0012](decisions/0012-api-coherence-and-non-exhaustive.md)). Coming from 0.9.0:

- **A `match` on the crate's enums needs a `_` arm.** The algorithm enums, `Algorithm`, `Profile`, `GoverningText`, the peer-certificate types (`PeerCertificateRuleId`, `RsaSizeRule`, `PeerCurve`, `PeerKey`, `CertificateSignature`, `PeerCertificateViolation`) and `csr::KeyUsage` and `csr::ExtendedKeyUsage` are `#[non_exhaustive]`. Refuse in the `_` arm; do not map it to a default algorithm or accept the certificate. A pattern on `CryptoError::EmptyProfile` needs `..`.
- **`ALL` is a slice.** Every `ALL` (each algorithm enum's, and `Profile::ALL`) is a `&'static [T]`. Iterate it with `for &a in X::ALL`; replace `X::ALL.map(f)` with `X::ALL.iter().copied().map(f).collect::<Vec<_>>()`, and do not depend on its length.
- **Build `Options` from its default.** A struct expression, with or without `..Options::default()`, no longer compiles:

  ```rust
  let mut options = Options::default();
  options.pq_key_exchange_required = true;
  ```

  `tls::Policy` and `csr::CsrParams` likewise: `::default()`, then set the fields. `Resolved` comes only from `resolve`; its fields can be reassigned. `ProfileSpec`, `Selection`, `PeerCertificateRule` and `PeerKeyRule` can be read but not built.
- **Peer verifier identity.** `PeerVerifierIdentity::Owned`'s `handshake_schemes` is a `u64`; widen any `u16` you stored it in.
- **Signature keys take an `Admitted`.** `KeyPair::generate(a)` is `KeyPair::generate(&admitted, a)`, `KeyPair::from_pkcs8(a, der)` is `KeyPair::from_pkcs8_der(&admitted, a, der)`, and `signature::verify(a, pk, msg, sig)` is `signature::verify(&admitted, a, pk, msg, sig)`; each refuses an algorithm the profile does not admit outside TLS (`CryptoError::NotInProfile`, or `CryptoError::Unavailable`), so `cnsa2` refuses ECDSA (§19). `key.pkcs8_der()` is `key.to_pkcs8_der()`, which returns `Result<Zeroizing<Vec<u8>>, CryptoError>`: the module's canonical encoding, not the bytes imported. `key.public_key()` returns `&[u8]`: call `.to_vec()` where you kept the `Vec`.
- **Signature inputs are strict.** `verify` takes the raw public key only and refuses a SubjectPublicKeyInfo, a compressed point and anything of the wrong length with `CryptoError::SignaturePublicKey`; take the key from the SPKI's `subjectPublicKey`. `from_pkcs8_der` refuses trailing bytes, explicit curve parameters, misordered attributes, an attribute whose OBJECT IDENTIFIER is malformed, a version that does not match its fields and anything else its RFCs do not define with `CryptoError::SignaturePrivateKey`, where 0.9.0 returned `CryptoError::PrivateKey`. A wrong-size or wrong-exponent RSA public key is `SignaturePublicKey`, where it was `CryptoError::Verify`.
- **TLS private keys are strict.** `tls::load_private_key`, `Resolved::certified_key` and the builders take a key only in the structure its form names (§6, "Private keys"), and refuse a key followed by other bytes, two concatenated keys, misordered attributes, an attribute whose OBJECT IDENTIFIER is malformed, a version that does not match its fields, an undefined trailing field, explicit EC parameters, an EC private key shorter or longer than its curve's length and a compressed EC public key carried in the key (a hybrid one too, on 4.x), where 0.9.0 loaded them. Re-key an RSA key that is not 2048, 3072 or 4096 bits with exponent 65537. Pass a PKCS#8 key as `PrivateKeyDer::Pkcs8`, not `Sec1`, and a SEC 1 key with its parameters. Re-encode an EC key with a compressed or hybrid point with `openssl ec -in key.pem -conv_form uncompressed -out key-fixed.pem`, which writes a SEC 1 key (`BEGIN EC PRIVATE KEY`) whatever form it read; for a PKCS#8 key, follow it with `openssl pkcs8 -topk8 -nocrypt -in key-fixed.pem -out key8.pem`. `openssl pkey` and `openssl pkcs8 -topk8` alone keep the point as it is. `openssl pkey`, `openssl pkcs8 -topk8 -nocrypt` or `openssl ec` (OpenSSL 3.5.8) re-encode a private scalar of the wrong length at the curve's length. Keys that `openssl genpkey`, `openssl genrsa -traditional` and `openssl ecparam -genkey` write by default, rcgen's and `KeyPair::to_pkcs8_der`'s load unchanged.
- **`CryptoError::PrivateKey` is removed.** Delete a `match` arm that names it: each key import refuses with its own error (`SignaturePrivateKey`, `KeyAgreementPrivateKey`, `SealPrivateKey`), and `tls::load_private_key` with `CryptoError::Tls(TlsError::PrivateKey)`.
- **`SignatureAlgorithm::tls_scheme()` returns an `Option`**, `None` for the new RSA-PSS variants, which no profile's TLS key list holds.
- **Certificate requests take a `tls::CertificateKey`.** `let (key, pem) = csr::generate_csr(alg, &params)?;` becomes `let key = tls::CertificateKey::generate(&resolve(profile, options)?, alg)?;` and `let pem = csr::generate_csr(&key, &params)?;`. `generate` refuses an algorithm the profile's TLS key list does not hold (`CryptoError::KeyNotInProfile`), then one the module line lacks (`CryptoError::Unavailable`). The key has no `sign`; to sign outside TLS, as the key `generate_csr` returned did, generate a `signature::KeyPair` under an `Admitted` whose signatures admit the algorithm (§19). `key.pkcs8_der()` is `key.to_pkcs8_der()?`, a `Zeroizing<Vec<u8>>`. Import a stored key with `tls::CertificateKey::from_pkcs8_der(&resolved, alg, &der)` (§6, "TLS certificate keys").
- **`Resolved::certified_key` takes a `tls::CertificateKey`.** Pass the key the certificate was requested for; a `signature::KeyPair` no longer compiles there. A 0.9.0 caller that self-signed a certificate through rcgen with `generate_csr`'s key and passed it to `certified_key` signs it with a `signature::KeyPair` under an `Admitted` whose signatures admit the algorithm, then imports its `to_pkcs8_der()` with `tls::CertificateKey::from_pkcs8_der(&resolved, alg, &der)`. Under a profile whose signatures exclude the TLS key, only a profile whose signatures admit the algorithm makes that `KeyPair` (§19). A certificate issued by a CA for a `generate_csr` request is the profile-governed route.
- **Hashing takes an `Admitted`.** `digest::digest(h, data)` is `digest::digest(&admitted, h, data)` and `digest::Hasher::new(h)` is `digest::Hasher::new(&admitted, h)`; both return a `Result` and refuse a hash the profile does not admit (`CryptoError::NotInProfile`, or `CryptoError::Unavailable` for one the module line lacks; so `cnsa2` refuses SHA-256), then one the backend does not implement (`CryptoError::Unavailable`). `digest::sha256(data)` is removed: call `digest::digest(&admitted, HashAlgorithm::Sha256, data)` and convert the `Vec<u8>` to the fixed length you need. `digest::sha256_hex` is removed: format the digest yourself (§18).
- **Parse errors.** `ParseAlgorithmError` and `ParseProfileError` are `#[non_exhaustive]` tuple structs: read the message with `.0`, and do not construct or destructure one.
- **New variants and fields.** `Algorithm` has `Mac`, `Kdf`, `KeyAgreement` and `Aead`; `HashAlgorithm` has `Sha3_256`, `Sha3_384` and `Sha3_512`; `SignatureAlgorithm` has `Rsa2048Sha384Pss`, `Rsa3072Sha384Pss` and `Rsa4096Sha384Pss`; `ProfileSpec` has `macs`, `kdfs`, `key_agreements`, `aeads`, `hashes` and `signatures`; `Options` has `cnsa1_unclassified_nss`; `CryptoError` and `Family` have new variants.
- **`ParseAlgorithmError`** displays as "unknown algorithm name …", since `KeyAgreementAlgorithm` parses with it too.
- **Sealed boxes.** `sealbox::seal` and `sealbox::open` refuse an empty `domain` with `CryptoError::SealDomainEmpty`; a blob sealed under an empty domain by 0.9.0 no longer opens.
- **Sealed boxes take an `Admitted`.** `sealbox::seal(&admitted, recipient, ..)`, `sealbox::open(&admitted, key, ..)`, `sealbox::PrivateKey::generate(&admitted)` and `sealbox::PrivateKey::from_pkcs8_der(&admitted, der)` refuse unless the profile admits ECDH on P-384, HKDF-SHA384 and AES-256-GCM, so `bsi` and `cnsa2` refuse the sealed box. `PrivateKey::to_pkcs8_der()` is unchanged; `PrivateKey::public_key()` is now the raw public key, the uncompressed point, and the `PublicKey` to seal to is `PrivateKey::recipient()`. The wire format is unchanged: a blob sealed by 0.9.0 opens.
- **AEAD keys take an `Admitted`.** `aead::Aes256GcmKey::new(&key)` is `aead::Key::new(&admitted, AeadAlgorithm::Aes256Gcm, &key)`, which refuses under a profile that does not admit AES-256-GCM, and takes a slice whose length it checks (`CryptoError::AeadKeyLength`); `aead::KEY_LEN` is `AeadAlgorithm::key_len()`. `Debug` output is now `Key { algorithm: Aes256Gcm }`, not `Aes256GcmKey(<redacted>)`. `seal_in_place` and `open_in_place` keep their shapes. A key refuses its 2^32 + 1th seal with `CryptoError::AeadLimit`, and a plaintext over the algorithm's maximum with `CryptoError::AeadPlaintextLength` (§17).

## 16. ECDH key agreement

One-pass Diffie-Hellman (SP 800-56A Rev. 3 §6.2.2.2) in both roles. The sender generates a key for one agreement and sends its public key; the recipient holds a static key from its PKI or HSM tooling. Each side's `agree` completes into `kdf` in the same call, so the shared secret never leaves the crate.

```rust
use crypto_profile_awslc4::{Family, KdfAlgorithm, KeyAgreementAlgorithm, Options, Profile, admit, assert_admitted_approved, ecdh, kdf};

let admitted = admit(Profile::Fips1403, Options::default());
// This refuses on every module (profiles.md §12): each policy approves ECDH only inside TLS, so
// every ECDH cell is NotApproved. Where approval is required, stop here; otherwise log and go on.
if let Err(e) = assert_admitted_approved(&admitted, &[Family::KeyAgreement, Family::Kdf]) {
    if approval_required {
        return Err(e.into());
    }
    eprintln!("ECDH under {} is not module-approved: {e}", admitted.profile());
}

// The sender: an ephemeral key, used once.
let ephemeral = ecdh::EphemeralKey::generate(&admitted, KeyAgreementAlgorithm::EcdhP384)?;
let ephemeral_public = ephemeral.public_key().to_vec();
let mut info = b"example-app v1 key wrap".to_vec();
info.extend_from_slice(&ephemeral_public);
info.extend_from_slice(&recipient_public_key);
let spec = kdf::Spec::Hkdf { algorithm: KdfAlgorithm::HkdfSha384, salt: None, info: &info };
let wrapping_key = ephemeral.agree(&recipient_public_key, &spec, 32)?;
// send ephemeral_public with what wrapping_key protects

// The recipient: a static key, imported.
let recipient = ecdh::StaticKey::from_pkcs8_der(&admitted, KeyAgreementAlgorithm::EcdhP384, &recipient_pkcs8)?;
let same_key = recipient.agree(&ephemeral_public, &spec, 32)?;
```

HPKE's DHKEM (RFC 9180 §4.1) is `kdf::Spec::Dhkem`. Its HKDF must be the one RFC 9180 §7.1 Table 2 pairs with the curve (P-256 and X25519 with HKDF-SHA256, P-384 with HKDF-SHA384, P-521 with HKDF-SHA512) and its length `Nsecret`, the hash's length; the crate builds `kem_context` from the two public keys:

```rust
let spec = kdf::Spec::Dhkem { algorithm: KdfAlgorithm::HkdfSha384 };
let sender = ecdh::EphemeralKey::generate(&admitted, KeyAgreementAlgorithm::EcdhP384)?;
let enc = sender.public_key().to_vec();
let shared_secret = sender.agree(&recipient_public_key, &spec, 48)?; // Encap; send enc
let same = recipient.agree(&enc, &spec, 48)?; // Decap
```

Any other pairing is refused with `CryptoError::KdfSpecMismatch`, and another length with `CryptoError::KdfOutputLength`. The HPKE key schedule is the caller's, from `shared_secret` through `kdf::derive` with its own labelled inputs. Its AEAD seal cannot use `aead`: HPKE's nonces come from its key schedule (RFC 9180 §5.2), and `aead` seals only under nonces the module chooses (§17). `aead` can open what an HPKE sender sealed.

JOSE `ECDH-ES` (RFC 7518 §4.6) is the same shape with `kdf::Spec::OneStep`, `fixed_info` being the encoded AlgorithmID, PartyUInfo, PartyVInfo and SuppPubInfo, and an `algorithm` whose hash is SHA-256.

- **Public keys.** A NIST-curve public key is an uncompressed SEC 1 point (65, 97 or 133 bytes), an X25519 key 32 bytes. A compressed or hybrid point, or a SubjectPublicKeyInfo, is refused with `CryptoError::KeyAgreementPeerKey` before the module sees it; the module then validates the key and refuses one off the curve the same way. An X25519 agreement whose shared secret is all zeros is refused too.
- **Ephemeral keys** are generated in the module and never exported. `agree` takes the key by value, so a second agreement with it does not compile.
- **Static keys** are imported: `ecdh` neither generates nor exports one (`sealbox::PrivateKey` keeps its own P-384 generation and export for the sealed box). `StaticKey::from_pkcs8_der` takes a NIST-curve key as a DER RFC 5958 §2 `PrivateKeyInfo` of version v1 or an RFC 5915 §3 `ECPrivateKey` with its parameters, checked field by field against those RFCs (decision 0011), and `StaticKey::from_scalar` a raw private key of exactly 32, 48 or 66 bytes (big-endian), or the 32-byte RFC 7748 key for X25519. A zero scalar, or one not below the curve order, is refused with `CryptoError::KeyAgreementPrivateKey`. The module cleanses the key when it drops.
- **Refusals.** A key refuses a curve the profile does not admit when it is built. `agree` refuses, in this order: a mismatched `kdf::Spec` or a DHKEM pairing outside RFC 9180 Table 2, a KDF the profile does not admit, an empty `info` or `fixed_info`, under `kcmvp` a non-empty HKDF salt shorter than the hash's output, an output length outside the KDF's bounds, a peer key in the wrong form, and a peer key the module refuses. The KDF is admitted under the profile the key was built under.
- **Which profiles admit which curves.** [`profiles.md`](profiles.md) §12: `cnsa1` admits P-384 only, `kcmvp` P-256 only, with DHKEM(P-256, HKDF-SHA256) as its one DHKEM pairing, `bsi` and `cnsa2` none, and only `unrestricted` admits X25519.
- **What the protocol must do.** `ecdh` does not authenticate the public keys, check that a static key's owner holds its private key, keep a static key to one purpose, or confirm the agreed key (SP 800-56A Rev. 3 §5.6.3.2, §5.9). Authenticate the recipient's public key before you send to it.
- **The test hook.** `test_support::ecdh_shared_secret` returns the raw shared secret for the conformance suite. It exists only in test builds and under the `test-support` feature: enabling `test-support` outside test builds exposes the raw shared secret, so a production dependency graph must not enable it.
- **What it cannot produce.** CMS ECDH (RFC 5753) needs the ANSI X9.63 KDF, which AWS-LC lacks.

## 17. AEAD under a profile

```rust
use crypto_profile_awslc4::{AeadAlgorithm, Family, Options, Profile, admit, aead, assert_admitted_approved};

let admitted = admit(Profile::Fips1403, Options::default());
assert_admitted_approved(&admitted, &[Family::Aead])?; // passes on both lines; see profiles.md §13
let key = aead::Key::new(&admitted, AeadAlgorithm::Aes256Gcm, &key_bytes)?;
let mut buf = plaintext.to_vec();
let (nonce, tag) = key.seal_in_place(aad, &mut buf)?;
buf.extend_from_slice(&tag);
// store nonce beside buf; later:
let opened = key.open_in_place(&nonce, aad, &mut buf)?;
```

- **Algorithms.** AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 (RFC 5116; SP 800-38D; RFC 8439). Which profiles admit which: [`profiles.md`](profiles.md) §13. Only `unrestricted` admits ChaCha20-Poly1305. `kcmvp` admits AES-256-GCM and AES-128-GCM; how this construction compares with the GVI's IV rules is [`profiles.md`](profiles.md) §4, item 45.
- **Refusals.** `Key::new` refuses, in order, an AEAD the profile does not admit (`CryptoError::NotInProfile`, or `CryptoError::Unavailable`), a key that is not `algorithm.key_len()` bytes (`CryptoError::AeadKeyLength`), and a key the module refuses (`CryptoError::AeadKey`). `seal_in_place` refuses a plaintext over `algorithm.max_plaintext_len()` (`CryptoError::AeadPlaintextLength`), then a seal past the limit (`CryptoError::AeadLimit`). `open_in_place` refuses anything that does not authenticate, and a buffer shorter than the tag, with `CryptoError::AeadOpen`.
- **Nonces.** The seal chooses the nonce and returns it; store it beside the ciphertext. AES-GCM's is drawn inside the module's seal (FIPS 140-3 IG C.H Scenario 2), ChaCha20-Poly1305's from the module's DRBG. There is no way to seal under a nonce of your own, because such a seal is off the approved path on both module lines (SP 800-38D §9.1); opening takes any stored nonce.
- **The seal limit.** A key seals at most 2^32 times (SP 800-38D §8.3), then refuses with `CryptoError::AeadLimit`: make a new key. A seal that passes the length and limit checks counts even if the module then fails it; a refused seal (`AeadPlaintextLength`, `AeadLimit`) does not count, and opening never counts. The count is per `Key` object and is not shared: `Key` is not `Clone`, but the same key bytes loaded twice, in one process or two, get two counts, so keep a key's bytes in one `Key`.
- **Tags** are always 16 bytes. A CMS message sealed with RFC 5084's default 12-octet tag cannot be opened.
- **The sealed boxes** use AES-256-GCM through `aead::Key`, so a profile must admit AES-256-GCM too, for `sealbox` and for `sealbox::mlkem`.
- **Formats `aead` cannot seal.** HPKE and MLS nonces come from their key schedules, and `aead` takes no caller nonce for a seal ([`profiles.md`](profiles.md) §4, item 20).
- **`Debug`** prints the algorithm only.

## 18. Hashing under a profile

```rust
use crypto_profile_awslc4::{Family, HashAlgorithm, Options, Profile, admit, assert_admitted_approved, digest};

let admitted = admit(Profile::Cnsa2, Options::default());
assert_admitted_approved(&admitted, &[Family::Hash])?; // passes on both lines; see profiles.md §14
let hash = admitted.hashes()[0]; // the profile's first choice, SHA-384 under cnsa2
let one_shot = digest::digest(&admitted, hash, message)?;
let mut hasher = digest::Hasher::new(&admitted, HashAlgorithm::Sha384)?;
hasher.update(part_one);
hasher.update(part_two);
let streamed = hasher.finish();
```

- **Algorithms.** SHA-256, SHA-384 and SHA-512 (FIPS 180-4), SHA3-256, SHA3-384 and SHA3-512 (FIPS 202). Which profiles admit which: [`profiles.md`](profiles.md) §14. `preferred` and `cnsa2` refuse SHA-3, `cnsa2` refuses SHA-256, and `cnsa1` admits SHA-384 alone, with SHA-256 too under `Options::cnsa1_unclassified_nss`. `kcmvp` admits all six.
- **Refusals.** `digest::digest` and `Hasher::new` refuse a hash the profile does not admit (`CryptoError::NotInProfile`, or `CryptoError::Unavailable` for one the module line lacks), before any hashing. A format fixed at SHA-256, such as a content address, cannot be produced under `cnsa2` ([`profiles.md`](profiles.md) §4, item 10).
- **Full-length digests.** 32, 48 or 64 bytes, `HashAlgorithm::output_len()`. No truncation. A caller that needs a fixed-size array converts: `<[u8; 32]>::try_from(d.as_slice())`. Hexadecimal is the caller's to format.
- **Streaming.** `Hasher::update` takes the message in any number of parts; `finish` gives what `digest` gives for their concatenation. `Hasher` is not `Clone`, so a partial hash cannot be forked, and `Debug` prints the algorithm only.
- **Lengths.** Any message length; the certificates sampled 0-65536 bits and the large-message sizes ([`profiles.md`](profiles.md) §4, item 24). A SHA-256 hasher fed 2^61 bytes or more then gives a non-conforming digest from `finish`, because the module's bit count wraps silently; `update` panics only once the bytes fed to one hasher pass `u64::MAX` ([`profiles.md`](profiles.md) §4, item 28).
- **A hash is not a MAC.** It gives no keyed integrity and derives no key: use `hmac` (§13) or `kdf` (§14).
- **Names.** `HashAlgorithm::as_str()` and `FromStr` use `sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384` and `sha3-512`, matched exactly.

## 19. Signatures under a profile

```rust
use crypto_profile_awslc4::{Family, Options, Profile, SignatureAlgorithm, admit, assert_admitted_approved, signature};

let admitted = admit(Profile::Cnsa2, Options::default());
let _approval = assert_admitted_approved(&admitted, &[Family::Signature]); // Ok on both lines (on 3.x cnsa2 admits no signature); see profiles.md §15
let key = signature::KeyPair::generate(&admitted, SignatureAlgorithm::MlDsa87)?; // 4.x only: 3.x has no ML-DSA, and cnsa2 admits nothing else
let sig = key.sign(message)?;
signature::verify(&admitted, SignatureAlgorithm::MlDsa87, key.public_key(), message, &sig)?;
let der = key.to_pkcs8_der()?; // zeroized on drop
let again = signature::KeyPair::from_pkcs8_der(&admitted, SignatureAlgorithm::MlDsa87, &der)?;
```

- **Admission.** `admit` gives the profile's signatures outside TLS, independently of `resolve` and its TLS key list. `generate`, `from_pkcs8_der`, `verify` and `verify_fixed` refuse an algorithm the profile does not admit with `CryptoError::NotInProfile`, or one the module line lacks with `CryptoError::Unavailable`, before they look at a key. Which profiles admit which: [`profiles.md`](profiles.md) §15. `cnsa2` admits ML-DSA-87 only, so it signs on 4.x only; `bsi` admits RSA-PSS at 3072 and 4096 bits only; `kcmvp` admits ECDSA P-256 with SHA-256 only.
- **RSA-PSS.** `Rsa2048Sha384Pss`, `Rsa3072Sha384Pss` and `Rsa4096Sha384Pss` sign RSASSA-PSS with SHA-384, MGF1 with SHA-384 and a 48-byte salt, and verify only that salt length. The key is an ordinary RSA key; `signature_oid()` is `id-RSASSA-PSS`. They are not TLS key algorithms. Nothing binds a key to one padding: `from_pkcs8_der` takes an RSA key under either variant of its size, and RFC 8017 §6 and RFC 4055 §8 say to keep one key to one scheme, so that is the caller's (#59).
- **Private keys.** `from_pkcs8_der` takes one DER OneAsymmetricKey in the form its RFCs define and refuses anything else with `CryptoError::SignaturePrivateKey`, before the module parses it; a carried public key must be the key's own, and an ML-DSA-87 key that carries both the seed and the expanded key must carry the expanded key its seed expands to, byte for byte (RFC 9881 §8.2). The PKCS#8 structures, field by field: `KeyPair::from_pkcs8_der`'s documentation and [decision 0015](decisions/0015-signatures.md).
- **Public keys.** `verify` and `verify_fixed` take the raw key, `KeyPair::public_key()`'s form, the bytes of a SubjectPublicKeyInfo's `subjectPublicKey`: an uncompressed SEC 1 point, a 32-byte Ed25519 key, a 2,592-byte ML-DSA-87 key or an RFC 8017 `RSAPublicKey`. Anything else is `CryptoError::SignaturePublicKey`; a signature that does not verify is `CryptoError::Verify`.
- **A key is held once.** A `KeyPair` holds the parsed key, so `sign` does not parse it again. `to_pkcs8_der()` encodes it on each call: ECDSA, RSA and ML-DSA-87 (the seed) as version v1, Ed25519 as version v2 with its public key. Attributes an import carried are dropped. `KeyPair` is not `Clone`, and its `Debug` prints the algorithm only.
- **Signatures.** `sign` and `verify` use DER `Ecdsa-Sig-Value` for ECDSA. The nonce is AWS-LC's hedged random one. ML-DSA-87 signs pure ML-DSA, hedged, with the empty context.
- **ECDSA for JOSE.** `KeyPair::sign_fixed` and `signature::verify_fixed` use the fixed-width form of RFC 7518 §3.4, R then S: `EcdsaP256Sha256` is `ES256` (64 bytes), `EcdsaP384Sha384` is `ES384` (96) and `EcdsaP521Sha512` is `ES512` (132). Any other algorithm is `CryptoError::SignatureFixedWidth`. Admission is `verify`'s: `cnsa1` admits `ES384` only, `kcmvp` `ES256` only, and `cnsa2` and `bsi` admit none of them. Choose `ES384` for new work; `ES256` is there for peers that need it.

  ```rust
  let admitted = admit(Profile::Cnsa1, Options::default());
  let key = signature::KeyPair::generate(&admitted, SignatureAlgorithm::EcdsaP384Sha384)?;
  let sig = key.sign_fixed(signing_input)?; // 96 bytes; base64url-encode it as the JWS Signature
  signature::verify_fixed(&admitted, SignatureAlgorithm::EcdsaP384Sha384, key.public_key(), signing_input, &sig)?;
  ```

  Take the algorithm from your configuration, never from the token's `alg` header (RFC 8725 §3.1). The header, base64url and JWK are the caller's, and the nonces are not the deterministic ones RFC 8725 §3.2 recommends ([`profiles.md`](profiles.md) section 4, items 33 and 35).
- **Asserting approval.** `assert_admitted_approved(&admitted, &[Family::Signature])` walks the cells of the admitted signatures. It refuses `kcmvp` with `NoKcmvpValidation` on every build (§8), and passes every other profile on 4.x. On 3.x static it refuses every profile that admits Ed25519 (`unrestricted` and `fips1403`), which #5314 does not list as an approved service, and it passes every other profile on 3.x.
- **Names.** `SignatureAlgorithm::as_str()` and `FromStr` use the TLS key names, and `rsa2048-sha384-pss`, `rsa3072-sha384-pss` and `rsa4096-sha384-pss`.

## 20. Key encapsulation

ML-KEM (FIPS 203) under a profile. The shared secret K never leaves the crate: it leaves only through `SharedKey::derive`, into `kdf`, or `SharedKey::into_aead_key`, as an AEAD key, and each exit is admitted per profile.

```rust
use crypto_profile_awslc4::{Family, KdfAlgorithm, KemAlgorithm, Options, Profile, admit, assert_admitted_approved, kdf, kem};

let admitted = admit(Profile::Cnsa2, Options::default());
// Passes on 4.x for cnsa2, fips1403 and preferred; unrestricted is refused (KdfInfoMayBeEmpty).
// On 3.x KemDerive is Unverified, so this refuses there; where approval is
// required, stop; otherwise log and go on (profiles.md §16).
assert_admitted_approved(&admitted, &[Family::Kem, Family::KemDerive, Family::Kdf])?;

// The recipient: a static key; publish its encapsulation key and store the decapsulation key.
let recipient = kem::DecapsulationKey::generate(&admitted, KemAlgorithm::MlKem1024)?;
let ek = recipient.encapsulation_key().as_bytes().to_vec();
let stored = recipient.to_bytes(); // zeroized on drop

// The sender: encapsulate to the peer's key and derive a wrapping key.
let peer = kem::EncapsulationKey::from_bytes(&admitted, KemAlgorithm::MlKem1024, &ek)?;
let (ciphertext, shared) = peer.encapsulate(&admitted)?;
let mut info = b"example-app v1 key wrap".to_vec();
info.extend_from_slice(&ciphertext);
info.extend_from_slice(&ek);
let spec = kdf::Spec::Hkdf { algorithm: KdfAlgorithm::HkdfSha384, salt: None, info: &info };
let wrapping_key = shared.derive(&admitted, &spec, 32)?;
// send ciphertext with what wrapping_key protects

// The recipient decapsulates and derives the same key.
let again = kem::DecapsulationKey::from_bytes(&admitted, KemAlgorithm::MlKem1024, &stored)?;
let same_key = again.decapsulate(&admitted, &ciphertext)?.derive(&admitted, &spec, 32)?;
```

- **Admission.** `admit` gives `kems()` and `kem_direct()`, in preference order. Every operation refuses a parameter set the profile does not admit with `CryptoError::NotInProfile`, or one the module line lacks with `CryptoError::Unavailable`. Which profiles admit which: [`profiles.md`](profiles.md) §16. `cnsa2` admits ML-KEM-1024 and no direct exit, `preferred` 1024 and 768, `unrestricted` and `fips1403` all three, and `cnsa1`, `bsi`, `fips1402` and `kcmvp` none.
- **Refusals.** In this order: a key or `SharedKey` used through another profile or options than it was made under (`CryptoError::KemBindingMismatch`); the profile; a wrong length (`CryptoError::KemEncapsulationKey`, `KemDecapsulationKey`, `KemCiphertext`); then the key checks. A module-internal failure is `CryptoError::Primitive`.
- **The binding.** Keys and shared keys are bound to the `Admitted` they were made under, options included. Make the `Admitted` once and pass it to every call.
- **Public keys.** `EncapsulationKey::from_bytes` takes the FIPS 203 encapsulation key of exactly 800, 1184 or 1568 bytes and refuses one with a coefficient of 3329 or more (§7.2). A ciphertext is 768, 1088 or 1568 bytes. K is 32 bytes (`KemAlgorithm::SHARED_KEY_LEN`).
- **Static keys.** `DecapsulationKey::from_bytes` takes the expanded FIPS 203 form of exactly 1632, 2400 or 3168 bytes, not a 64-byte seed, and refuses one whose `H(ek)` does not match its embedded key, or whose embedded key fails the §7.2 check, as `CryptoError::KemDecapsulationKey`. The crate runs these checks itself, because neither module line refuses such a key at import ([decision 0021](decisions/0021-ml-kem.md)). `to_bytes` returns the expanded form in `Zeroizing`. `DecapsulationKey` is not `Clone`, and its `Debug` prints the algorithm only.
- **Ephemeral keys.** `EphemeralDecapsulationKey` has no serialization, and `decapsulate` takes it by value, so a second key establishment with it does not compile. Use it where one key pair serves one exchange.
- **Decapsulation.** Only the ciphertext length is checked. A tampered ciphertext of the right length decapsulates to the implicit-rejection secret, so the derived key differs and no error tells the two apart. Authenticate what the derived key protects.
- **`derive`.** `kdf::Spec::Hkdf` or `Spec::OneStep`; `Spec::Dhkem` is refused. Every `kdf` refusal applies: the KDF must be admitted, `info` must be non-empty except under `unrestricted`, and the output length must be in range. Bind the context into `info`: the domain, the ciphertext and the encapsulation key.
- **`into_aead_key`.** For a profile that admits the direct exit and the AEAD. AES-256-GCM and ChaCha20-Poly1305 take K whole, AES-128-GCM its first 16 bytes. `cnsa2` refuses it.
- **No byte accessor.** `SharedKey` has none, and its `Debug` prints the algorithm only. The test hook `test_support::kem_shared_secret` returns K for the conformance suite and exists only in test builds and under the `test-support` feature: enabling `test-support` outside test builds exposes it, so a production dependency graph must not enable it.
- **Asserting approval.** Name the exits you use. `&[Family::Kem]` passes every profile but `kcmvp` on all four builds, and `kcmvp` is refused with `NoKcmvpValidation` (§8). `&[Family::Kem, Family::KemDerive, Family::Kdf]` passes on 4.x for `cnsa2`, `fips1403` and `preferred`, refuses on 3.x for `KemDerive`, and refuses `unrestricted` on both with `CryptoError::KdfInfoMayBeEmpty`. A caller of `into_aead_key` names `Family::KemDirect` and `Family::Aead`. `Family::KemDirect` is refused on every build wherever the profile admits a direct parameter set.
- **What the protocol must do.** The crate does not give assurance that a peer's static encapsulation key's owner holds its decapsulation key (RM3, [`profiles.md`](profiles.md) §4, item 37), confirm the key (SP 800-227 §4.4) or check proof of possession (§4.5). It offers no hybrid, and no KBKDF.

### The ML-KEM sealed box

`sealbox::mlkem::seal` and `sealbox::mlkem::open` seal a message to an ML-KEM-1024 encapsulation key: ML-KEM-1024, then HKDF-SHA384, then AES-256-GCM, fixed. It is wire version 2, beside the version-1 P-384 box (`sealbox::seal`), which is unchanged; a blob of either version opens only through its own box, and the other refuses it with `CryptoError::SealVersion`.

```rust
use crypto_profile_awslc4::{KemAlgorithm, Options, Profile, admit, kem, sealbox};

let admitted = admit(Profile::Cnsa2, Options::default());
let recipient = kem::DecapsulationKey::generate(&admitted, KemAlgorithm::MlKem1024)?;
let blob = sealbox::mlkem::seal(&admitted, recipient.encapsulation_key(), b"example-app v1", b"header", b"secret")?;
let plaintext = sealbox::mlkem::open(&admitted, &recipient, b"example-app v1", b"header", blob.as_bytes())?;
```

- **Wire.** `[0x02] ‖ KEM ciphertext (1568) ‖ nonce (12) ‖ ciphertext (at least 1) ‖ tag (16)`: a 1581-byte header and at least 1598 bytes. A fresh random nonce per seal.
- **Key schedule.** HKDF-SHA384 with the `domain` as salt, and as `info` the domain, the suite label `" ml-kem-1024 hkdf-sha384 aes-256-gcm"`, the KEM ciphertext and the recipient's encapsulation key; the output is the 32-byte AES-256-GCM key. `aad` is authenticated, and may be empty.
- **Admission.** The profile must admit ML-KEM-1024, HKDF-SHA384 and AES-256-GCM: `cnsa2`, `fips1403`, `preferred` and `unrestricted` do; `cnsa1`, `bsi`, `fips1402` and `kcmvp` admit no ML-KEM and refuse the box with `CryptoError::NotInProfile` ([`profiles.md`](profiles.md) §12 and §16).
- **Refusals.** In this order, for `seal` and `open`: outside FIPS mode (`CryptoError::NotFips`); the profile (`NotInProfile`, ML-KEM-1024 first, then HKDF-SHA384, then AES-256-GCM); a recipient key of another parameter set (`CryptoError::SealKemAlgorithm`); an empty `domain` (`SealDomainEmpty`); then `seal` refuses an empty plaintext (`SealPlaintext`) and `open` parses the blob (`SealBlob` for an empty blob, then `SealVersion` for a first byte other than 2, then `SealBlob` for a blob shorter than 1598 bytes). The `kem` binding follows: a key made under another profile or options is refused with `CryptoError::KemBindingMismatch` by encapsulation or decapsulation, so after the box's own checks, and on `open` after parsing. Any other failure of `open`, a tampered KEM ciphertext included (decapsulation yields the implicit-rejection secret, so the tag fails), is `CryptoError::SealOpen`.
- **Approval.** Name `&[Family::Kem, Family::KemDerive, Family::Kdf, Family::Aead]` to `assert_admitted_approved`. On 4.x it passes for `cnsa2`, `fips1403` and `preferred`; on 3.x it is refused for `KemDerive`'s `Unverified` cells. `unrestricted` is refused on both, with `CryptoError::KdfInfoMayBeEmpty` once `Family::Kdf` is named (and `Family::Aead` alone is refused for its `NotApproved` ChaCha20-Poly1305).
- **RM3.** The box does not give assurance that the owner of the recipient key holds its decapsulation key, and does not authenticate the sender (RM3, [`profiles.md`](profiles.md) §4, item 37). That is the integrator's.

## 21. Key transport

RSA-OAEP (RFC 8017 §7.1; SP 800-56B Rev. 2, KTS-OAEP) under a profile ([decision 0022](decisions/0022-rsa-oaep.md)): a sender wraps a key to an RSA public key, and the holder of the private key unwraps it. Every capability cell is `NotApproved`, so the crate claims no approval.

```rust
use crypto_profile_awslc4::{KeyTransportAlgorithm, Options, Profile, admit, key_transport};

let admitted = admit(Profile::Cnsa1, Options::default());
let alg = KeyTransportAlgorithm::RsaOaep3072Sha384;

// The recipient holds a PKCS#8 RSA-3072 private key, and publishes its SubjectPublicKeyInfo.
let private = key_transport::PrivateKey::from_pkcs8_der(&admitted, alg, &pkcs8)?;
let public = key_transport::PublicKey::from_spki_der(&admitted, alg, &spki)?;

// The sender wraps a key it chose.
let wrapped = key_transport::encrypt(&admitted, &public, &content_key)?;

// The recipient unwraps it; the bytes are zeroized on drop.
let unwrapped = key_transport::decrypt(&admitted, &private, &wrapped)?;
```

- **Variants.** `KeyTransportAlgorithm` has twelve: `RsaOaep{2048,3072,4096}Sha{1,256,384,512}`, config names `rsa-oaep-2048-sha1` to `rsa-oaep-4096-sha512`. The hash is both the OAEP hash and MGF1's; the label is empty. `modulus_bits()`, `hash()`, `ciphertext_len()` and `max_plaintext_len()` give a variant's sizes.
- **Admission.** `admit` gives `key_transports()`, in preference order. `cnsa2` admits none, `cnsa1` 4096 and 3072 with SHA-384 (and 2048 with `Options::cnsa1_unclassified_nss`), `bsi` and `preferred` 4096 and 3072 with SHA-2, `kcmvp` 3072 and 2048 with SHA-256, and `unrestricted`, `fips1403` and `fips1402` all twelve. Which text admits which: [`profiles.md`](profiles.md) §17.
- **SHA-1 is for interoperability.** The four SHA-1 variants exist for peers such as OpenTDF's key-access service (`opentdf/platform`, `lib/ocrypto/asym_encryption.go:273`). SHA-1 is used only inside OAEP padding, is never offered as a hash (`digest`, `hmac` and `kdf` do not take it), and is `NotApproved`. `preferred`, `bsi`, `cnsa1`, `cnsa2` and `kcmvp` refuse it with `CryptoError::NotInProfile`. `fips1403` and `fips1402` admit it on the crate's own reading, since no text names SHA-1 for OAEP, that SP 800-131A r2 Table 8 (pp. 18-19) accepts SHA-1 where collision resistance is not needed ([`profiles.md`](profiles.md) §17).
- **Keys.** `PublicKey::from_spki_der` takes one SubjectPublicKeyInfo with `rsaEncryption` and NULL parameters and nothing after it, so an `id-RSASSA-PSS` key is refused. `PublicKey::from_rsa_public_key` takes a raw `RSAPublicKey`, the form `signature::KeyPair::public_key` returns. `PrivateKey::from_pkcs8_der` takes the RSA PKCS#8 form of `signature::KeyPair::from_pkcs8_der`. A key is loaded for one variant: its modulus must be exactly the variant's size and its exponent 65537, or the load fails with `CryptoError::KeyTransportPublicKey` or `KeyTransportPrivateKey`. A 3072-bit key never loads as a 2048-bit variant. The crate generates no RSA key for key transport.
- **Refusals.** In this order, for the constructors, `encrypt` and `decrypt`: the profile (`CryptoError::NotInProfile`, or `Unavailable`); then, at load, the key checks; then, in `encrypt`, a plaintext longer than `max_plaintext_len()` (`CryptoError::KeyTransportPlaintextLength`; the maximum itself encrypts, and an empty plaintext is accepted); then the module (`CryptoError::Primitive`). Every `decrypt` failure after admission, a wrong key, an altered ciphertext and a ciphertext of the wrong length included, is the single `CryptoError::KeyTransportDecrypt`. Do not tell a peer more than that decryption failed.
- **Keys are not bound to a profile.** A key carries its variant, and each call admits it against the `Admitted` it is given, as `signature` does. Make the `Admitted` once and pass it to every call.
- **Debug and secrets.** `Debug` on a key prints the variant only. `decrypt` returns `Zeroizing<Vec<u8>>`.
- **One key, one use.** An RSA key for OAEP and one for signatures are both `rsaEncryption`, so the crate cannot keep a key to one of them; ISM-0477 (p. 10) and RFC 8017 §6 ask for separate pairs ([`profiles.md`](profiles.md) §4, item 36).
- **Asserting approval.** `assert_admitted_approved(&admitted, &[Family::KeyTransport])` refuses every profile that admits a variant, with `CryptoError::NotApproved`, because every cell is `NotApproved`, and `kcmvp` first with `CryptoError::NoKcmvpValidation` (§8); it passes `cnsa2`, which admits none, and that is not a refusal.
- **What the protocol must do.** Authenticate the sender, and obtain assurance that the recipient's public key is valid and owned (SP 800-56B Rev. 2 §9.2.1 item 6, p. 90). The crate does neither. It offers no PKCS#1 v1.5 key transport, no OAEP label, and no SHA-3 OAEP (#140).
