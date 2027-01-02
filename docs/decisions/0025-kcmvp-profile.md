# 0025: A `kcmvp` profile, and module approval that always refuses it

Date: 2027-01-02. Status: accepted. Amends [decision 0012](0012-api-coherence-and-non-exhaustive.md).

## Context

Projects that must meet Korean requirements use cryptographic modules validated under KCMVP, the Korea Cryptographic Module Validation Program. Korean developers bring two goals: interoperability with Korean peers, and projects that must show compliance. They have different bars. Interoperability needs an algorithm set. Compliance needs a KCMVP-validated module under the crate, and no profile can supply one. This decision is the first of two steps: an algorithm set on the existing AWS-LC backends. The second, a backend built on a KCMVP-validated module with the Korean algorithms, needs its own decision.

The texts are the KCMVP *Cryptographic Module Implementation Guide* (암호모듈 구현안내서, GVI): Part 1 (December 2025), the implementation guidance, with the GCM IV rules (C.1, pp. 74-75), the AES date and tag length (p. 77), hybrid key establishment and its KDFs (C.5, pp. 79-81) and key derivation (D.2, p. 85); and Part 2 (October 2025), the approved algorithms and their parameters. Page numbers are the printed ones. The 2025 editions were read from a copy the issuer did not publish, and the issuer's board lists earlier editions only, so [sources](../sources.md#south-korea) carries the issuer's link and hash as pending until the issuer's files are in hand; then every entry below is checked against them.

The crate found no evidence that either AWS-LC FIPS module holds a KCMVP validation. Its capability cells record CMVP evidence: each cites a CMVP security policy's table and page.

## Decision

**The profile.** `Profile::Kcmvp`, named `kcmvp` after the programme, as `fips1403` is named after its standard. Its constant, `KCMVP`, cites each family to its page:

| Family | Entries, in preference order | Basis |
|---|---|---|
| TLS versions | 1.3 | The crate's reading, below |
| TLS suites | TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256 | Part 2 p. 3; AES allowed from 1 January 2026, Part 1 p. 77 |
| TLS groups | SecP256r1MLKEM768, secp256r1 | Part 1 C.5 (pp. 79-81); Part 2 p. 6 |
| TLS signature schemes | ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256 | Part 2 p. 5 |
| TLS certificate keys | EcdsaP256Sha256 | Part 2 p. 5 |
| MAC | HMAC-SHA512, -SHA384, -SHA256; a key of at least the hash's output length | Part 2 p. 4; key length, Part 2 pp. 55-56; tags, Part 1 p. 77 |
| KDF | HKDF and the one-step KDF, each with SHA-512, SHA-384, SHA-256; an empty `info` refused, and a non-empty HKDF salt shorter than the hash's output | Part 1 C.5 (pp. 80-81), D.2 (p. 85) |
| Key agreement | ECDH P-256 | Part 2 p. 6 |
| AEAD | AES-256-GCM, AES-128-GCM | Part 2 p. 3 |
| Hash | SHA-512, SHA-384, SHA-256, SHA3-512, SHA3-384, SHA3-256 | Part 2 p. 3 |
| Signatures | ECDSA P-256 with SHA-256 | Part 2 p. 5 |
| KEM, KEM direct | none | Not listed. ML-KEM-768 is admitted only inside the hybrid, as its non-security component |
| Key transport | RSA-OAEP 3072, then 2048, with SHA-256 | Part 2 p. 4 |

Excluded on purpose: P-384, P-521, X25519, Ed25519, ChaCha20-Poly1305, ML-KEM alone, ML-DSA, X25519MLKEM768 and SecP384r1MLKEM1024 (their classical half is not listed), TLS 1.2, RSA PKCS#1 v1.5 and RSA 4096. RSA certificate keys and RSA signatures outside TLS are out because the crate's RSA variants sign with SHA-384, and its RSA TLS keys sign their certificate requests with PKCS#1 v1.5, while RSA-PSS is listed with SHA2-224 and SHA2-256 only. The Korean algorithms (ARIA, SEED, LEA, HIGHT, LSH, KCDSA, EC-KCDSA) are approved but not in AWS-LC.

The lists are the same on both module lines. `pq_key_exchange_required` leaves SecP256r1MLKEM768 alone. `refuse_256_bit_curves` keeps the hybrid group (decision 0023) but removes the only certificate key, so `resolve` refuses with `EmptyProfile` for the key algorithms, and outside TLS it leaves key agreement and signatures empty. `cnsa1_unclassified_nss` has no effect. Neither sealed box is admitted: one needs ECDH on P-384, the other ML-KEM-1024.

**The peer-certificate rule.** `PeerCertificateRuleId::Kcmvp`, for leaf and issuer keys alike: P-256, or RSA of exactly 2048 or 3072 bits with an odd exponent 2^16 < e < 2^256 (Part 2 pp. 102-103 and 114); no Ed25519 and no ML-DSA. Path signatures: ECDSA P-256 with SHA-256, and RSA-PSS with SHA-256 (Part 2 p. 5). So with `peer_certificates_match_profile` on, a chain signed with RSA PKCS#1 v1.5, which most public RSA chains are, is refused.

**HMAC keys and HKDF salts.** Part 2 (pp. 55-56) requires an HMAC key at least as long as the hash's output, so the minimum depends on the MAC: `mac_key_min_bits(profile, algorithm)`. C.5 builds HKDF on approved HMAC, and the salt is the key of extract's HMAC, so the crate holds a caller's salt to the same length. That is its reading: the GVI does not name the salt. The strict form was chosen because relaxing it later breaks no caller. No salt is HashLen zero bytes, which meets the length. D.2 (p. 85) also has the module set or generate that key; where a caller's salt came from is the caller's to answer for, as is where an HMAC key came from (Part 2 p. 56).

**TLS 1.3 only, as the crate's reading** (maintainer, 2027-01-02). Neither part has a TLS rule. TLS 1.3 fits the GVI's key derivation, which takes the input secret as the message (Part 1 D.2): HKDF-Extract takes the (EC)DHE shared secret as the HMAC message, and SecP256r1MLKEM768 puts the ECDH secret first, as Part 1 C.5's example does. TLS 1.2's PRF takes the premaster secret as the HMAC key. D.2 allows that only for a CSP meant for deriving keys, which the crate does not claim for the premaster secret, so TLS 1.2 is left out until a text or a test lab says otherwise.

**The hybrid** (maintainer, 2027-01-02). Part 1 C.5 lets an approved key establishment be combined with a post-quantum one, which counts as a non-security component. It names no post-quantum algorithm; the crate reads it to cover ML-KEM-768. So SecP256r1MLKEM768 is admitted, and no security is claimed for its ML-KEM-768: the claim rests on ECDH P-256. ML-KEM alone, and the hybrids whose classical half is not listed, stay out.

**HKDF and the one-step KDF outside TLS** (maintainer, 2027-01-02). Part 1 C.5 and D.2 allow a derivation built on approved HMAC or hashes with the shared secret as the message, so both are admitted, with an empty `info` refused as under every profile but `unrestricted`.

**Module approval always refuses `kcmvp`.** `requires_kcmvp_validation(profile)` is an exhaustive `match`, true for `kcmvp` only. When it holds, `assert_module_approves` and `assert_admitted_approved` return `CryptoError::NoKcmvpValidation` ("no KCMVP validation is known for the running module") as their first step: before the FIPS-mode check, `PolicyEmpty`, `FamilyNotAdmitted`, `KdfInfoMayBeEmpty` and every cell, and for every family list, the empty one included.

- **Not from the capability table.** A cell records CMVP approval, which says nothing about KCMVP. Walking the cells would let `kcmvp` pass on a module that one day has every TLS cell `Approved`, and `assert_admitted_approved` would pass `kcmvp`'s MAC, KDF, AEAD, hash and signature families today, on both lines.
- **Before the FIPS-mode check.** The crate knows of no KCMVP validation for any module it links. That is a fixed property of the build, so the answer is the same in FIPS mode and out of it, as `fips::self_test` answers `SelfTestUnavailable` before `NotFips` on 3.x.
- **The empty list too.** Decision 0012 makes asserting nothing approve nothing. Under `kcmvp` the profile is what is refused, not a family, so an `Ok(())` for no families would read as an approval the crate has no evidence for.

**What stays CMVP-only.** `fips::approval`, `fips::certificate`, `fips::assert_fips_client_config` and `fips::assert_fips_server_config` take no profile, and a `tls::Policy` carries none, so rustls's `fips()` sees none either. They are unchanged and report CMVP facts only: a client or server configuration built from `kcmvp` passes `assert_fips_*_config` in FIPS mode, and that says nothing about KCMVP.

## Rejected

- **A KCMVP approval in the capability table.** No published source shows one for either module, and a cell cites a CMVP security policy. A KCMVP notion of certificate and status beside the CMVP one belongs with the second step.
- **A profile argument on `fips::*`.** Those calls answer CMVP questions. The two calls that see a profile already refuse `kcmvp`.
- **No TLS at all.** The strict alternative. The maintainer kept TLS 1.3, with its key-derivation use recorded as the crate's reading.
- **Refusing HKDF and the one-step KDF outside TLS.** Part 1 C.5 and D.2 admit them on approved primitives.
- **KCMVP candidate algorithms** (the KpqC and NIST post-quantum candidates). They stay out until they are on the approved list.

## Consequences

- Decision 0012's refusal order is amended in place: `kcmvp` is refused before `NotFips`, and an empty family list is a refusal under `kcmvp`.
- The residuals are in [profiles](../profiles.md), section 4: no KCMVP validation (item 42), the TLS reading (item 43), the hybrid (item 44), the GCM IV rules of Part 1 C.1 set against the crate's construction, with no claim of conformance (item 45), the ECDH cofactor (item 46) and the Korean algorithms (item 47).
- With `peer_certificates_match_profile` on, `kcmvp` refuses most public RSA chains, which are signed with PKCS#1 v1.5.
- `refuse_256_bit_curves` makes `kcmvp` unresolvable in TLS and empties its key agreement and signatures.
- A deployment that must use a KCMVP-validated module cannot meet that obligation with this crate until the second step lands.
