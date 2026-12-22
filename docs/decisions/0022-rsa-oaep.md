# 0022: RSA-OAEP key transport under a profile

Date: 2026-12-22. Status: accepted.

## Context

#35. The classic OpenTDF key-access service wraps a payload key to an RSA public key with RSA-OAEP, at RSA-2048 and, per OpenTDF's source, with SHA-1 (`opentdf/platform`, `lib/ocrypto/asym_encryption.go:273`, `rsa.EncryptOAEP(sha1.New(), …)`). Before this decision the crate had no key transport: RSA existed only as signatures ([decision 0015](0015-signatures.md)) and, in TLS, rustls implements no RSA key establishment ([profiles](../profiles.md), section 4, item 2). Key transport differs from the ML-KEM of [decision 0021](0021-ml-kem.md) in that the sender chooses the transported key; the recipient's `decrypt` returns it.

## Decision

**Maintainer rulings (2026-12-22).**

| # | Question | Ruling |
|---|---|---|
| R1 | Hashes | SHA-1, SHA-256, SHA-384 and SHA-512, each with MGF1 of the same hash, each admitted only where a profile's own text allows. SHA-3 is wanted too, but no backend exposes it (#140). |
| R2 | Honesty about SHA-1 | "As long as we are honest." Everywhere SHA-1 appears, the docs state that it exists for interoperability with OpenTDF's KAS, is used only inside OAEP padding, is never offered as a hash, is `NotApproved` like every RSA-OAEP cell, and name the profiles that refuse it. |
| R3 | `cnsa1` with `Options::cnsa1_unclassified_nss` | Adds RSA-2048 OAEP with SHA-384 under CNSSP 15 (2016) Annex B ¶2b (p. B-2), the reading of decisions 0010, 0014 and 0015. "For now, yes. Later? Maybe not." A current ruling the maintainer may revisit. |
| R4 | Cells | `NotApproved` on all four modules: Table 8 lists RSA encryption with OAEP padding as Non-Approved, Not Allowed (#5596 p. 13, #5595 pp. 17-18, #5314 and #5298 p. 12); the Non-Approved services (#5596 p. 39, #5595 p. 48, #5314 pp. 29-30, #5298 p. 31); §2.7, the module "does not establish SSPs using an approved KTS" (#5596 p. 22, #5595 p. 30, #5314 and #5298 p. 20). |

**The variants.** `KeyTransportAlgorithm` has twelve: 2048, 3072 and 4096 bits, each with SHA-1, SHA-256, SHA-384 and SHA-512, the hash used for OAEP and MGF1, with an empty label. SHA-1 is not a `HashAlgorithm` and is not offered anywhere else. Core gains `Algorithm::KeyTransport`, `Family::KeyTransport`, `ProfileSpec::key_transports`, `AdmittedSelection::key_transports`, `Admitted::{key_transports, admit_key_transport}` and four `CryptoError` variants; the cells total 84.

**Admission per profile.** In preference order, larger modulus first, then the profile's hash preference, SHA-1 last at each modulus. Sources: [profiles](../profiles.md), section 17.
- `unrestricted`, `fips1403`, `fips1402`: 4096, 3072, 2048, each with SHA-512, SHA-384, SHA-256, SHA-1.
- `preferred`: 4096 and 3072 with SHA-384, SHA-512, SHA-256, on ISM-1765 (p. 10) and ISM-1767 (p. 11). 4096 is listed before 3072, as in section 15, although ISM-1765 prefers 3072 bits ("preferably 3072 bits"). The ISM names no padding, so OAEP is admitted on decision 0015's reading. RSA ends after 2030.
- `bsi`: 4096 and 3072 with SHA-512, SHA-384, SHA-256: TR-02102-1 Table 2.2 (p. 30), Table 2.4 (p. 33), "at least 3000 bit", and hashes from Table 4.1 (p. 47) through Remark 2.1 (p. 27). The text names no OAEP hash.
- `cnsa1`: 4096 and 3072 with SHA-384. CNSSP 15 (2016) Annex B ¶1 (p. B-1) sets a 3072-bit minimum under SP 800-56B Rev 1 and admits SHA-384 alone. Rev 1 had no modulus above 3072 (Rev. 2 Appendix E, p. 118, added them), and RFC 9151 §4 names 3072 and 4096; 4096 is admitted on decision 0015's reading that Annex B sets a minimum and no maximum. With the option, 2048 with SHA-384 is added last (R3).
- `cnsa2`: none. CNSSP 15 (December 2024) Annex B ¶1 (p. B-1) lists ML-KEM-1024 as the only key establishment.

**SHA-1 under `fips1403` and `fips1402`.** SP 800-56B Rev. 2 requires "an approved hash function" for OAEP and its mask-generation function (§5.1, p. 22; §7.2.2.1, p. 66). SP 800-131A r2 Table 8 (pp. 18-19) says SHA-1 is acceptable for applications that do not require collision resistance, and OAEP's MGF and its hash of the fixed empty label do not. `fips1403` admits it on that chain, with SP 800-131A r2 Table 5 (p. 15) and FIPS 140-3 IG D.G (pp. 191-192). `fips1402` admits it on the same chain: FIPS 140-2 Annex D item 6 (p. 1) names SP 800-56B Rev. 2 (item 7 names the August 2009 edition), IG D.9 (pp. 243-244) makes it the approved RSA key-transport scheme. **No text names SHA-1 for OAEP explicitly.** This is the crate's reading, not a statement of any issuer, and the maintainer may revisit it, particularly as NIST IR 8547 Table 8, footnote 4 (p. 18), disallows SHA-1 in FIPS-validated modules after 2030. `preferred` (the ISM approves SHA-2 only, p. 6), `bsi` (Table 4.1), `cnsa1` (Annex B ¶1) and `cnsa2` refuse it.

**The `cnsa1` option's scope.** [Decision 0008](0008-silence-rule.md)'s near-term allowance chain now covers key transport as well: `Options::cnsa1_unclassified_nss` adds RSA-2048 OAEP with SHA-384 under `cnsa1`, outside TLS. It still widens no TLS list. Only SHA-384 is added: Annex B ¶1 admits no other hash for `cnsa1`, and ¶2b's SHA-256 allowance is not extended to OAEP. The reading is the maintainer's current ruling and is recorded as revisitable; the option retires with `cnsa1`.

**The API.** A `key_transport` module with two types and two functions, on both backends:
- `PublicKey::from_spki_der` and `PublicKey::from_rsa_public_key`, and `PrivateKey::from_pkcs8_der`; `encrypt` and `decrypt`, which returns `Zeroizing<Vec<u8>>`.
- A key is loaded for one variant and carries it. Its modulus must be exactly the variant's size and its public exponent 65537, enforced at load by the checks `signature` uses (`pkcs8::rsa`, `rsa_public_key_is`). A 3072-bit key never loads as a 2048-bit variant.
- The SPKI form is pinned to `rsaEncryption` with NULL parameters by a parser of the crate's own, with nothing after it. aws-lc-rs's `from_der` also accepts an `id-RSASSA-PSS` key, so it cannot refuse one; a PSS-bound key is refused here. The raw `RSAPublicKey` constructor takes the form `signature::KeyPair::public_key` returns.
- The label is empty and not exposed, an empty plaintext is accepted, and the crate generates no RSA key for key transport. Not offered: RSAES-PKCS1-v1_5 (SP 800-131A r2 Table 5, p. 15, disallows it after 2023), SHA-3 and SHA-224 OAEP (#140 for SHA-3), labels, other moduli.

**Unbound keys.** A key does not record the profile it was loaded under, as in `signature` and unlike `kem`: `encrypt` and `decrypt` admit the key's variant against the `Admitted` they are given, on every call. `kem` binds because its `SharedKey` crosses calls and carries a secret K from one admission to another; here the key is a long-lived RSA key an operator already holds, and admission at load and at every operation is what the profile needs to govern. The cost is that a key loaded under one profile can be used through another that also admits its variant; each call is still refused by a profile that does not.

**Refusal order.** The profile (`NotInProfile`, or `Unavailable`), then the key and length checks, then the module. Every decryption failure after admission, whatever its cause, is one error, `CryptoError::KeyTransportDecrypt`: SP 800-56B Rev. 2 §7.2.2.4 (pp. 72-73) says the type of any error "shall not be reported" and that "a single error message should be employed". A plaintext over the OAEP maximum, k − 2·hLen − 2 bytes (§7.2.2, p. 66), is `KeyTransportPlaintextLength`; that is a sender-side input check, and carries no secret.

**Cells.** Every `KeyTransport` cell is `NotApproved` (R4), so `assert_admitted_approved(&admitted, &[Family::KeyTransport])` refuses every profile that admits a variant and passes only `cnsa2`. The crate claims no approval anywhere for RSA-OAEP. The cell counts become 84: 4.x 55 `Approved`, 22 `NotApproved` and 7 `Unverified`; 3.x dynamic 50, 24 and 10; 3.x static 48, 26 and 10.

## Consequences

- A deployment that needs to unwrap an OpenTDF key under `fips1403` can do so, and the docs say SHA-1 is there for that peer. A deployment under `preferred`, `bsi`, `cnsa1` or `cnsa2` cannot use SHA-1 OAEP, and the crate refuses it.
- Transported keys are the sender's chosen bytes. The crate does not authenticate the sender, and does not give assurance that a recipient's public key is valid and owned (SP 800-56B Rev. 2 §9.2.1 item 6, p. 90); both are the integrator's. An OAEP key and a signature key are both `rsaEncryption`, so the crate cannot keep a key to one use (ISM-0477, p. 10; [profiles](../profiles.md), section 4, item 36).
- Wycheproof has no 3072-bit or 4096-bit file with SHA-1 or SHA-384, which includes `cnsa1`'s cells. The miscellaneous file's valid vectors and the crate's round trips stand in, with no invalid-padding case for those pairs ([usage](../usage.md), section 12).
- Revisitable: the `cnsa1` option's 2048-bit variant (R3) and `fips1402`'s SHA-1 reading. SHA-3 OAEP follows #140 once a backend exposes it.
