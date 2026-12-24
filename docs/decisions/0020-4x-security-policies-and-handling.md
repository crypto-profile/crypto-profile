# 0020: The 4.x security policies replace the CAVP cells, and the crate names the conditions it meets

Date: 2026-11-30. Status: accepted. Amends [decision 0001](0001-founding.md) §3 and §5, [decision 0004](0004-algorithm-tested.md) §4, [decision 0010](0010-hkdf.md), [decision 0011](0011-ecdh-and-one-step-kdf.md), [decision 0013](0013-aead.md), [decision 0014](0014-hashing.md), [decision 0015](0015-signatures.md), [decision 0018](0018-chain-verification-follows-capability.md) and [decision 0019](0019-protocol-version-needs-its-kdf-cvl.md) §3.

## Context

#81 and #101. Both AWS-LC FIPS 4.x modules were validated on 2026-11-19: #5596 (static) and #5595 (dynamic), FIPS 140-3 overall level 1, module version AWS-LC FIPS 4.0.0, sunset 2031-11-18. Their security policies are 140sp5596 (v1.6, 2026-11-04) and 140sp5595 (v1.5, 2026-11-02); editions and hashes are in [sources](../sources.md). Until now every 4.x cell was `AlgorithmTested` on one CAVP certificate, `Unverified`, or `NotApproved` for X25519 (decision 0004). Decision 0004 §4 anticipated this: "when the 4.x security policy is published, its tables replace these cells".

The FIPS 140-3 IG edition in force at that validation is "Last Update 2026-08-19" (decision 0019 §4). Every IG reference below is to that edition.

Separately, the Microkosmos CBOM cross-check (mpe-es/microkosmos#180) found #101: the TLS 1.2 AES-GCM record encrypter sealed with the module's TLS 1.3 IV unit.

## Evidence

- **Approved algorithms.** Table 5 (#5596 pp. 8-13, #5595 pp. 10-16) lists ML-DSA (FIPS 204), EdDSA ED-25519, ECDSA and RSA (FIPS 186-5), ML-KEM (FIPS 203), KAS-ECC-SSC, SHA-2 and SHA-3, HMAC, KDA HKDF, KDA OneStep and AES-GCM. Table 14 (Approved Services) lists EDDSA under both Signature Generation and Signature Verification (#5596 p. 31, #5595 p. 39), unlike #5314.
- **Absent.** Neither policy mentions ChaCha20, Poly1305 or X25519 anywhere.
- **KDA OneStep.** On #5596 both Table 5 rows read "Auxiliary Function Methods -" with no hash (p. 10), as on 3.x; the CAVP record of A7903 lists SHA2-256, SHA2-384 and SHA2-512, as A6288 and A6176 do for 3.x. On #5595 the second row, whose first certificate is A7856, names them itself (p. 13).
- **TLS 1.2.** Table 5's KDF TLS (CVL) row (#5596 p. 10, #5595 p. 14) covers "v1.0/1.1, v1.2" without "TLS v1.2 KDF RFC7627". Table 8 (#5596 p. 14, #5595 p. 18) lists "TLS KDF using non extended master secret" as not allowed. Table 14 lists TLS KDF Key Derivation (#5596 p. 32, #5595 p. 40). IG D.Q (p. 220) and IG 2.4.B item 6 (p. 45) are as in decision 0019.
- **TLS 1.3.** Table 5 has no TLS v1.3 KDF row, Table 9 no TLS 1.3 entry, and the CASTs cover TLS 1.0, 1.1 and 1.2 only. §2.11 (#5596 p. 25, #5595 p. 32) says the module "implements the ... TLS 1.3 key derivation functions" (#5596 lists TLS 1.0/1.1 too; #5595 lists only 1.2 and 1.3), and goes on: "No parts of the SSH, TLS, other than those mentioned above, have been tested by the CAVP and CMVP".
  - IG 2.4.B item 7 (pp. 45-46): the RFC 8446 §7.1 KDF is its own CVL, "TLS v1.3 KDF". It is "considered an approved CVL because the underlying functions performed within the TLS 1.3 KDF map to NIST approved standards, namely: SP 800-133rev2 (Section 6.3 Option 3), SP 800-56Crev2, and SP 800-108".
  - IG 10.3.A Note 20 (p. 110): each TLS KDF needs its own CAST.
- **Hybrids.** §2.10 (#5596 p. 25, #5595 p. 32): the module offers ML-KEM as independent services, the calling application performs "the remaining steps of an approved KEM-based key-establishment scheme", and "no 'KEM-Full' Security Function Implementation type is claimed". Table 9's ML-KEM rows claim "IG D.S Scenario 1" only, and no policy on either line has "KEM-Hybrid".
  - IG D.S Scenario 2 (pp. 223-224) is claimed only as "KEM-Hybrid" or "KEM-Hybrid-Full" in the SFI table, by a module that enforces the hybrid sets and controls the shared-secret ordering. It "cannot be enforced by operator guidance within the Security Policy".
  - Additional Comment 8a (p. 226) lets the TLS 1.3 hybrids meet Scenario 2 "using the SP 800-56C HKDF as an approved combiner". The November 20, 2026 edition rewrote it to "using the TLS 1.3 KDF CVL as an approved combiner", but that edition is not the one in force at this certificate's validation.
- **GCM IV.** §2.7 (#5596 pp. 20-21, #5595 p. 28) claims IG C.H Scenario 1 for TLS 1.2, Scenario 2 for `EVP_aead_aes_*_gcm_randnonce` and Scenario 5 for TLS 1.3, and says "The GCM shall only be used in the context of the AES-GCM encryption executing under each scenario, and using the referenced APIs". The 3.x policies say the same (#5314 and #5298 pp. 18-19). IG C.H (p. 147): an IV built for TLS 1.2 or TLS 1.3 "may only be used in the context of the AES-GCM mode encryption within the same version of the TLS/DTLS protocol".
  - Until this change, the crate's TLS 1.2 encrypter sealed with `TlsProtocolId::TLS13` (`EVP_aead_aes_*_gcm_tls13`), as rustls's built-in provider does, so TLS 1.2 records ran under no scenario the policy lists (#101, both lines).
  - QUIC packet protection seals with `LessSafeKey` under a nonce the caller builds: no scenario either.
- **ECDH.** §2.7 SP 800-56Ar3 assurances (#5596 p. 22, #5595 pp. 29-30): the module "shall be used together with an application that implements the 'TLS protocol'", ECDH ephemeral keys come from the module's "Key Pair Generation" service, and "The module does not support static keys". 3.x has the same text, which is why `KeyAgreement` ECDH is `NotApproved` there.
- **Version.** §11.1 (#5596 p. 85, #5595 p. 106) builds the module from aws/aws-lc at `1276fc7d9cd0f509000294e9657914c3a23e65d2`, allows "no additions, deletions, or alterations of this set as used during module build", and expects `awslc_version_string` to return "AWS-LC FIPS 4.0.0". This backend builds aws-lc-fips-sys 0.14.4, which bundles AWS-LC 4.2.0 and reports "4.2.0".

## Decision

1. **The 4.x cells come from #5596 and #5595**, each build citing its own policy and pages. They take the 3.x verdicts except:
   - ML-DSA-87 is available and `Approved`;
   - Ed25519 is `Approved` on both builds.

   No cell on any module is `AlgorithmTested`. The variant stays in the public enum for a module that has CAVP certificates but no security policy (decision 0004 §4).
2. **TLS 1.2 is `NotApproved` on 4.x**, as decision 0019 §3 foresaw, on the same evidence as 3.x.
3. **TLS 1.3 stays `Unverified`** (maintainer, 2026-11-30). Hypothesis H1 was tested against the in-force IG: composing the approved HKDF and KBKDF services does not make the TLS 1.3 key schedule approved. IG 2.4.B item 7 names that composition as the reason the TLS 1.3 KDF is a *CVL*, so the CVL test is the evidence, and Note 20 asks for a CAST the policy lacks. Not `NotApproved`: no IG text says an untested TLS 1.3 KDF "shall not be used", and §2.11's prose claims it, so the sources do not settle it.
4. **The hybrid groups stay `Unverified` on both lines** (maintainer, 2026-11-30), with a corrected reason. The certificate claims no Scenario 2 hybrid, and the combination runs outside the module (rustls joins the shared secrets and runs the key schedule). So the certificate alone does not settle it, and an integrator can assess the composition. The earlier reason, that the combiner must be the TLS 1.3 KDF CVL, came from the November 20 edition. The profiles keep the hybrids: a profile names what IG D.S allows, and a cell names what this certificate shows.
5. **The TLS 1.2 GCM encrypter seals with `TlsProtocolId::TLS12`** and refuses to export its traffic keys (§8) (`EVP_aead_aes_*_gcm_tls12`, Scenario 1), with the RFC 5288 counter as explicit nonce: salt || sequence number. The module's TLS 1.2 unit requires a strictly increasing counter (`crypto/fipsmodule/cipher/e_aes.c`, in both aws-lc-fips-sys 0.13.17 and 0.14.4). The TLS 1.2 GCM suites cite Scenario 1 and the TLS 1.3 GCM suites Scenario 5, on both lines; each verdict stays `Approved`.
6. **4.2.0 is treated as covered by #5596 and #5595** (maintainer, 2026-11-30), as 3.6.0 is by #5314 and #5298. AWS does not recertify a minor revision. `awslc_version()` and `certificate(MODULE)` are reported separately, and the crate states this as its reading, not a CMVP statement, noting the §11.1 version string. *(Amended 2026-12-20, #132: 4.3.0 (aws-lc-fips-sys 0.14.5) is treated the same way, and the §11.1 version paragraph above now reads 4.3.0 for this backend's build. Its `crypto/fipsmodule` change from 4.2.0 is aarch64 DIT hardening in `cpucap`.)* *(Amended 2026-12-24, #71: aws-lc-fips-sys 0.14.6 bundles 4.3.0 with the same `crypto/fipsmodule`.)*
7. **Handling.** A security policy places some conditions on the application that calls the module. When a consumer goes through the crate's APIs, the crate is that application. `capability::handling(module, algorithm)` names, per cell, each condition the crate meets, with the policy text that imposes it:

   | Condition | Cells | Met by | Pinned by |
   |---|---|---|---|
   | `TlsApplication` | `Kx` secp256r1, secp384r1 | the provider in a rustls handshake | construction: the groups exist only as the provider's `SupportedKxGroup`s; no test. A caller who runs a group's `start` outside a handshake is outside it (§8) |
   | `ModuleEphemeralKeyPairs` | same | aws-lc-rs `EphemeralPrivateKey::generate` → `EVP_PKEY_keygen` → `EC_KEY_generate_key_fips` in a FIPS build | construction: the provider's key exchange takes no ephemeral private key from outside; no test. The `ecdh` module's `StaticKey` imports are a different cell (`KeyAgreement`, `NotApproved`) |
   | `ExtendedMasterSecret` | `Protocol(Tls12)` | rustls requires EMS of a FIPS-classified client or server configuration | `tls12_fips_config_requires_ems`, on the client configuration; the server side rests on rustls (rustls 0.23.46 `src/server/server_conn.rs:553-563`) |
   | `GcmTls12Records` | the four TLS 1.2 GCM suites | the provider's TLS 1.2 sealer | `gcm_seals_with_the_tls_1_2_unit_and_a_counter_nonce` |
   | `GcmTls13Records` | the two TLS 1.3 GCM suites | the provider's TLS 1.3 sealer | `gcm_seals_with_the_tls_1_3_unit` |
   | `GcmRandomIv` | `Aead` AES-GCM | `aead::Key` seals with `RandomizedNonceKey` | `only_aes_gcm_seals_inside_the_module` |
   | `KemEphemeralSingleUse` | `Kem` ML-KEM-512, -768, -1024 (4.x) | `EphemeralDecapsulationKey::decapsulate(self)` consumes the key | the `compile_fail,E0382` doc test in both backend `lib.rs` |

   The two GCM record tests seal through the provider's encrypter with nonce orders only the right module unit accepts: the TLS 1.2 unit refuses a decreasing counter that the TLS 1.3 unit and a plain AEAD key accept, and the TLS 1.3 unit refuses a repeated nonce and accepts an order the TLS 1.2 unit refuses.

   A handling entry is not an approval. It says what the crate does so that a cell's policy conditions hold. Not listed, because the crate does not enforce them itself:
   - §2.7 Scenarios 1 and 5 also ask the consuming application to abort or re-key when the IV counter is exhausted, and to establish new keys after power is lost. rustls meets the first by design. It sends a key update, or on TLS 1.2 a close_notify, before a suite's confidentiality limit (`PreEncryptAction::RefreshOrClose`), and it never continues past a failed seal: `encrypt_outgoing` unwraps the encrypter's result, so a refused seal panics (rustls 0.23.46 `record_layer.rs:107-117`). Its sequence numbers only increase, so the TLS 1.2 unit's counter check does not refuse a record rustls sends. Session keys live in memory only, so a restart re-keys. Neither is pinned here.
   - §2.10 leaves "the remaining steps of an approved KEM-based key-establishment scheme" for ML-KEM-1024 to the application. In TLS 1.3 those steps are the key schedule, whose cell is `Unverified` (§3), so no condition is claimed for the `Kx` ML-KEM cell.
   - The hybrid groups' NIST-curve components meet the ECDH conditions as the plain groups do, but the hybrid cells are `Unverified` (§4) and list none.
8. **The consumer boundary** ([usage](../usage.md), section 3):
   - **The crate claims** the conditions in §7, and only for the module used through its APIs.
   - **It does not claim:**
     - direct use of aws-lc-rs or AWS-LC;
     - a rustls configuration the consumer edits after building it, or the provider's components (a key-exchange group's `start`, an AEAD) called outside a rustls connection;
     - kernel TLS. The provider refuses to export TLS 1.2 AES-GCM traffic keys (`extract_keys` is `UnsupportedOperationError`): its explicit nonce is the record sequence number, which the key block cannot give, so an exported IV could make the kernel repeat a nonce userspace already sent. TLS 1.3 and ChaCha20-Poly1305 keys export as before;
     - anything the module's own evidence lacks (§§2-4);
     - an operating environment outside the policy's tested list (Amazon Linux 2023 on three EC2 types; the vendor-affirmed list is "N/A");
     - SSPs the consumer loads from outside, for which the certificate caveat gives "No assurance of minimum security";
     - an integrator's assessment of a composition, such as TLS 1.3 or the hybrids.
   - **QUIC** packet protection is a named residual ([profiles](../profiles.md), section 4). It meets no GCM scenario, but rustls folds a QUIC algorithm's `fips()` into its TLS 1.3 suite's, so classifying QUIC as non-FIPS would make every FIPS TLS 1.3 configuration non-FIPS (maintainer, 2026-11-30).

## Consequences

- `assert_admitted_approved` now passes on 4.x for the MAC, KDF, AEAD, hash and signature families wherever it passes on 3.x dynamic. ML-DSA-87 and Ed25519 signatures pass on both 4.x builds.
- On 4.x, ECDH outside TLS, ChaCha20-Poly1305 (AEAD and suites) and TLS 1.2 become `NotApproved`, matching 3.x.
- `assert_module_approves` still refuses every profile on both lines, at TLS 1.3 or TLS 1.2 (decision 0019).
- TLS 1.2 records now carry the sequence number as their explicit nonce. Peers read the explicit nonce from the record, so interoperability is unchanged (`ci/openssl-interop.sh`).
- Decision 0004's scope is empty today.
