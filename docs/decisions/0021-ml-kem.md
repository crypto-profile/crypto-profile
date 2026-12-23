# 0021: ML-KEM under a profile

Date: 2026-12-20. Status: accepted.

## Context

#34. Before this decision ML-KEM was reachable only inside the TLS provider, as the `Kx` group. There was no public KEM, so a `cnsa2` deployment had no key establishment outside TLS: `cnsa2` admits no ECDH, and ML-KEM-1024 is CNSSP 15's only key establishment (December 2024, Annex B ¶1, p. B-1). The consumers are a key-access service that holds a static decapsulation key, and the ML-KEM sealed box (#123), which builds on this decision.

## Decision

**Maintainer rulings (2026-12-20).**

| # | Question | Ruling |
|---|---|---|
| R1 | Parameter sets | All three: ML-KEM-512, -768 and -1024. Each is `Approved` as `Kem` on every module. |
| R2 | Admission per profile | `unrestricted`, `fips1403`: 1024, 768, 512. `preferred`: 1024, 768. `cnsa2`: 1024. `cnsa1`, `bsi`, `fips1402`: none. Sources: [profiles](../profiles.md), section 16. |
| R3 | Handling the shared secret | "If we specify a profile, we follow that approved profile." The application completes "the remaining steps of an approved KEM-based key-establishment scheme" (#5596 §2.10, p. 25; #5595 §2.10, p. 32) by composing approved parts. The shared secret K never leaves the crate. |
| R4 | Ways out of K | A sealed `SharedKey` with two exits, `derive` through `kdf` and direct use as an AEAD key, each admitted per profile from that profile's text. |
| R5 | The direct exit's cells | `Unverified` on both lines. Its admission is by profile text, as with TLS 1.3 and the hybrid groups (decision 0020 §4): a profile names what IG D.S allows, and a cell names what the certificate shows. |
| R6 | The `derive` exit's cells | Its own cell family: `Approved` on 4.x, whose SSP table names HKDF and KDA OneStep as users of the shared secret (#5596 p. 49, #5595 p. 59); `Unverified` on 3.x, whose table names no user (#5314 p. 38, #5298 p. 39). The rule: a step is `Approved` only where the build's own policy names it. |

**The API.** A `kem` module with four types:
- `EncapsulationKey`, a peer's public key, which encapsulates;
- `DecapsulationKey`, a static key that generates, imports (`from_bytes`) and exports (`to_bytes`, in `Zeroizing`);
- `EphemeralDecapsulationKey`, which generates, has no serialization and is consumed by `decapsulate`;
- `SharedKey`, with no byte accessor, wiped on drop, and `derive` and `into_aead_key` as its only exits.

Core gains `KemAlgorithm`, `Algorithm::{Kem, KemDerive, KemDirect}`, `Family::{Kem, KemDerive, KemDirect}`, `ProfileSpec::{kems, kem_direct}`, `AdmittedSelection::{kems, kem_direct}`, `Admitted::{kems, kem_direct, admit_kem, admit_kem_direct}`, four `CryptoError` variants and `Condition::KemEphemeralSingleUse`. Nothing in `Options` changes: `cnsa1_unclassified_nss` does not reach KEM.

**The exits.**
- `derive` takes `kdf::Spec::Hkdf` or `Spec::OneStep` and runs `kdf::derive` with K as the secret (SP 800-227 §4.3; SP 800-56C Rev. 2). `Spec::Dhkem` is refused as `KdfSpecMismatch`. Every `kdf` refusal applies. No profile's `kdfs` changes, so under `cnsa2` only HKDF-SHA384 and -SHA512 reach it.
- `into_aead_key` needs `admit_kem_direct` and `admit_aead`. AES-256-GCM and ChaCha20-Poly1305 take K whole; AES-128-GCM takes its first 16 bytes (SP 800-227 §4.1 step 5, p. 16, and §4.3, pp. 19-20). It builds the key through `aead::Key::new`.
- Not offered: KBKDF as an exit (the crate has no SP 800-108 KDF), hybrids, seed-form keys, SPKI and PKCS#8 encodings, key confirmation (§4.4) and proof-of-possession checking (§4.5).

**The binding (spec §2.5 rule 2).** A key and a `SharedKey` record the profile and options of the `Admitted` they were made under. Every operation that takes an `Admitted` first refuses another one, even the same profile with other options, with `CryptoError::KemBindingMismatch`, before admission. Without it, a key produced under `fips1403` could reach an exit through an `unrestricted` `Admitted`, and the profile would no longer govern the path from key generation to the symmetric key. The binding covers the object, not the key material: a decapsulation key exported with `to_bytes`, or an encapsulation key's bytes, imported again with `from_bytes` is governed by the `Admitted` it is imported under.

**Refusal order.** The binding, then `NotInProfile` or `Unavailable`, then lengths, then the key checks. This is the per-family pattern of `ecdh`, `aead` and `kdf` (decision 0012), not that of the two sealed boxes (`sealbox` and, since #123, `sealbox::mlkem`), which alone check FIPS mode first. `kem` calls no `assert_fips_module`: `NotFips` comes from `assert_admitted_approved`, as for every other family. A module-internal failure of `generate`, `encapsulate` or `decapsulate` is `CryptoError::Primitive`, whatever the input, so implicit rejection cannot be told apart from success.

**The crate-side key checks.** IG D.S (19 August 2026 edition, p. 225) has the module implement the FIPS 203 §7.2 and §7.3 checks, unless the CSTL demonstrates that there is "assurance that these checks have been performed […] through other means". The 4.x certificates list "Encapsulation Key Check" and "Decapsulation Key Check", the 3.x Table 5 rows list no key-check function, and the 3.x Table 9 lists §§7.2 and 7.3 as properties of the services. The crate runs both itself, on every import:
- `EncapsulationKey::from_bytes`: exact length, then the §7.2 modulus check (every coefficient below 3329, at an even and an odd index);
- `DecapsulationKey::from_bytes`: exact length, then the §7.3 hash check (`H(ek)` inside `dk`, with the module's SHA3-256 from `aws_lc_rs::digest`, so no new dependency), then the §7.2 check on the `ek` sliced out of `dk` (FIPS 203 Algorithm 16 layout: `dk_PKE`, `ek`, `H(ek)`, `z`). Both failures are `KemDecapsulationKey`.

The module probe, run with the crate's checks bypassed (the commit that added `kem`): imports were probed on all four builds, 4.x (#5596, #5595) and 3.x (#5314, #5298), and use on the static build of each line (#5596, #5314). The module imports an `ek` with a coefficient of q and a `dk` whose embedded `ek` no longer matches `H(ek)`, and refuses them only later, at encapsulation or decapsulation, as `Unspecified`, which the crate reports as `Primitive`. So on both lines the import refusal the tests pin is the crate's own, and an imported key is never accepted to fail on first use. The 3.x cells do not change: CMVP validated the services.

**`cnsa2` and the direct exit.** `cnsa2` admits `kems` of ML-KEM-1024 and no `kem_direct`. CNSSP 15 (December 2024) names no use of the KEM output, and cites no guidance that does, so the silence rule refuses the direct exit ([decision 0008](0008-silence-rule.md)). `derive` stays admitted, through the KDFs `cnsa2` admits. `bsi` admits no pure ML-KEM: TR-02102-1 (2026-01) §2 (p. 26) "currently only recommends the hybrid use", so ML-KEM-768 and -1024 (Table 2.7, p. 38) enter `bsi` only with the hybrid decision. `preferred` admits ML-KEM-768 and -1024 (ISM p. 10, ISM-1995), and its direct exit is the crate's reading of "encapsulating encryption session keys" (p. 5). `preferred`'s ML-KEM-768 follows the HMAC-SHA256 pattern: kept until a later transition point, with a warning before removal and no runtime mechanism (the ISM says it "will not be approved beyond 2030", p. 10).

**Module cells.**

| Cell | 3.x (#5314, #5298) | 4.x (#5596, #5595) |
|---|---|---|
| `Kem(MlKem512, MlKem768, MlKem1024)` | `Approved`: Table 5, Table 9, Table 12 approved services | `Approved`: Table 5, Table 9, Table 14 approved services |
| `KemDerive(*)` | `Unverified`: the SSP table names no user of the shared secret | `Approved`: the SSP table names HKDF and KDA OneStep (#5596 p. 49, #5595 p. 59) |
| `KemDirect(*)` | `Unverified` | `Unverified`: the SSP table names KDF users only |

Pages are in [profiles](../profiles.md), section 6. Over 72 cells the totals are 55 `Approved`, 10 `NotApproved` and 7 `Unverified` on 4.x, 50, 12 and 10 on 3.x dynamic, and 48, 14 and 10 on 3.x static. *(Amended 2026-12-22, #35: with the twelve RSA-OAEP cells, [decision 0022](0022-rsa-oaep.md), the cells total 84, with 22, 24 and 26 `NotApproved`.)* `assert_admitted_approved` walks `Kem`, `KemDerive` and `KemDirect` only when the caller names them, so a caller is never refused for an exit it does not use.

**Handling.** `Condition::KemEphemeralSingleUse`, on 4.x only, for the `Kem` cells: SP 800-227 RS6, an ephemeral key pair is used for one key establishment and destroyed (#5596 §2.7, p. 23; #5595 §2.7, p. 31). `EphemeralDecapsulationKey::decapsulate(self)` consumes the key, and a `compile_fail,E0382` doc test pins it (decision 0020 §7). The 3.x policies list no such condition.

## Named residuals

1. **RM3 is the integrator's.** #5596 and #5595 §2.7 ask the operator to obtain assurance of possession of the decapsulation key before encapsulating to an externally obtained static encapsulation key (SP 800-227 §4.2 item 1, p. 18). The crate cannot give it, so it is no `handling` entry. [profiles](../profiles.md), section 4, item 37, and [usage](../usage.md), section 3, say so. #123 should say so too.
2. **The direct exit's approval is by profile text.** Its cells are `Unverified` on both lines, so `assert_admitted_approved(&[Family::KemDirect])` is refused wherever a profile admits it.
3. **K is used whole or truncated.** AES-128-GCM takes the first 16 bytes of K. A caller that needs a different split or a domain-separated key derives instead.

## Consequences

- The `kem` module, the new core types and the `test_support::kem_shared_secret` seam, under the `test-support` feature and beside `ecdh_shared_secret` (decision 0011), exist on both backends. Enabling `test-support` outside a test build exposes K.
- Decision 0008 notes that key encapsulation has joined.
- #123 builds the ML-KEM sealed box on `EncapsulationKey::encapsulate`, `DecapsulationKey::decapsulate` and `derive` under `Spec::Hkdf`.
