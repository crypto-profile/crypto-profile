# Conformance vector sources

Every file in this directory is byte-for-byte as retrieved, except `ed25519_rfc8032.json` and `hkdf_rfc5869.json`, which transcribe RFC text, `kda_onestep_acvp.json` and `mlkem_acvp.json`, which transcribe NIST ACVP samples, and `nist_hash_examples.json`, which transcribes NIST example values. Retrieved 2026-10-28; the three `hmac_*` files 2026-10-31, the three `hkdf_sha*` files 2026-11-01, and the three `ecdh_*` files and `x25519_test.json` 2026-11-02, from the same commit; the three `SHA3_*` files and `nist_hash_examples.json` 2026-11-03; the three `rsa_pss_*` files 2026-11-04, from the same commit; the three `mlkem_*_semi_expanded_decaps_test.json` files and `mlkem_acvp.json` 2026-12-20 (the Wycheproof files from a later commit, listed in their own section); the nine `rsa_oaep_*` files 2026-12-22, from the same commit as the `rsa_pss_*` files; the three `ecdsa_*_p1363_test.json` files 2026-12-24, from the same commit.

## Wycheproof

Repository `https://github.com/C2SP/wycheproof`, commit `d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9`, directory `testvectors_v1/`. Licence: Apache-2.0.

Each file was fetched from `https://raw.githubusercontent.com/C2SP/wycheproof/d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9/testvectors_v1/<file>`.

| File | SHA-256 |
|---|---|
| `ecdsa_secp256r1_sha256_test.json` | `182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332` |
| `ecdsa_secp384r1_sha384_test.json` | `8a5b3ae1760975143414811f13588c24d951d9d8c904195087ba327591dfe9cc` |
| `ecdsa_secp521r1_sha512_test.json` | `0fa3bb09a2319242253028b53d555fb8ec2081d891271321205cdaeabb3eef3e` |
| `ecdsa_secp256r1_sha256_p1363_test.json` | `c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986` |
| `ecdsa_secp384r1_sha384_p1363_test.json` | `e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be` |
| `ecdsa_secp521r1_sha512_p1363_test.json` | `d294cbe0485dff0a2c53f6b363103ddb81c444e7e5ee44df56549ea92b873840` |
| `ed25519_test.json` | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` |
| `rsa_signature_2048_sha384_test.json` | `c571c105d261c0ff588a2888a529f152563fb3b77894b7620d4e4f8f934f2c1d` |
| `aes_gcm_test.json` | `985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7` |
| `rsa_signature_3072_sha384_test.json` | `73499ee649d8fb703b3f0f455fa36f7682fde677c590a736958ebce05ab27dae` |
| `rsa_signature_4096_sha384_test.json` | `bc26f16b9fc9a90628864d3d1111ef48a4bd00b9d4870bfab88ff326e309e073` |
| `mldsa_87_verify_test.json` | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` |
| `hmac_sha256_test.json` | `2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f` |
| `hmac_sha384_test.json` | `28b9776e979dd755d852ca471043ea6cedce8b15f7a28abdf6ea9efd982b43c0` |
| `hmac_sha512_test.json` | `b6c90477bdb4a6fc8ee3d1f7b2c0b69a8dfffab34718abaa6cabd71cc2ba1207` |
| `hkdf_sha256_test.json` | `bb2b462a38b251cb52a2aede706d6d4b62b26864f4e80c95497507ddb07c5f1e` |
| `hkdf_sha384_test.json` | `69ff6ea3657bb9c1b8cdffbbb4e7832353d08fd15c0d9997b03f7a6b180e3678` |
| `hkdf_sha512_test.json` | `bb9a21f4e86041caf5d7792b030349f8ff289087f195b2fbc0fc0afc39deca6f` |
| `ecdh_secp256r1_ecpoint_test.json` | `648f16d077caf2400d02331ca51f44744c72c799830c8d0595d0b18b6dd9f886` |
| `ecdh_secp384r1_ecpoint_test.json` | `ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3` |
| `ecdh_secp521r1_ecpoint_test.json` | `87aba8739c96de2bde8c75b60ffea09d0493192c4d9543d1d969e5e998931f35` |
| `x25519_test.json` | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` |
| `chacha20_poly1305_test.json` | `fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d` |
| `rsa_pss_2048_sha384_mgf1_48_test.json` | `66d464778b0b2f683a1d1a20e94f77e9472b8cc393b45f423fa08a48e677063c` |
| `rsa_pss_4096_sha384_mgf1_48_test.json` | `d632649a7630f7c267eda576714ca11cf0ff068d6622f576b8701f923c112577` |
| `rsa_pss_misc_test.json` | `1fac515f67fea8ccbf44ea08fde2de00cd76169f774a54ce2994c9963c31e84f` |
| `rsa_oaep_2048_sha1_mgf1sha1_test.json` | `2c7b3694cd9265eb88ddb586ca29aefcea02938bde772e19a71a4fa601fc71c5` |
| `rsa_oaep_2048_sha256_mgf1sha256_test.json` | `83dce701e3d8640ac56e6d7bf37a5a8f9bd6a336e1e932a1e9bfe4ba9c5ea3a9` |
| `rsa_oaep_2048_sha384_mgf1sha384_test.json` | `b789151c90035789b5760f3c3bc3cb2338604b482362a31b22a0fdedce73b21c` |
| `rsa_oaep_2048_sha512_mgf1sha512_test.json` | `37aa37a21910b59fcca10c29ffc726ff2f437938455457314d30587c1ebeee86` |
| `rsa_oaep_3072_sha256_mgf1sha256_test.json` | `c8122302f522bfd539650c71c4aa966bd1f89acb50c6f4c190030fdb9b2684a4` |
| `rsa_oaep_3072_sha512_mgf1sha512_test.json` | `ddef1a4ad4be281f49a8be85ed11adbe69a03d667530cc7638739d5c7f519fc9` |
| `rsa_oaep_4096_sha256_mgf1sha256_test.json` | `e0eb85bcd6d66a85941ee3d98e44f7d1ffb0cf870ba6550e1ed3bec4174c60a9` |
| `rsa_oaep_4096_sha512_mgf1sha512_test.json` | `5b5a83d2071b8aeb4aa8463adb8150bb0422ee1c461e4ab33f7e3dd63c79c0d6` |
| `rsa_oaep_misc_test.json` | `a989f2f0fb3151fe45ba93c629beb620fc949a0ba0ff1f694e451a6885449c79` |

The commit has no RSA-PSS file for a 3072-bit key with SHA-384; the 2048-bit and 4096-bit ones are used, and `rsa_pss_misc_test.json`, one signature for each hash, MGF1 hash and salt length on a 2048-bit key, checks that only SHA-384 with MGF1 SHA-384 and a 48-byte salt verifies.

The commit has no RSA-OAEP file for a 3072-bit or 4096-bit key with SHA-1 or SHA-384 (the same-hash files are 2048-bit for each of the four hashes, and 3072-bit and 4096-bit for SHA-256 and SHA-512). `rsa_oaep_misc_test.json` holds three valid vectors for each of those pairs and no invalid ones, and the conformance suite adds an encrypt-and-decrypt round trip for each. The tests run only the groups with a 2048, 3072 or 4096-bit key, SHA-1, SHA-256, SHA-384 or SHA-512 with the same MGF1 hash, and an empty label; the rest (labelled cases, mixed MGF1 hashes, SHA-224, other key sizes) are skipped and counted.

The ECDH files are the raw-point (`ecpoint`) forms. The SubjectPublicKeyInfo forms (`ecdh_secp*_test.json`) are not used: `ecdh` refuses a public key in that form before the module sees it.

## RFC 8032

`ed25519_rfc8032.json` holds TEST 1, TEST 2 and TEST 3 of RFC 8032 §7.1 (public key, message, signature), copied from `https://www.rfc-editor.org/rfc/rfc8032.txt` (SHA-256 of the text as retrieved: `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3`). Licence: IETF Trust; the test vectors are code components under the Revised BSD licence (BCP 78).

| File | SHA-256 |
|---|---|
| `ed25519_rfc8032.json` | `203979671b0827a9a60dd792edd7f86b32f91ee7b9a46d191e6737f54de489c9` |

## RFC 5869

`hkdf_rfc5869.json` holds Test Cases 1, 2 and 3 of RFC 5869 Appendix A (SHA-256: IKM, salt, info, L and OKM; the PRK is not used, because the crate exposes no extract), copied from `https://www.rfc-editor.org/rfc/rfc5869.txt` (SHA-256 of the text as retrieved: `7a40eb3835b35fc947eb12a2ed614db079d43b26e50dbc537c31fba16397089c`). Test Cases 4 to 7 use SHA-1, which no profile offers. Licence: IETF Trust; the test vectors are code components under the Revised BSD licence (BCP 78).

| File | SHA-256 |
|---|---|
| `hkdf_rfc5869.json` | `1121ba5b84fefa7956a1ebdcbcb91b14af108b5482d328a0daed46011fa4a511` |

## NIST ACVP

`kda_onestep_acvp.json` holds the passing one-step KDF cases with SHA2-256, SHA2-384 and SHA2-512 from two sample vector sets of `https://github.com/usnistgov/ACVP-Server`, commit `975de31eb83d87039ec88934fdc47d8c312b892d`, directory `gen-val/json-files/`, retrieved 2026-11-02. Licence: public domain (US Government work).

| Source file | SHA-256 | Cases taken |
|---|---|---|
| `KDA-OneStep-Sp800-56Cr2/internalProjection.json` | `0b4a11017ba5e181c3c3dcc2e4f5a5c0080beb4ab8ef59c06179327ebd50e6ce` | the SHA2-512 groups (the sample has no SHA2-256 or SHA2-384 one-step group); `fixedInfo` = `t` ‖ `uPartyInfo` ‖ `vPartyInfo` ‖ `l` as 32 bits, each party's `partyId` then its `ephemeralData` if present |
| `KAS-IFC-Sp800-56Br2/internalProjection.json` | `38d1cad1a883e4e5571751eba12655962f67622d4b234eb8d4cb070756cc41ce` | the one-step KDF of the `KAS1-basic` initiator groups with SHA2-256 and SHA2-384; `fixedInfo` = `algorithmId` ‖ `l` as 32 bits ‖ `iutId` ‖ `iutC` ‖ `serverId` ‖ `serverNonce` |

Each case keeps its `source`, `tgId`, `tcId`, `hash`, `z`, assembled `fixedInfo`, `l` and `dkm`; cases whose `testPassed` is false are left out. Every case's `dkm` was recomputed from `z` and `fixedInfo` with SP 800-56C Rev. 2 §4.1 option 1 before it was kept: 23 SHA2-256, 10 SHA2-384 and 45 SHA2-512 cases.

| File | SHA-256 |
|---|---|
| `kda_onestep_acvp.json` | `e5f4a3efe026cd2e010f107ac81017b33686d26c60fb648f4742e7d62c75b77c` |

`mlkem_acvp.json` holds the ML-KEM decapsulation and key-check cases of one sample vector set of `https://github.com/usnistgov/ACVP-Server`, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, directory `gen-val/json-files/`, retrieved 2026-12-20. Licence: public domain (US Government work).

| Source file | SHA-256 | Cases taken |
|---|---|---|
| `ML-KEM-encapDecap-FIPS203/internalProjection.json` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` | the test groups whose `function` is `decapsulation`, `encapsulationKeyCheck` or `decapsulationKeyCheck`, for ML-KEM-512, ML-KEM-768 and ML-KEM-1024; the `encapsulation` groups are left out, because they need a caller-chosen message `m` |

Each case keeps its `parameterSet`, `function`, `tcId` and `testPassed`, and the fields its function reads: `dk`, `c` and `k` for `decapsulation`, `ek` for `encapsulationKeyCheck`, `dk` for `decapsulationKeyCheck`. No value is altered; the `deferred`, `reason` and unused key fields are dropped, and cases whose `testPassed` is false are kept. A `decapsulation` case with `testPassed` false has a modified ciphertext, and its `k` is the implicit-rejection output. 90 cases: 10 of each function for each parameter set.

| File | SHA-256 |
|---|---|
| `mlkem_acvp.json` | `7bde4af787d620afc1eeec14bd76a402bc677e67a490d470bf3fe497af6b1598` |

## Wycheproof ML-KEM

Repository `https://github.com/C2SP/wycheproof`, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, directory `testvectors_v1/`, retrieved 2026-12-20. Licence: Apache-2.0. Each file was fetched from `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/<file>`.

| File | SHA-256 |
|---|---|
| `mlkem_512_semi_expanded_decaps_test.json` | `bb90c7997dc3695e52882608b7c79675a012c031dd50dc08e76c4775a762ad14` |
| `mlkem_768_semi_expanded_decaps_test.json` | `e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a` |
| `mlkem_1024_semi_expanded_decaps_test.json` | `a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c` |

These are the files whose decapsulation keys are the expanded FIPS 203 form (`dk` of 1632, 2400 and 3168 bytes), so they are vendored. Each holds 9 cases: 3 valid (one plus two `MalleableCiphertext`), 2 `IncorrectCiphertextLength`, 2 `IncorrectDecapsulationKeyLength` and 2 `InvalidDecapsulationKey`. The `mlkem_*_keygen_seed_test.json` files (seed-form keys) and the `mlkem_*_encaps_test.json` files (encapsulation needs a caller-chosen message `m`, which the crate does not expose) are not used; the `encapsulationKeyCheck` of the NIST ACVP sample above covers the encapsulation-key check.

## RFC 7518

The constants in `conformance/mod.rs` `vectors::rfc7518` transcribe RFC 7518 Appendix C (ECDH-ES on P-256 with the Concat KDF; the JWK coordinates and private keys decoded from base64url), from `https://www.rfc-editor.org/rfc/rfc7518.txt` (SHA-256 of the text as retrieved: `9a9ae524b09ea700ad3f189bac115df95ba69af84b26ffdbe3cdfb8d2152b1fc`). Licence: IETF Trust; the test vectors are code components under the Revised BSD licence (BCP 78).

## RFC 9180

The constants in `conformance/mod.rs` `vectors::rfc9180` transcribe the base-mode `kem_id`, `skEm`, `enc`, `skRm`, `pkRm` and `shared_secret` of RFC 9180 Appendix A.1.1, A.3.1 and A.6.1, every DHKEM the appendix carries (it has no DHKEM(P-384, HKDF-SHA384) case), from `https://www.rfc-editor.org/rfc/rfc9180.txt` (SHA-256 `f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6`). Licence: IETF Trust; the test vectors are code components under the Revised BSD licence (BCP 78).

## NIST CAVP

The SHA byte-oriented test vectors, `https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip` (linked from `https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing`; zip SHA-256 `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`), extracted from `shabytetestvectors/`. Licence: public domain (US Government work). The files keep their CRLF line endings.

| File | SHA-256 |
|---|---|
| `SHA256ShortMsg.rsp` | `75e1cb83994638481808e225b9eb0c1ebd0c232d952ac42b61abce6363be283c` |
| `SHA384ShortMsg.rsp` | `7ea7bcf00fadc20949fae63703e40681ddf288fea808471cb3cbc95f3ec16811` |
| `SHA512ShortMsg.rsp` | `e53a36c03609e5a3e3cc4b6e117a499db7864c23ec825c6cec99503a45f40764` |

The SHA-3 byte-oriented test vectors, `https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip` (linked from the same page; zip SHA-256 `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c`), the three `ShortMsg` files at the archive's root. Licence: public domain (US Government work). The files keep their CRLF line endings. SHA3-224 is not used: the crate does not offer it.

| File | SHA-256 |
|---|---|
| `SHA3_256ShortMsg.rsp` | `e75b1ded16e9862eaaef9ad9b89402b9832f86fe818292634b2e54dc6b3540ff` |
| `SHA3_384ShortMsg.rsp` | `0e15aa35474c85084a0a1682c28ae9d4ebde61daa130ea0b408f51a1e9ec3150` |
| `SHA3_512ShortMsg.rsp` | `f73a39d8091d58c9225cfad8e6d8cfa3e8d67532c7029bf376baef0d0d86d5b6` |

## NIST example values

`nist_hash_examples.json` transcribes the message and digest of NIST's "Examples with Intermediate Values" for the secure hash functions, linked from `https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values`, under `https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/`, retrieved 2026-11-03. Licence: public domain (US Government work). Each case names its document. A message is given as ASCII text (`ascii`), as hexadecimal (`hex`), or as one byte repeated (`repeat`, `count`). Every digest was recomputed from its message with an independent implementation before it was kept.

| Source document | SHA-256 | Cases taken |
|---|---|---|
| `SHA256.pdf` | `7006b6549dad2fc8c6f29417a921f2e48208157ef496a7e1e1d7d17c5cc1e7db` | the one-block (`"abc"`) and two-block messages |
| `SHA384.pdf` | `a8f9dbb34991238f3d12708a5fbc0dd380d324ed8237a355dbed2460744daea2` | the one-block and two-block messages |
| `SHA512.pdf` | `84ce867c99bad5a7b05abc74bb1dfc9de8486f49a160653cc8b15272cc532115` | the one-block and two-block messages |
| `SHA2_Additional.pdf` | `95f25cb0c8a0636c7cd5773469883d3cf802d8e8265dcbb13cca1dad3be3c3b3` | SHA-256 #1-#10, SHA-384 #1-#9 and SHA-512 #1-#9: every message of at most 1,000,000 bytes (the empty message is SHA-384 and SHA-512 #1); the larger ones are left out |
| `SHA3-256_Msg0.pdf` | `72c5a5d37ed639058421b0a292775605a6be1631cfc4c156a2fb4739e68f8e9c` | the empty message |
| `SHA3-384_Msg0.pdf` | `19927c316398729e82e98169efe39dc0a8f93aad171a293da5dbbc47da0fbdcb` | the empty message |
| `SHA3-512_Msg0.pdf` | `6d0a6fecea7babaffe9f3b09058fdb1590576e52b9dbfe0a637705db6f7de248` | the empty message |
| `SHA3-256_1600.pdf` | `ee3a3cfb383a1c9ac5982de0bf14388168922e7373519b18aea14513e6fbafae` | the 1600-bit message, 200 bytes of `0xa3` |
| `SHA3-384_1600.pdf` | `9460b7c2ecb5bb3c82b13738d2531ba9ec8455a0c7120468bde68b8e9e275e6a` | the 1600-bit message |
| `SHA3-512_1600.pdf` | `2f5f6ca71c3bd7bf3e99d142f7c4035b1e3fea95d7fc7e7a79a38ce995388211` | the 1600-bit message |

The SHA-3 examples carry no `"abc"` message, and the SHA-256 ones no empty message; the CAVP short-message files above cover both.

| File | SHA-256 |
|---|---|
| `nist_hash_examples.json` | `13616c8338bac3007435f81aa6ca0ceae2d485196c0a9c0f701ae3abee641e2e` |

## Sealed box

The known answers in `conformance/mod.rs` (`vectors::sealbox`) are Maknae's sealed-box v1 vectors, produced by an independent implementation. `vectors::sealbox::release_0_9_0` is a blob sealed, with its key, by crypto-profile 0.9.0 (`crypto-profile-awslc4`, tag `v0.9.0`, commit `6a1615a4708a2d6e79d0a1882e094251002a0f28`) on 2026-11-02, so that every later release is checked to open what 0.9.0 sealed.

`vectors::sealbox::mlkem` is a regression golden for the ML-KEM-1024 sealed box (wire version 2): a decapsulation key and a blob produced by crypto-profile (`crypto-profile-awslc4`) on the working tree of the commit that adds it (task base `242a2d7`), on 2026-12-21. It was not produced by an independent implementation. Before it was recorded it was independently verified with OpenSSL 3.5.9 (ML-KEM-1024 decapsulation of the expanded-key PKCS#8) and the Go 1.27 standard library (HKDF-SHA384, AES-256-GCM):

- Tools: `OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)` and `go version go1.27.4 linux/amd64`.
- The 3168-byte `dk` was wrapped as an RFC 5958 `PrivateKeyInfo` (3196 bytes, `dk.der`) with algorithm OID 2.16.840.1.101.3.4.4.3 (id-alg-ml-kem-1024) and the `expandedKey` choice of the LAMPS ML-KEM private-key format, an OCTET STRING of the expanded key inside the `privateKey` OCTET STRING. The bytes, with `DK` the 3168 bytes of `dk`:

  ```text
  30 82 0c 78                          SEQUENCE, 3192 bytes
     02 01 00                          version 0
     30 0b 06 09 60 86 48 01 65 03 04 04 03    AlgorithmIdentifier, OID 2.16.840.1.101.3.4.4.3
     04 82 0c 64                       privateKey OCTET STRING, 3172 bytes
        04 82 0c 60 DK                 expandedKey OCTET STRING, 3168 bytes
  ```

  The script that wrote it (`python3 -I mkder.py <dir>`, with `dk.hex` and `blob.hex` in `<dir>`; it also writes `kem_ct.bin`, `blob[1..1569]`):

  ```python
  import binascii, sys
  d = sys.argv[1] + '/'
  dk = binascii.unhexlify(open(d + 'dk.hex').read())
  blob = binascii.unhexlify(open(d + 'blob.hex').read())
  def tlv(t, v):
      n = len(v)
      l = bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255])
      return bytes([t]) + l + v
  oid = bytes.fromhex('0609608648016503040403')
  pki = tlv(0x30, bytes.fromhex('020100') + tlv(0x30, oid) + tlv(0x04, tlv(0x04, dk)))
  open(d + 'dk.der', 'wb').write(pki)
  open(d + 'kem_ct.bin', 'wb').write(blob[1:1569])
  ```

  `openssl asn1parse -inform DER -in dk.der -i` shows the outer structure, with the inner OCTET STRING as a hex dump (3172 bytes at offset 20); `openssl asn1parse -inform DER -in dk.der -strparse 20` parses it and shows the 3168-byte `expandedKey` OCTET STRING. `openssl pkey -in dk.der -inform DER -text -noout` accepted the key. The encapsulation key from `openssl pkey -in dk.der -inform DER -pubout` equals `dk[1536..3104]` (FIPS 203 Algorithm 16) and the key's `encapsulation_key()`.
- `openssl pkeyutl -decap -inkey dk.der -keyform DER -in kem_ct.bin -secret k.bin`, where `kem_ct.bin` is `blob[1..1569]`, gave the shared key K (`k.bin`, 32 bytes).
- The Go program is a module with `go 1.27.4` in its `go.mod`, run as `go run . <dir>`, where `<dir>` holds `k.bin` and the hex files `blob.hex`, `ek.hex` and `dk.hex`. It uses only `crypto/hkdf`, `crypto/sha512`, `crypto/aes` and `crypto/cipher`, and exits non-zero unless the plaintext matches. Its essential steps, with `domain` = `DOMAIN`, `aad` = `AAD`, `kemCT` = `blob[1:1569]`, `nonce` = `blob[1569:1581]` and `sealed` = `blob[1581:]`:

  ```go
  info := append(append(append(append([]byte{}, domain...), " ml-kem-1024 hkdf-sha384 aes-256-gcm"...), kemCT...), ek...)
  okm, _ := hkdf.Key(sha512.New384, k, domain, string(info), 32)
  block, _ := aes.NewCipher(okm)
  gcm, _ := cipher.NewGCM(block)
  pt, err := gcm.Open(nil, nonce, sealed, aad)
  ```

  It recovered `PLAINTEXT` exactly, and checked `ek == dk[1536:3104]`.

## Reference policies

The two reference policies the conformance macro builds are named for their shape. Their origins:

- `reference_pq_first`: Maknae's TLS configuration: TLS 1.3 only, key-exchange groups MLKEM1024, X25519MLKEM768, SECP256R1MLKEM768, secp384r1, secp256r1.
- `reference_cnsa1`: a CNSA 1.0 TLS filter used by another consumer: TLS 1.3 AES-256-GCM-SHA384, plus TLS 1.2 ECDHE with ECDSA or RSA and AES-256-GCM-SHA384, over secp384r1.
