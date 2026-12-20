/// The ML-KEM tests that `conformance_tests!` expands.
#[doc(hidden)]
#[macro_export]
macro_rules! __conformance_kem_tests {
    ($b:ident) => {
        use $b::*;
        use $crate::conformance::{__acvp_kem_cases, __wycheproof_kem_decaps_cases, vectors};

        fn unrestricted() -> Admitted {
            admit(Profile::Unrestricted, Options::default())
        }

        fn parameter_set(name: &str) -> KemAlgorithm {
            *KemAlgorithm::ALL
                .iter()
                .find(|k| k.as_str().eq_ignore_ascii_case(name))
                .unwrap_or_else(|| panic!("unknown parameter set {name}"))
        }

        fn acvp(function: &str, set: KemAlgorithm) -> Vec<$crate::conformance::KemCase> {
            __acvp_kem_cases(vectors::MLKEM_ACVP)
                .into_iter()
                .filter(|c| c.function == function && parameter_set(&c.parameter_set) == set)
                .collect()
        }

        #[test]
        fn conformance_acvp_ml_kem_decapsulation() {
            let a = unrestricted();
            for &set in KemAlgorithm::ALL {
                let cases = acvp("decapsulation", set);
                assert_eq!(cases.len(), 10, "{set:?}");
                assert_eq!(cases.iter().filter(|c| c.test_passed).count(), 5, "{set:?}");
                for c in &cases {
                    let dk = kem::DecapsulationKey::from_bytes(&a, set, &c.dk)
                        .unwrap_or_else(|e| panic!("{set:?} tcId {}: {e}", c.tc_id));
                    let got = dk
                        .decapsulate(&a, &c.c)
                        .unwrap_or_else(|e| panic!("{set:?} tcId {}: {e}", c.tc_id));
                    assert_eq!(got.algorithm(), set, "{set:?} tcId {}", c.tc_id);
                    assert_eq!(
                        test_support::kem_shared_secret(&got).as_slice(),
                        c.k.as_slice(),
                        "{set:?} tcId {}",
                        c.tc_id
                    );
                }
            }
        }

        #[test]
        fn conformance_acvp_ml_kem_key_checks() {
            let a = unrestricted();
            for &set in KemAlgorithm::ALL {
                let eks = acvp("encapsulationKeyCheck", set);
                assert_eq!(eks.len(), 10, "{set:?}");
                assert_eq!(eks.iter().filter(|c| c.test_passed).count(), 5, "{set:?}");
                for c in &eks {
                    let got = kem::EncapsulationKey::from_bytes(&a, set, &c.ek);
                    if c.test_passed {
                        assert!(got.is_ok(), "{set:?} tcId {}", c.tc_id);
                    } else {
                        assert_eq!(
                            got.unwrap_err(),
                            CryptoError::KemEncapsulationKey { algorithm: set },
                            "{set:?} tcId {}",
                            c.tc_id
                        );
                    }
                }
                let dks = acvp("decapsulationKeyCheck", set);
                assert_eq!(dks.len(), 10, "{set:?}");
                assert_eq!(dks.iter().filter(|c| c.test_passed).count(), 5, "{set:?}");
                for c in &dks {
                    let got = kem::DecapsulationKey::from_bytes(&a, set, &c.dk);
                    if c.test_passed {
                        assert!(got.is_ok(), "{set:?} tcId {}", c.tc_id);
                    } else {
                        assert_eq!(
                            got.err(),
                            Some(CryptoError::KemDecapsulationKey { algorithm: set }),
                            "{set:?} tcId {}",
                            c.tc_id
                        );
                    }
                }
            }
        }

        #[test]
        fn conformance_wycheproof_ml_kem() {
            let a = unrestricted();
            for (set, file) in [
                (KemAlgorithm::MlKem512, vectors::MLKEM_512_DECAPS),
                (KemAlgorithm::MlKem768, vectors::MLKEM_768_DECAPS),
                (KemAlgorithm::MlKem1024, vectors::MLKEM_1024_DECAPS),
            ] {
                let (mut valid, mut bad_key, mut bad_ciphertext) = (0, 0, 0);
                let cases = __wycheproof_kem_decaps_cases(file);
                assert_eq!(cases.len(), 9, "{set:?}");
                for c in &cases {
                    let at = format!("{set:?} tcId {} {}", c.tc_id, c.flag);
                    let imported = kem::DecapsulationKey::from_bytes(&a, set, &c.dk);
                    match (c.result.as_str(), c.flag.as_str()) {
                        ("valid", _) => {
                            valid += 1;
                            let dk = imported.unwrap_or_else(|e| panic!("{at}: {e}"));
                            assert_eq!(dk.encapsulation_key().as_bytes(), c.ek.as_slice(), "{at}");
                            let got = dk.decapsulate(&a, &c.c).unwrap();
                            assert_eq!(
                                test_support::kem_shared_secret(&got).as_slice(),
                                c.k.as_slice(),
                                "{at}"
                            );
                        }
                        (
                            "invalid",
                            "IncorrectDecapsulationKeyLength" | "InvalidDecapsulationKey",
                        ) => {
                            bad_key += 1;
                            assert_eq!(
                                imported.err(),
                                Some(CryptoError::KemDecapsulationKey { algorithm: set }),
                                "{at}"
                            );
                        }
                        ("invalid", "IncorrectCiphertextLength") => {
                            bad_ciphertext += 1;
                            let dk = imported.unwrap_or_else(|e| panic!("{at}: {e}"));
                            assert_eq!(
                                dk.decapsulate(&a, &c.c).err(),
                                Some(CryptoError::KemCiphertext { algorithm: set }),
                                "{at}"
                            );
                        }
                        other => panic!("{at}: unknown case {other:?}"),
                    }
                }
                assert_eq!((valid, bad_key, bad_ciphertext), (3, 4, 2), "{set:?}");
            }
        }

        fn listed(
            golden: &'static [(Profile, &'static [KemAlgorithm])],
            p: Profile,
        ) -> &'static [KemAlgorithm] {
            golden.iter().find(|(q, _)| *q == p).unwrap().1
        }

        #[test]
        fn conformance_kem_profile_sweep() {
            let hkdf = kdf::Spec::Hkdf {
                algorithm: KdfAlgorithm::HkdfSha384,
                salt: None,
                info: b"sweep",
            };
            for &p in Profile::ALL {
                let a = admit(p, Options::default());
                let kems = listed($crate::conformance::golden::KEM_GOLDEN, p);
                let direct = listed($crate::conformance::golden::KEM_DIRECT_GOLDEN, p);
                for &k in KemAlgorithm::ALL {
                    let made = kem::DecapsulationKey::generate(&a, k);
                    if !kems.contains(&k) {
                        assert_eq!(
                            made.err(),
                            Some(CryptoError::NotInProfile {
                                profile: p,
                                algorithm: Algorithm::Kem(k),
                            }),
                            "{p} {k:?}"
                        );
                        continue;
                    }
                    assert!(a.kdfs().contains(&KdfAlgorithm::HkdfSha384), "{p} {k:?}");
                    let dk = made.unwrap_or_else(|e| panic!("{p} {k:?}: {e}"));
                    let (ct, sent) = dk.encapsulation_key().encapsulate(&a).unwrap();
                    let got = dk.decapsulate(&a, &ct).unwrap();
                    assert_eq!(
                        test_support::kem_shared_secret(&sent),
                        test_support::kem_shared_secret(&got),
                        "{p} {k:?}"
                    );
                    let sent_key = sent.derive(&a, &hkdf, 32).unwrap();
                    let got_key = got.derive(&a, &hkdf, 32).unwrap();
                    assert_eq!(sent_key.as_bytes(), got_key.as_bytes(), "{p} {k:?}");

                    let (_, sent) = dk.encapsulation_key().encapsulate(&a).unwrap();
                    let into = sent.into_aead_key(&a, AeadAlgorithm::Aes256Gcm);
                    if direct.contains(&k) {
                        assert_eq!(into.unwrap().algorithm(), AeadAlgorithm::Aes256Gcm);
                    } else {
                        assert_eq!(
                            into.err(),
                            Some(CryptoError::NotInProfile {
                                profile: p,
                                algorithm: Algorithm::KemDirect(k),
                            }),
                            "{p} {k:?}"
                        );
                    }
                }
            }
        }
    };
}
