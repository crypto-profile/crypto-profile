/// The RSA-OAEP key-transport tests that `conformance_tests!` expands.
#[doc(hidden)]
#[macro_export]
macro_rules! __conformance_key_transport_tests {
    ($b:ident) => {
        use $b::*;
        use $crate::conformance::{__wycheproof_oaep_cases, vectors};

        fn unrestricted() -> Admitted {
            admit(Profile::Unrestricted, Options::default())
        }

        fn variant(bits: u64, sha: &str) -> Option<KeyTransportAlgorithm> {
            let hash = match sha {
                "SHA-1" => "sha1",
                "SHA-256" => "sha256",
                "SHA-384" => "sha384",
                "SHA-512" => "sha512",
                _ => return None,
            };
            KeyTransportAlgorithm::ALL
                .iter()
                .copied()
                .find(|k| k.modulus_bits() as u64 == bits && k.hash() == hash)
        }

        fn wycheproof_decrypts(file: &str) -> (usize, usize, usize) {
            let a = unrestricted();
            let (mut valid, mut invalid, mut skipped) = (0, 0, 0);
            for c in __wycheproof_oaep_cases(file) {
                let alg = match variant(c.key_bits, &c.sha) {
                    Some(alg) if c.sha == c.mgf_sha && c.label.is_empty() => alg,
                    _ => {
                        skipped += 1;
                        continue;
                    }
                };
                let key = key_transport::PrivateKey::from_pkcs8_der(&a, alg, &c.pkcs8)
                    .unwrap_or_else(|e| panic!("{alg:?} tcId {}: {e}", c.tc_id));
                let got = key_transport::decrypt(&a, &key, &c.ct);
                match c.result.as_str() {
                    "valid" => {
                        valid += 1;
                        let got = got.unwrap_or_else(|e| panic!("{alg:?} tcId {}: {e}", c.tc_id));
                        assert_eq!(*got, c.msg, "{alg:?} tcId {}", c.tc_id);
                    }
                    "invalid" => {
                        invalid += 1;
                        assert_eq!(
                            got.err(),
                            Some(CryptoError::KeyTransportDecrypt),
                            "{alg:?} tcId {}",
                            c.tc_id
                        );
                    }
                    other => panic!("{alg:?} tcId {}: unexpected result {other:?}", c.tc_id),
                }
            }
            (valid, invalid, skipped)
        }

        #[test]
        fn conformance_wycheproof_rsa_oaep() {
            for (file, want) in [
                (vectors::RSA_OAEP_2048_SHA1, (10, 19, 7)),
                (vectors::RSA_OAEP_2048_SHA256, (10, 19, 8)),
                (vectors::RSA_OAEP_2048_SHA384, (10, 18, 6)),
                (vectors::RSA_OAEP_2048_SHA512, (10, 19, 4)),
                (vectors::RSA_OAEP_3072_SHA256, (10, 19, 8)),
                (vectors::RSA_OAEP_3072_SHA512, (10, 18, 5)),
                (vectors::RSA_OAEP_4096_SHA256, (10, 19, 8)),
                (vectors::RSA_OAEP_4096_SHA512, (10, 19, 7)),
                (vectors::RSA_OAEP_MISC, (36, 0, 359)),
            ] {
                assert_eq!(wycheproof_decrypts(file), want);
            }
        }

        #[test]
        fn conformance_rsa_oaep_gap_round_trips() {
            let a = unrestricted();
            for k in [
                KeyTransportAlgorithm::RsaOaep3072Sha1,
                KeyTransportAlgorithm::RsaOaep3072Sha384,
                KeyTransportAlgorithm::RsaOaep4096Sha1,
                KeyTransportAlgorithm::RsaOaep4096Sha384,
            ] {
                let (sk, pk) = super::oaep_keys(&a, k);
                for msg in [&b""[..], b"transported key", &[0xA5; 32]] {
                    let ct = key_transport::encrypt(&a, &pk, msg).unwrap();
                    assert_eq!(ct.len(), k.modulus_bits() / 8, "{k:?}");
                    let pt = key_transport::decrypt(&a, &sk, &ct).unwrap();
                    assert_eq!(&**pt, msg, "{k:?}");
                }
            }
        }

        #[test]
        fn conformance_key_transport_profile_sweep() {
            let keys: Vec<_> = KeyTransportAlgorithm::ALL
                .iter()
                .map(|&k| {
                    let (sk, pk) = super::oaep_keys(&unrestricted(), k);
                    let ct = key_transport::encrypt(&unrestricted(), &pk, b"sweep").unwrap();
                    (k, sk, pk, ct)
                })
                .collect();
            for &(p, off, on) in $crate::conformance::golden::KEY_TRANSPORT_GOLDEN {
                for (unclassified, admitted) in [(false, off), (true, on)] {
                    let mut o = Options::default();
                    o.cnsa1_unclassified_nss = unclassified;
                    let a = admit(p, o);
                    for (k, sk, pk, ct) in &keys {
                        let refused = Err(CryptoError::NotInProfile {
                            profile: p,
                            algorithm: Algorithm::KeyTransport(*k),
                        });
                        let sealed = key_transport::encrypt(&a, pk, b"sweep");
                        let opened = key_transport::decrypt(&a, sk, ct);
                        if admitted.contains(k) {
                            assert_eq!(sealed.map(|c| c.len()), Ok(ct.len()), "{p} {o} {k:?}");
                            assert_eq!(
                                opened.map(|m| m.to_vec()),
                                Ok(b"sweep".to_vec()),
                                "{p} {o} {k:?}"
                            );
                        } else {
                            assert_eq!(sealed, refused, "{p} {o} {k:?}");
                            assert_eq!(opened.map(|m| m.to_vec()), refused, "{p} {o} {k:?}");
                        }
                    }
                }
            }
        }

        #[test]
        fn conformance_sha1_key_transport_is_refused_outside_the_lenient_profiles() {
            for p in [Profile::Preferred, Profile::Bsi, Profile::Cnsa1] {
                for unclassified in [false, true] {
                    let mut o = Options::default();
                    o.cnsa1_unclassified_nss = unclassified;
                    let a = admit(p, o);
                    for &k in KeyTransportAlgorithm::ALL
                        .iter()
                        .filter(|k| k.hash() == "sha1")
                    {
                        assert_eq!(
                            a.admit_key_transport(k),
                            Err(CryptoError::NotInProfile {
                                profile: p,
                                algorithm: Algorithm::KeyTransport(k),
                            }),
                            "{p} {o} {k:?}"
                        );
                    }
                }
            }
        }
    };
}
