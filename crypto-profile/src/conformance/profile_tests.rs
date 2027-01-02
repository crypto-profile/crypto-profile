/// The profile tests that `conformance_tests!` expands.
#[doc(hidden)]
#[macro_export]
macro_rules! __conformance_profile_tests {
    ($b:ident) => {
        mod peer_certificates {
            $crate::__conformance_peer_certificate_tests!($b);
        }
        $crate::__conformance_peer_identity_tests!($b);
        use std::sync::Arc;
        use $b::test_support::{
            Negotiated, Pki, handshake, handshake_certified, handshake_with_ca, issue,
        };
        use $b::tls::{Policy, client_builder, server_builder};
        use $b::*;
        use $b::{
            CipherSuite as C, KxGroup as K, SignatureAlgorithm as S, TlsSignatureScheme as T,
            TlsVersion as V,
        };
        use $crate::conformance::golden::{GOLDEN, expected};
        use $crate::conformance::{__peer_schemes, __unlisted_key};

        fn pq() -> Options {
            let mut o = Options::default();
            o.pq_key_exchange_required = true;
            o
        }
        const NO_GROUP: &str = "peer is incompatible: NoKxGroupsInCommon";
        const NO_SUITE: &str = "peer is incompatible: NoCipherSuitesInCommon";
        const NO_SCHEME: &str = "peer is incompatible: NoSignatureSchemesInCommon";
        const NO_TLS12: &str = "peer is incompatible: Tls12NotOfferedOrEnabled";
        const PKCS1: [u16; 3] = [0x0401, 0x0501, 0x0601];

        fn err<X>(s: &str) -> Result<X, String> {
            Err(s.to_string())
        }

        fn peer(v: V, c: C, k: &[K]) -> Policy {
            let mut p = Policy::default();
            p.versions = vec![v];
            p.cipher_suites = vec![c];
            p.kx_groups = k.to_vec();
            p.signature_schemes = __peer_schemes(MODULE);
            p
        }

        fn tls13(k: &[K]) -> Policy {
            peer(V::Tls13, C::Tls13Aes256GcmSha384, k)
        }

        fn tls12() -> Policy {
            peer(V::Tls12, C::Tls12EcdheEcdsaAes256GcmSha384, &[K::Secp384r1])
        }

        fn served(
            client: &Policy,
            server: &Resolved,
            pick: fn(Negotiated) -> u16,
        ) -> Result<u16, String> {
            let key = if server.keys.contains(&S::EcdsaP384Sha384) {
                S::EcdsaP384Sha384
            } else {
                server.keys[0]
            };
            handshake_certified(client, server, key).map(pick)
        }

        fn pkcs1(client: &Resolved, v: V) -> Policy {
            let mut p = client.tls.clone();
            p.versions.retain(|x| *x == v);
            p.signature_schemes.retain(|t| PKCS1.contains(&t.iana()));
            p
        }

        fn has_pkcs1(r: &Resolved) -> bool {
            r.tls
                .signature_schemes
                .iter()
                .any(|t| PKCS1.contains(&t.iana()))
        }

        fn admitted(p: Profile, o: Options) -> Option<Resolved> {
            match (resolve(p, o), expected(MODULE, p, o)) {
                (Ok(r), Ok(_)) => Some(r),
                (got, want) => {
                    assert_eq!(got.err(), want.err(), "{p} {o}");
                    None
                }
            }
        }

        fn open_peer() -> Resolved {
            let s = Profile::Unrestricted.spec();
            let on = |a: Algorithm| capability(MODULE, a).available;
            let mut r = resolve(Profile::Unrestricted, Options::default()).unwrap();
            r.profile = Profile::Unrestricted;
            r.options = Options::default();
            r.excluded = expected(MODULE, Profile::Unrestricted, Options::default())
                .unwrap()
                .excluded
                .to_vec();
            r.tls = Policy::default();
            r.tls.versions = s
                .versions
                .iter()
                .copied()
                .filter(|x| on(Algorithm::Protocol(*x)))
                .collect();
            r.tls.cipher_suites = s
                .cipher_suites
                .iter()
                .copied()
                .filter(|x| on(Algorithm::Cipher(*x)))
                .collect();
            r.tls.kx_groups = s
                .kx_groups
                .iter()
                .copied()
                .filter(|x| on(Algorithm::Kx(*x)))
                .collect();
            r.tls.signature_schemes = s
                .signature_schemes
                .iter()
                .copied()
                .filter(|x| on(Algorithm::Scheme(*x)))
                .collect();
            r.keys = s
                .key_algorithms
                .iter()
                .copied()
                .filter(|x| on(Algorithm::Signature(*x)))
                .collect();
            r
        }

        fn verifies(client: &Policy, key: S) -> Result<u16, String> {
            handshake(client, &open_peer().tls, key).map(|n| n.scheme.iana())
        }

        #[test]
        fn the_open_peer_is_unrestricted_where_it_resolves() {
            if let Some(u) = admitted(Profile::Unrestricted, Options::default()) {
                assert_eq!(open_peer(), u);
            }
        }

        #[test]
        fn the_on_demand_self_test_matches_the_module_line() {
            match MODULE.line {
                ModuleLine::AwsLcFips4 => assert_eq!($b::fips::self_test(), Ok(())),
                ModuleLine::AwsLcFips3 => {
                    assert_eq!($b::fips::self_test(), Err(CryptoError::SelfTestUnavailable))
                }
                other => panic!("{other:?}: no expected self-test outcome"),
            }
        }

        #[test]
        fn resolve_matches_the_golden_tables() {
            let (mut compared, mut refused) = (0, 0);
            for &p in Profile::ALL {
                for pq in [false, true] {
                    let mut options = Options::default();
                    options.pq_key_exchange_required = pq;
                    let got = resolve(p, options);
                    match expected(MODULE, p, options) {
                        Err(e) => {
                            assert_eq!(got, Err(e), "{p} {options}");
                            refused += 1;
                        }
                        Ok(g) => {
                            let r = got.expect("the profile resolves");
                            assert_eq!(
                                r.tls.versions.iter().map(|x| x.iana()).collect::<Vec<_>>(),
                                g.versions,
                                "{p} {options}"
                            );
                            assert_eq!(
                                r.tls
                                    .cipher_suites
                                    .iter()
                                    .map(|x| x.iana())
                                    .collect::<Vec<_>>(),
                                g.suites,
                                "{p} {options}"
                            );
                            assert_eq!(
                                r.tls.kx_groups.iter().map(|x| x.iana()).collect::<Vec<_>>(),
                                g.groups,
                                "{p} {options}"
                            );
                            assert_eq!(
                                r.tls
                                    .signature_schemes
                                    .iter()
                                    .map(|x| x.iana())
                                    .collect::<Vec<_>>(),
                                g.schemes,
                                "{p} {options}"
                            );
                            assert_eq!(
                                r.keys.iter().map(|x| x.as_str()).collect::<Vec<_>>(),
                                g.keys,
                                "{p} {options}"
                            );
                            assert_eq!(r.excluded, g.excluded, "{p} {options}");
                            compared += 1;
                        }
                    }
                }
            }
            assert_eq!(compared + refused, GOLDEN.len());
            assert_eq!(
                compared,
                GOLDEN
                    .iter()
                    .filter(|g| {
                        let mut options = Options::default();
                        options.pq_key_exchange_required = g.pq;
                        expected(MODULE, g.profile, options).is_ok()
                    })
                    .count()
            );
        }

        #[test]
        fn refusing_256_bit_curves_takes_exactly_those_from_the_golden_tables() {
            const GROUPS: [u16; 2] = [0x0017, 0x001d];
            const SCHEMES: [u16; 2] = [0x0403, 0x0807];
            const KEYS: [&str; 2] = ["ecdsa-p256-sha256", "ed25519"];
            fn less<X: Copy + PartialEq>(xs: &[X], gone: &[X]) -> Vec<X> {
                xs.iter().copied().filter(|x| !gone.contains(x)).collect()
            }
            for g in GOLDEN {
                let mut off = Options::default();
                off.pq_key_exchange_required = g.pq;
                let mut on = off;
                on.refuse_256_bit_curves = true;
                let p = g.profile;
                let got = resolve(p, on);
                let g = match expected(MODULE, p, off) {
                    Ok(g) => g,
                    Err(e) => {
                        let (_, _, family) = $crate::conformance::__empty_profile(&e).unwrap();
                        assert_eq!(
                            $crate::conformance::__empty_profile(&got.unwrap_err()),
                            Some((p, on, family)),
                            "{p} {on}"
                        );
                        continue;
                    }
                };
                if p == Profile::Kcmvp {
                    assert_eq!(
                        $crate::conformance::__empty_profile(&got.unwrap_err()),
                        Some((p, on, Family::KeyAlgorithm)),
                        "{p} {on}"
                    );
                    continue;
                }
                let r = got.unwrap();
                let iana = |xs: Vec<u16>, want: Vec<u16>| assert_eq!(xs, want, "{p} {on}");
                iana(
                    r.tls.versions.iter().map(|x| x.iana()).collect(),
                    g.versions.to_vec(),
                );
                iana(
                    r.tls.cipher_suites.iter().map(|x| x.iana()).collect(),
                    g.suites.to_vec(),
                );
                iana(
                    r.tls.kx_groups.iter().map(|x| x.iana()).collect(),
                    less(g.groups, &GROUPS),
                );
                iana(
                    r.tls.signature_schemes.iter().map(|x| x.iana()).collect(),
                    less(g.schemes, &SCHEMES),
                );
                assert_eq!(
                    r.keys.iter().map(|x| x.as_str()).collect::<Vec<_>>(),
                    less(g.keys, &KEYS),
                    "{p} {on}"
                );
                assert_eq!(r.excluded, g.excluded, "{p} {on}");
            }
        }

        #[test]
        fn a_p256_ca_is_refused_where_256_bit_curves_are() {
            for &p in Profile::ALL {
                for refuse in [false, true] {
                    let mut o = Options::default();
                    o.refuse_256_bit_curves = refuse;
                    let Ok(r) = resolve(p, o) else { continue };
                    if !r.keys.contains(&S::EcdsaP384Sha384) {
                        continue;
                    }
                    let got = handshake_with_ca(
                        &r.tls,
                        &open_peer().tls,
                        S::EcdsaP256Sha256,
                        S::EcdsaP384Sha384,
                    );
                    assert_eq!(got.is_err(), refuse, "{p} {got:?}");
                }
            }
        }

        #[test]
        fn unrestricted_vs_fips1403() {
            let d = Options::default();
            let (u, f) = (
                admitted(Profile::Unrestricted, d),
                admitted(Profile::Fips1403, d),
            );
            let x25519 = tls13(&[K::X25519]);
            let chacha = peer(V::Tls13, C::Tls13Chacha20Poly1305Sha256, &[K::Secp384r1]);
            if let Some(u) = &u {
                assert_eq!(served(&x25519, u, |n| n.kx.iana()), Ok(0x001D));
                assert_eq!(served(&chacha, u, |n| n.suite.iana()), Ok(0x1303));
                assert_eq!(verifies(&u.tls, S::Ed25519), Ok(0x0807));
            }
            if let Some(f) = &f {
                assert_eq!(served(&x25519, f, |n| n.kx.iana()), err(NO_GROUP));
                assert_eq!(served(&chacha, f, |n| n.suite.iana()), err(NO_SUITE));
                assert_eq!(verifies(&f.tls, S::Ed25519), err(NO_SCHEME));
            }
        }

        #[test]
        fn fips1403_vs_fips1402() {
            let d = Options::default();
            let (a, b) = (
                admitted(Profile::Fips1403, d),
                admitted(Profile::Fips1402, d),
            );
            if let Some(a) = &a {
                for (group, cp) in [(K::MlKem1024, 0x0202), (K::X25519MlKem768, 0x11EC)] {
                    assert_eq!(served(&tls13(&[group]), a, |n| n.kx.iana()), Ok(cp));
                }
                assert_eq!(
                    a.admit_key(S::Ed25519),
                    Err(CryptoError::KeyNotInProfile {
                        profile: Profile::Fips1403,
                        algorithm: S::Ed25519,
                    })
                );
                if MODULE.line == ModuleLine::AwsLcFips4 {
                    assert_eq!(a.admit_key(S::MlDsa87), Ok(()));
                    assert_eq!(verifies(&a.tls, S::MlDsa87), Ok(0x0906));
                } else {
                    assert_eq!(
                        a.admit_key(S::MlDsa87),
                        Err(CryptoError::KeyNotInProfile {
                            profile: Profile::Fips1403,
                            algorithm: S::MlDsa87,
                        })
                    );
                    assert_eq!(
                        verifies(&a.tls, S::MlDsa87),
                        __unlisted_key(MODULE, S::MlDsa87, NO_SCHEME)
                    );
                }
                assert_eq!(verifies(&a.tls, S::Ed25519), err(NO_SCHEME));
            }
            if let Some(b) = &b {
                for (group, _) in [(K::MlKem1024, 0x0202), (K::X25519MlKem768, 0x11EC)] {
                    assert_eq!(served(&tls13(&[group]), b, |n| n.kx.iana()), err(NO_GROUP));
                }
                for key in [S::Ed25519, S::MlDsa87] {
                    assert_eq!(
                        b.admit_key(key),
                        Err(CryptoError::KeyNotInProfile {
                            profile: Profile::Fips1402,
                            algorithm: key
                        })
                    );
                }
                assert_eq!(
                    verifies(&b.tls, S::MlDsa87),
                    __unlisted_key(MODULE, S::MlDsa87, NO_SCHEME)
                );
                assert_eq!(verifies(&b.tls, S::Ed25519), err(NO_SCHEME));
            }
        }

        #[test]
        fn preferred_vs_fips1403() {
            let d = Options::default();
            let (p, f) = (
                admitted(Profile::Preferred, d),
                admitted(Profile::Fips1403, d),
            );
            if let Some(f) = &f {
                assert_eq!(served(&tls12(), f, |n| n.version.iana()), Ok(0x0303));
                assert_eq!(verifies(&f.tls, S::Ed25519), err(NO_SCHEME));
                assert_eq!(
                    f.admit_key(S::Ed25519),
                    Err(CryptoError::KeyNotInProfile {
                        profile: Profile::Fips1403,
                        algorithm: S::Ed25519,
                    })
                );
                assert_eq!(f.admit_key(S::Rsa2048Sha384), Ok(()));
                assert_eq!(verifies(&pkcs1(f, V::Tls12), S::Rsa3072Sha384), Ok(0x0601));
            }
            if let Some(p) = &p {
                assert_eq!(served(&tls12(), p, |n| n.version.iana()), err(NO_TLS12));
                assert_eq!(verifies(&p.tls, S::Ed25519), err(NO_SCHEME));
                for key in [S::Ed25519, S::Rsa2048Sha384] {
                    assert_eq!(
                        p.admit_key(key),
                        Err(CryptoError::KeyNotInProfile {
                            profile: Profile::Preferred,
                            algorithm: key
                        })
                    );
                }
                assert!(!has_pkcs1(p));
            }
        }

        #[test]
        fn cnsa2_vs_cnsa1() {
            let d = Options::default();
            let (two, one) = (admitted(Profile::Cnsa2, d), admitted(Profile::Cnsa1, d));
            let mlkem = tls13(&[K::MlKem1024]);
            let p384 = tls13(&[K::Secp384r1]);
            if let Some(two) = &two {
                assert_eq!(served(&mlkem, two, |n| n.kx.iana()), Ok(0x0202));
                assert_eq!(served(&p384, two, |n| n.kx.iana()), err(NO_GROUP));
                assert_eq!(verifies(&two.tls, S::MlDsa87), Ok(0x0906));
                assert_eq!(two.admit_key(S::MlDsa87), Ok(()));
                assert_eq!(served(&tls12(), two, |n| n.version.iana()), err(NO_TLS12));
            }
            if let Some(one) = &one {
                assert_eq!(served(&mlkem, one, |n| n.kx.iana()), err(NO_GROUP));
                assert_eq!(served(&p384, one, |n| n.kx.iana()), Ok(0x0018));
                assert_eq!(
                    verifies(&one.tls, S::MlDsa87),
                    __unlisted_key(MODULE, S::MlDsa87, NO_SCHEME)
                );
                assert_eq!(
                    one.admit_key(S::MlDsa87),
                    Err(CryptoError::KeyNotInProfile {
                        profile: Profile::Cnsa1,
                        algorithm: S::MlDsa87
                    })
                );
                assert_eq!(served(&tls12(), one, |n| n.version.iana()), Ok(0x0303));
            }
        }

        #[test]
        fn cnsa1_vs_fips1402() {
            let d = Options::default();
            let (one, f) = (admitted(Profile::Cnsa1, d), admitted(Profile::Fips1402, d));
            let p256 = tls13(&[K::Secp256r1]);
            let aes128 = peer(V::Tls13, C::Tls13Aes128GcmSha256, &[K::Secp384r1]);
            if let Some(f) = &f {
                assert_eq!(served(&p256, f, |n| n.kx.iana()), Ok(0x0017));
                assert_eq!(served(&aes128, f, |n| n.suite.iana()), Ok(0x1301));
                assert_eq!(f.admit_key(S::Rsa2048Sha384), Ok(()));
            }
            if let Some(one) = &one {
                assert_eq!(served(&p256, one, |n| n.kx.iana()), err(NO_GROUP));
                assert_eq!(served(&aes128, one, |n| n.suite.iana()), err(NO_SUITE));
                assert_eq!(
                    one.admit_key(S::Rsa2048Sha384),
                    Err(CryptoError::KeyNotInProfile {
                        profile: Profile::Cnsa1,
                        algorithm: S::Rsa2048Sha384
                    })
                );
                assert_eq!(
                    verifies(&pkcs1(one, V::Tls12), S::Rsa3072Sha384),
                    Ok(0x0501)
                );
            }
        }

        #[test]
        fn bsi_vs_fips1402() {
            let d = Options::default();
            let (b, f) = (admitted(Profile::Bsi, d), admitted(Profile::Fips1402, d));
            if let Some(f) = &f {
                assert_eq!(f.admit_key(S::Rsa3072Sha384), Ok(()));
                assert_eq!(verifies(&pkcs1(f, V::Tls12), S::Rsa3072Sha384), Ok(0x0601));
                assert!(has_pkcs1(f));
            }
            if let Some(b) = &b {
                assert_eq!(
                    b.admit_key(S::Rsa3072Sha384),
                    Err(CryptoError::KeyNotInProfile {
                        profile: Profile::Bsi,
                        algorithm: S::Rsa3072Sha384
                    })
                );
                assert!(!has_pkcs1(b));
            }
        }

        #[test]
        fn bsi_vs_preferred() {
            let d = Options::default();
            let (b, p) = (admitted(Profile::Bsi, d), admitted(Profile::Preferred, d));
            let hybrid = tls13(&[K::X25519MlKem768]);
            if let Some(b) = &b {
                assert_eq!(served(&tls12(), b, |n| n.version.iana()), Ok(0x0303));
                assert_eq!(served(&hybrid, b, |n| n.kx.iana()), err(NO_GROUP));
                assert_eq!(
                    verifies(&b.tls, S::MlDsa87),
                    __unlisted_key(MODULE, S::MlDsa87, NO_SCHEME)
                );
                assert_eq!(
                    b.admit_key(S::MlDsa87),
                    Err(CryptoError::KeyNotInProfile {
                        profile: Profile::Bsi,
                        algorithm: S::MlDsa87
                    })
                );
            }
            if let Some(p) = &p {
                assert_eq!(served(&tls12(), p, |n| n.version.iana()), err(NO_TLS12));
                assert_eq!(served(&hybrid, p, |n| n.kx.iana()), Ok(0x11EC));
                if MODULE.line == ModuleLine::AwsLcFips4 {
                    assert_eq!(verifies(&p.tls, S::MlDsa87), Ok(0x0906));
                    assert_eq!(p.admit_key(S::MlDsa87), Ok(()));
                } else {
                    assert_eq!(
                        verifies(&p.tls, S::MlDsa87),
                        __unlisted_key(MODULE, S::MlDsa87, NO_SCHEME)
                    );
                    assert_eq!(
                        p.admit_key(S::MlDsa87),
                        Err(CryptoError::KeyNotInProfile {
                            profile: Profile::Preferred,
                            algorithm: S::MlDsa87,
                        })
                    );
                }
            }
        }

        #[test]
        fn a_tls13_pkcs1_only_policy_is_refused_at_build() {
            if let Some(f) = admitted(Profile::Fips1403, Options::default()) {
                assert_eq!(
                    tls::crypto_provider(&pkcs1(&f, V::Tls13)).err(),
                    Some(CryptoError::PolicyVersionUnusable {
                        version: V::Tls13,
                        family: Family::SignatureScheme
                    })
                );
            }
        }

        #[test]
        fn setting_a_policys_versions_narrows_it_and_never_widens_it() {
            let refused = |t: &Policy| {
                let e = tls::crypto_provider(t).err();
                assert_eq!(server_builder(t).err(), e);
                assert_eq!(client_builder(t).err(), e);
                e
            };
            for &p in Profile::ALL {
                let Some(r) = admitted(p, Options::default()) else {
                    continue;
                };
                for &v in V::ALL {
                    let mut only = r.tls.clone();
                    only.versions = vec![v];
                    if r.tls.versions.contains(&v) {
                        let want: Vec<u16> = r
                            .tls
                            .cipher_suites
                            .iter()
                            .filter(|c| c.version() == v)
                            .map(|c| c.iana())
                            .collect();
                        let got: Vec<u16> = tls::crypto_provider(&only)
                            .unwrap()
                            .cipher_suites
                            .iter()
                            .map(|c| u16::from(c.suite()))
                            .collect();
                        assert_eq!(got, want, "{p} {v:?}");
                        assert_eq!(refused(&only), None, "{p} {v:?}");
                    } else {
                        assert_eq!(
                            refused(&only),
                            Some(CryptoError::PolicyEmpty(Family::CipherSuite)),
                            "{p} {v:?}"
                        );
                        let mut wider = r.tls.clone();
                        wider.versions.push(v);
                        assert_eq!(
                            refused(&wider),
                            Some(CryptoError::PolicyVersionUnusable {
                                version: v,
                                family: Family::CipherSuite
                            }),
                            "{p} {v:?}"
                        );
                    }
                }
                let mut none = r.tls.clone();
                none.versions.clear();
                assert_eq!(
                    refused(&none),
                    Some(CryptoError::PolicyEmpty(Family::Version)),
                    "{p}"
                );
            }
        }

        #[test]
        fn a_server_narrowed_to_tls13_refuses_a_tls12_client() {
            if let Some(mut f) = admitted(Profile::Fips1403, Options::default()) {
                assert_eq!(served(&tls12(), &f, |n| n.version.iana()), Ok(0x0303));
                f.tls.versions = vec![V::Tls13];
                assert_eq!(served(&tls12(), &f, |n| n.version.iana()), err(NO_TLS12));
                let client = tls13(&[K::Secp384r1]);
                assert_eq!(served(&client, &f, |n| n.version.iana()), Ok(0x0304));
            }
        }

        #[test]
        fn every_resolved_profile_builds_a_provider() {
            for &p in Profile::ALL {
                for (pq, peer) in [(false, false), (true, false), (false, true), (true, true)] {
                    let mut o = Options::default();
                    o.pq_key_exchange_required = pq;
                    o.peer_certificates_match_profile = peer;
                    if let Some(r) = admitted(p, o) {
                        assert_eq!(tls::crypto_provider(&r.tls).err(), None, "{p} {o}");
                    }
                }
            }
        }

        #[test]
        fn preferred_with_the_option_refuses_a_classical_only_peer() {
            if let Some(p) = admitted(Profile::Preferred, pq()) {
                let classical = tls13(&[K::Secp384r1, K::Secp256r1, K::X25519]);
                assert_eq!(served(&classical, &p, |n| n.kx.iana()), err(NO_GROUP));
                let hybrid = tls13(&[K::Secp256r1MlKem768]);
                assert_eq!(served(&hybrid, &p, |n| n.kx.iana()), Ok(0x11EB));
            }
        }

        #[test]
        fn kcmvp_serves_tls13_on_its_two_groups_only() {
            let Some(k) = admitted(Profile::Kcmvp, Options::default()) else {
                panic!("kcmvp resolves on every module");
            };
            let kx = |n: Negotiated| n.kx.iana();
            assert_eq!(served(&tls13(&[K::Secp256r1MlKem768]), &k, kx), Ok(0x11EB));
            assert_eq!(served(&tls13(&[K::Secp256r1]), &k, kx), Ok(0x0017));
            let aes128 = peer(V::Tls13, C::Tls13Aes128GcmSha256, &[K::Secp256r1]);
            assert_eq!(served(&aes128, &k, |n| n.suite.iana()), Ok(0x1301));
            for g in [
                K::Secp384r1,
                K::X25519,
                K::X25519MlKem768,
                K::Secp384r1MlKem1024,
                K::MlKem1024,
            ] {
                assert_eq!(served(&tls13(&[g]), &k, kx), err(NO_GROUP), "{g:?}");
            }
            let chacha = peer(V::Tls13, C::Tls13Chacha20Poly1305Sha256, &[K::Secp256r1]);
            assert_eq!(served(&chacha, &k, |n| n.suite.iana()), err(NO_SUITE));
            let tls12 = peer(V::Tls12, C::Tls12EcdheEcdsaAes256GcmSha384, &[K::Secp256r1]);
            assert_eq!(served(&tls12, &k, |n| n.version.iana()), err(NO_TLS12));
        }

        #[test]
        fn kcmvp_with_the_option_refuses_a_classical_only_peer() {
            let Some(k) = admitted(Profile::Kcmvp, pq()) else {
                panic!("kcmvp resolves with the option on every module");
            };
            let kx = |n: Negotiated| n.kx.iana();
            assert_eq!(served(&tls13(&[K::Secp256r1]), &k, kx), err(NO_GROUP));
            assert_eq!(served(&tls13(&[K::Secp256r1MlKem768]), &k, kx), Ok(0x11EB));
        }

        #[test]
        fn cnsa2_with_the_option_is_cnsa2() {
            let (a, b) = (
                admitted(Profile::Cnsa2, Options::default()),
                admitted(Profile::Cnsa2, pq()),
            );
            if let (Some(a), Some(b)) = (a, b) {
                assert_eq!((a.tls, a.keys), (b.tls, b.keys));
            }
        }

        #[test]
        fn the_option_refuses_a_tls12_peer() {
            if let Some(f) = admitted(Profile::Fips1403, pq()) {
                assert_eq!(served(&tls12(), &f, |n| n.version.iana()), err(NO_TLS12));
            }
        }

        #[test]
        fn the_option_removes_the_pkcs1_schemes() {
            for p in [Profile::Unrestricted, Profile::Fips1403] {
                if let Some(r) = admitted(p, Options::default()) {
                    assert!(has_pkcs1(&r), "{p}");
                }
                if let Some(r) = admitted(p, pq()) {
                    assert!(!has_pkcs1(&r), "{p}");
                }
            }
        }

        #[test]
        fn profiles_mix_per_connection_in_one_process() {
            let d = Options::default();
            let (p, f) = (
                admitted(Profile::Preferred, d),
                admitted(Profile::Fips1402, d),
            );
            let cp = |n: Negotiated| {
                (
                    n.version.iana(),
                    n.suite.iana(),
                    n.kx.iana(),
                    n.scheme.iana(),
                )
            };
            std::thread::scope(|s| {
                let a = p
                    .as_ref()
                    .zip(f.as_ref())
                    .map(|(p, f)| s.spawn(move || handshake(&f.tls, &p.tls, S::EcdsaP384Sha384)));
                let b = f
                    .as_ref()
                    .map(|f| s.spawn(move || handshake(&f.tls, &f.tls, S::Rsa3072Sha384)));
                let c = p
                    .as_ref()
                    .map(|p| s.spawn(move || handshake(&p.tls, &p.tls, S::MlDsa87)));
                if let Some(a) = a {
                    assert_eq!(
                        a.join().unwrap().map(cp),
                        Ok((0x0304, 0x1302, 0x0018, 0x0503))
                    );
                }
                if let Some(b) = b {
                    assert_eq!(
                        b.join().unwrap().map(cp),
                        Ok((0x0304, 0x1302, 0x0018, 0x0806))
                    );
                }
                if let Some(c) = c {
                    assert_eq!(
                        c.join().unwrap().map(cp),
                        if MODULE.line == ModuleLine::AwsLcFips4 {
                            Ok((0x0304, 0x1302, 0x0202, 0x0906))
                        } else {
                            Err(CryptoError::Unavailable(Algorithm::Signature(S::MlDsa87))
                                .to_string())
                        }
                    );
                }
            });
        }

        #[test]
        fn rustls_classifies_every_profile_but_unrestricted_as_fips() {
            for &p in Profile::ALL {
                let Some(r) = admitted(p, Options::default()) else {
                    continue;
                };
                let fips = match p {
                    Profile::Unrestricted => false,
                    Profile::Preferred
                    | Profile::Cnsa2
                    | Profile::Cnsa1
                    | Profile::Bsi
                    | Profile::Fips1403
                    | Profile::Fips1402
                    | Profile::Kcmvp => true,
                    _ => panic!("{p}: no expected FIPS classification"),
                };
                let cfg = client_builder(&r.tls)
                    .unwrap()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth();
                assert_eq!((cfg.fips(), cfg.require_ems), (fips, fips), "{p}");
                assert_eq!(
                    $b::fips::assert_fips_client_config(&cfg).is_ok(),
                    fips,
                    "{p}"
                );
                let srv = server_builder(&r.tls)
                    .unwrap()
                    .with_no_client_auth()
                    .with_cert_resolver(
                        Arc::new(rustls::server::ResolvesServerCertUsingSni::new()),
                    );
                assert_eq!((srv.fips(), srv.require_ems), (fips, fips), "{p}");
                assert_eq!(
                    $b::fips::assert_fips_server_config(&srv).is_ok(),
                    fips,
                    "{p}"
                );
            }
        }

        #[test]
        fn a_profile_does_not_restrict_the_chain_signature_the_module_approves() {
            let Some(f) = admitted(Profile::Fips1402, Options::default()) else {
                return;
            };
            if MODULE
                == (Module {
                    line: ModuleLine::AwsLcFips3,
                    linkage: Linkage::Static,
                })
            {
                let pki =
                    $b::test_support::peer_certificate_pki(S::Ed25519, None, S::EcdsaP384Sha384)
                        .unwrap();
                let (client, server) =
                    $b::test_support::peer_certificate_configs(&f.tls, false, &pki).unwrap();
                let result = $b::test_support::drive_typed(client, server);
                let Err((
                    false,
                    rustls::Error::InvalidCertificate(
                        rustls::CertificateError::UnsupportedSignatureAlgorithmContext {
                            signature_algorithm_id,
                            ..
                        },
                    ),
                )) = result
                else {
                    panic!("{result:?}");
                };
                assert_eq!(
                    signature_algorithm_id,
                    rustls::pki_types::alg_id::ED25519.as_ref()
                );
            } else {
                let n = handshake_with_ca(&f.tls, &open_peer().tls, S::Ed25519, S::EcdsaP384Sha384)
                    .unwrap();
                assert_eq!(n.scheme.iana(), 0x0503);
            }
        }

        #[test]
        fn cnsa1_signs_only_with_a_scheme_it_lists() {
            let one = admitted(Profile::Cnsa1, Options::default());
            let mut permissive = tls13(&[K::Secp384r1]);
            permissive.signature_schemes = vec![T::RsaPssSha512, T::RsaPssSha384];
            let mut outside = tls13(&[K::Secp384r1]);
            outside.signature_schemes = vec![T::RsaPssSha512, T::RsaPssSha256];
            let scheme = |client: &Policy, server: &Policy| {
                handshake(client, server, S::Rsa3072Sha384).map(|n| n.scheme.iana())
            };
            if let Some(one) = &one {
                assert_eq!(scheme(&permissive, &one.tls), Ok(0x0805));
                assert_eq!(scheme(&outside, &one.tls), err(NO_SCHEME));
            }
            assert_eq!(scheme(&outside, &open_peer().tls), Ok(0x0806));
        }

        #[test]
        fn a_certified_key_signs_only_with_a_scheme_the_profile_lists() {
            let one = admitted(Profile::Cnsa1, Options::default());
            let mut permissive = tls13(&[K::Secp384r1]);
            permissive.signature_schemes = vec![T::RsaPssSha512, T::RsaPssSha384];
            let mut outside = tls13(&[K::Secp384r1]);
            outside.signature_schemes = vec![T::RsaPssSha512, T::RsaPssSha256];
            let scheme = |client: &Policy, server: &Resolved| {
                handshake_certified(client, server, S::Rsa3072Sha384).map(|n| n.scheme.iana())
            };
            if let Some(one) = &one {
                assert_eq!(scheme(&permissive, one), Ok(0x0805));
                assert_eq!(scheme(&outside, one), err(NO_SCHEME));
            }
            assert_eq!(scheme(&outside, &open_peer()), Ok(0x0806));
        }

        #[test]
        fn certified_key_refuses_a_key_the_profile_does_not_admit() -> Result<(), CryptoError> {
            let d = Options::default();
            let made = |p: Profile, k: S| -> Result<Pki, CryptoError> {
                let key = tls::CertificateKey::generate(&resolve(p, d)?, k)?;
                Ok(issue(S::EcdsaP384Sha384, key).unwrap())
            };
            let p384 = made(Profile::Preferred, S::EcdsaP384Sha384)?;
            if let Some(two) = admitted(Profile::Cnsa2, d) {
                assert_eq!(
                    two.certified_key(p384.chain.clone(), &p384.key).err(),
                    Some(CryptoError::KeyNotInProfile {
                        profile: Profile::Cnsa2,
                        algorithm: S::EcdsaP384Sha384
                    })
                );
            }
            if let Some(one) = admitted(Profile::Cnsa1, d) {
                let p256 = made(Profile::Bsi, S::EcdsaP256Sha256)?;
                assert_eq!(
                    one.certified_key(p256.chain.clone(), &p256.key).err(),
                    Some(CryptoError::KeyNotInProfile {
                        profile: Profile::Cnsa1,
                        algorithm: S::EcdsaP256Sha256
                    })
                );
                assert!(one.certified_key(p384.chain.clone(), &p384.key).is_ok());
                let other = made(Profile::Cnsa1, S::EcdsaP384Sha384)?;
                for c in [p384.chain.clone(), vec![]] {
                    assert_eq!(
                        one.certified_key(c, &other.key).err(),
                        Some(CryptoError::Tls(TlsError::KeyMismatch))
                    );
                }
            }
            Ok(())
        }

        #[test]
        fn every_tls_key_has_a_governed_route_to_certified_key() -> Result<(), CryptoError> {
            let d = Options::default();
            let mut outside = Vec::new();
            for &p in Profile::ALL {
                let Some(r) = admitted(p, d) else { continue };
                let own = admit(p, d);
                for &k in &r.keys {
                    if !own.signatures().contains(&k) {
                        outside.push((p, k));
                    }
                    let key = tls::CertificateKey::generate(&r, k)?;
                    csr::generate_csr(&key, &csr::CsrParams::default())?;
                    let pki = issue(S::EcdsaP384Sha384, key).unwrap();
                    assert!(
                        r.certified_key(pki.chain.clone(), &pki.key).is_ok(),
                        "{p} {k}"
                    );
                }
            }
            assert_eq!(
                outside,
                [
                    (Profile::Preferred, S::EcdsaP521Sha384),
                    (Profile::Bsi, S::EcdsaP384Sha384),
                    (Profile::Bsi, S::EcdsaP256Sha256),
                    (Profile::Bsi, S::EcdsaP521Sha512),
                    (Profile::Fips1403, S::EcdsaP521Sha384),
                ]
            );
            Ok(())
        }
    };
}
