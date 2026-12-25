# 0007: Peer certificate rules

## Decision

`Options::peer_certificates_match_profile` is opt-in and defaults to false. It checks peer leaf keys and every signature and issuing key on the selected validated path against the profile's cited rule. Regime profiles follow published text, not inferred intent. Exact lists remain exact; a published minimum remains a minimum. The local key rule is unchanged.

The maintainer resolved three rule derivations:

- `preferred` follows ISM-1763, ISM-1991 and ISM-1765 for leaf keys. ISM-1374 limits TLS certificate signatures to classical SHA-2 rules; an all-ML-DSA chain is refused.
- `bsi` uses TR-02102-2 2026-01 Table 12's three curve-bound ECDSA pairs and Table 14's RSA-PSS minimum of 3000 bits. PKCS#1 v1.5 is excluded after its 2025 allowance.
- `fips1403` uses the updated-approval reading: ECDSA with SHA-2, ML-DSA-87, RSA-PSS and PKCS#1 v1.5, with an even RSA modulus of at least 2048 bits under SP 800-52r2 §3.3.3. *(Amended 2026-11-20, [decision 0018](0018-chain-verification-follows-capability.md): Ed25519 is no longer in the rule; SP 800-52r2 §3.2 (p. 9), Table 3-1 (pp. 10-11) and Table 4-1 (p. 34) name RSA and ECDSA certificates only.)*

*(Amended 2026-12-23, #78: `fips1403`, `fips1402`, `cnsa1` and `bsi` also require every RSA leaf and issuer key to have an odd public exponent with 2^16 < e < 2^256, because each profile's own text does: FIPS 186-5 §5.4(e) (p. 18); FIPS 186-4 Appendix B.3.1, criterion 1(b) (p. 52); RFC 8603 §4.1 and RFC 9151 §5.2; TR-02102-1 2026-01 §5.3.1 (p. 52), whose exponent "is invertible modulo φ(n)" and so is odd. `fips1402` gets no even-length check: FIPS 140-2 IG A.14 (p. 222) lets a module verify with "all RSA modulus sizes no smaller than 2048". `unrestricted` and `preferred` cite no exponent text and are unchanged. The key descriptor for such a key is `PeerKey::RsaExponentOutOfRange`, under every profile.)*

See [profiles](../profiles.md#9-impact-of-peer-certificate-enforcement) for the complete cited rules. Certificate path signatures differ from handshake schemes: `cnsa1` permits RSA PKCS#1 v1.5 with SHA-384 on a path even for TLS 1.3. The anchor-issued child signature is checked; the anchor's self-signature is not. CRL signatures remain on the baseline list.

`resolve` puts the rule in `tls::Policy`; a hand-written policy can use `None`. Verifier builders produce owned handles with roots, revocation configuration, rule and canonical handshake-scheme identity. Strict client and server completion builders install those handles only when rule and scheme set match. Opaque or mismatched handles return `TlsError::IncompatiblePeerVerifier`. Old completion builders refuse a rule-bearing policy with `TlsError::StrictBuilderRequired`. Rule violations carry `TlsError::PeerCertificate`. The cache is bounded by the finite rule identities and canonical scheme sets, not peer certificates or roots.

*(Amended 2026-12-24, #147, [decision 0023](0023-refusing-256-bit-curves.md): a handle must also match the policy on `refuse_256_bit_curves`, or the strict builders return `TlsError::PeerVerifierCurves`, and the cache is keyed by that setting too.)*

*(Amended 2026-12-25, #74 and #75, [decision 0024](0024-client-config-and-listed-scheme-order.md): a handle must also carry the policy's scheme order, or the strict builders return `TlsError::PeerVerifierSchemeOrder`. `tls::client_config` checks a handle the same way, for a policy with or without a rule.)*

## Consequences

Mixed PKIs can continue with the default; strict deployments can enforce the cited rules. The verifier inspects the exact path selected after baseline and revocation validation. A non-compliant selected path is refused even if a compliant alternative exists. Code driving rustls directly bypasses enforcement; `crypto_provider` alone is insufficient. Adoption makes consistent policy easy. Never share server session storage or ticket keys between configurations with different peer-certificate rules: resumed sessions skip certificate verification. Default stores are isolated. Dual-signature and composite certificates are unsupported.
