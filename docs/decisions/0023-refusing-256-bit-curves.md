# 0023: An option to refuse 256-bit elliptic curves

Date: 2026-12-24. Status: accepted. Amends [decision 0007](0007-peer-certificate-rules.md), [decision 0009](0009-peer-identity-check.md) and [decision 0018](0018-chain-verification-follows-capability.md).

## Context

#147. In December 2026 three organizations published notices about elliptic curves or their timeline (links in [sources](../sources.md)):

- **Chrome Root Program, 4 December 2026.** From 15 March 2027 Chrome blocks public TLS chains in which any CA key is ECDSA P-256. Subscriber keys are not affected at this time. The notice says the date may move earlier or the rule widen.
- **BSI, 15 December 2026, updated 18 December.** It advises replacing 256-bit curves promptly, as a precaution, with curves of at least 384 bits. It says the results behind the advice are not scientifically validated, and that it sees no acute danger.
- **NIST, 3 December 2026.** A revised, more aggressive deprecation timeline will follow. The statement names no curve.

**No break of P-256, X25519 or Ed25519 is published, and no text a profile follows has changed.** So no profile changes. `cnsa1` and `cnsa2` admit none of the three. The other five profiles admit P-256, and a deployment that wanted to stop using it had to write its own policy. That policy would not have been enough: certificate chains are verified with every algorithm the module does not refuse, whatever the policy (decision 0018), and in TLS 1.2 a signature scheme does not fix the curve, so the provider's `ecdsa_secp384r1_sha384` and `ecdsa_secp521r1_sha512` entries also verify signatures by a P-256 key.

## Decision

**`Options::refuse_256_bit_curves`, off by default, under any profile.** It is a deployment's precaution, not a reading of any profile's text. It removes:

- the TLS groups `secp256r1` and `x25519`;
- the TLS schemes `ecdsa_secp256r1_sha256` and `ed25519`, and the P-256 and Ed25519 TLS keys;
- outside TLS, ECDH on P-256 and X25519, and ECDSA P-256 (DER and fixed-width) and Ed25519 signatures.

It only narrows. An entry it removes is not listed in `excluded`, which records what the module line lacks.

**Peer certificates are covered by the option itself (maintainer, 2026-12-24),** without `peer_certificates_match_profile`. A handshake fails when the peer's own key is P-256 or Ed25519, or when a key on one of those curves signed anything on the verified path, the trust anchor's key included.

**It is enforced in the provider's verification tables.** `Policy::refuse_256_bit_curves` carries the option, and the provider built from such a policy has no verifier for a P-256 or Ed25519 key, in its chain list or in any scheme's entry. Every configuration built from the policy uses those tables, including rustls's own WebPKI verifiers when they are built on that provider (`with_root_certificates`, `builder_with_provider`). A certificate rule (decision 0007) would reach only the strict builders. The option adds no rule, so it combines with `peer_certificates_match_profile`.

**Contradictions are refused.** A hand-written policy that sets the field and names a refused group or scheme is `CryptoError::PolicyRefusesCurve`, wherever the policy enters. The strict builders refuse a verifier handle whose setting differs from the policy's, with `TlsError::PeerVerifierCurves`. That check is separate from `PeerVerifierIdentity`, which is unchanged.

**Hybrid groups stay.** X25519MLKEM768 and SecP256r1MLKEM768 have a 256-bit component, and ML-KEM-768 protects the exchange too. `tls::KEY_SHARES` sends a hybrid's classical share only when the policy lists that group, so with the option on it sends none for these two.

## Residuals

1. **Server resumption.** A resumed session is not verified again. A server that shares session storage or ticket keys with a configuration that has the option off, or that keeps them when the option is turned on, resumes a session with a client whose certificate it would now refuse. In TLS 1.2 a resumed session also keeps the secret of the original key exchange, which may have been X25519 or P-256, with or without client authentication. Use new storage and new ticket keys. A client is not affected: rustls 0.23.49 resumes a stored session only under the verifier that made it (`rustls-0.23.49/src/msgs/persist.rs:273-297`).
2. **A verifier or a signing key from elsewhere.** Only the strict builders compare the settings, and only the verifier's. On a `client_builder` or `server_builder` from a policy with the option on, a verifier built from a policy with it off, or built by rustls on the process-default provider (`WebPkiServerVerifier::builder`, `WebPkiClientVerifier::builder`), still accepts these keys. On any builder, a `CertifiedKey` or signing key made under a policy with the option off, and installed through a certificate resolver, still signs with a P-256 or Ed25519 key. Build the verifier, the key and the configuration from one policy. A custom verifier is its author's. *(Amended 2026-12-25, #75, [decision 0024](0024-client-config-and-listed-scheme-order.md): `tls::client_config` compares the verifier's setting too, but not that of the policy its `identity` was loaded under.)*
3. **Optional client authentication.** With `allow_unauthenticated`, a client whose only certificate is refused sends none, and is admitted as anonymous.
4. **The path check alone.** A verifier's `verify_server_cert` or `verify_client_cert` refuses the issuers' keys but not a P-256 or Ed25519 leaf key; the handshake-signature check refuses that. Code that calls only the first is not covered for the leaf.
5. **Certificates that sign nothing.** A P-256 trust anchor or intermediate that is not on the verified path is not refused.
6. **This side's own chain.** `Resolved::certified_key` checks this side's key, not the keys of the CAs that signed its chain. A peer that applies Chrome's rule or this option refuses a chain with a P-256 CA.

## Consequences

- With the option on, a peer whose chain or key uses P-256 fails to connect. Those are common on the public internet, so the option suits deployments that control both ends or their CAs.
- P-384 is an interim step. Shor's algorithm breaks every elliptic curve; `pq_key_exchange_required` and ML-DSA-87 are the crate's post-quantum choices.
- The verifier tables and key providers the crate leaks per scheme set gain separate entries for policies with the option on ([usage](../usage.md), section 11).
