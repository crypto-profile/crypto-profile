# 0024: A client configuration in one call, and a policy's listed scheme order

Date: 2026-12-25. Status: accepted. Amends [decision 0007](0007-peer-certificate-rules.md) and [decision 0009](0009-peer-identity-check.md).

## Context

#75. A client configuration took four steps: a verifier handle, a builder, a client certificate, and setting `kx_selector` to `tls::KEY_SHARES` after the build. A policy without a peer-certificate rule had to use `tls::client_builder` and install the handle itself, where nothing checks that the handle came from the same policy. Roots had to be loaded with a PEM parser of the caller's choice.

#74. A provider and both verifiers carry a policy's signature schemes in preference order. That order is what a client's `signature_algorithms` and a server's CertificateRequest send, so a consumer could not send the order rustls's stock provider sends, with RSA-PSS and PKCS#1 v1.5 at SHA-512 before SHA-384.

## Decision

**`tls::client_config(&policy, handle, identity)`** returns a finished `rustls::ClientConfig`. It takes only the crate's `ServerVerifierHandle`, so an opaque verifier does not compile. It takes a policy with or without a rule, and refuses a handle whose rule, scheme set, `refuse_256_bit_curves` setting or scheme order differs from the policy's: the strict builders' check, without their requirement of a rule. `identity` is checked with `CertifiedKey::keys_match`. The result has `kx_selector == tls::KEY_SHARES` and rustls's defaults otherwise; ALPN is the caller's.

**`tls::roots_from_pem`** loads a PEM bundle into a root store and refuses, never skips, any section that is not a certificate. Of the two parsers both backends already link, `rustls::pki_types::pem` silently skips a section with another label or a BEGIN that does not start its line, and `pem` 4.0.1 silently drops a truncated last section and reports one error for the whole input, so the crate uses the first, behind a check of the bundle's lines that refuses what it would skip. The check refuses any marker that is not exactly a CERTIFICATE BEGIN or END, markers out of order, a NUL byte, and, outside a section, a line of 60 or more base64 characters with a letter or digit among them, the body of a section whose markers were damaged or lost (a divider of `=` is a comment); after it, sections and parser items correspond one to one, so `RootBundleEntry { index }` names the section.

**`Policy::keep_scheme_order`**, off by default and never set by `resolve`, carries `signature_schemes` in the order listed, in the provider and in both verifiers. It changes order only. The leaked verifier tables were keyed by the scheme set, so two orders would share one table. A second cache is keyed by the carried order, the rule and the curve setting. The canonical caches are untouched, so with the flag off every table is the one built before, by identity, and a kept order that is already canonical shares it. The strict builders and `client_config` refuse a handle that carries another order with `TlsError::PeerVerifierSchemeOrder`, because the wire order comes from the verifier, not the provider.

## Rejected

- **One call that also takes the roots.** It would repeat every verifier option (CRLs, revocation depth, unknown status, expiration, a `PeerIdentity`), or drop them. The handle already carries them.
- **Changing the default order.** It would move every consumer's ClientHello and CertificateRequest.
- **A platform verifier, or a `webpki-roots` dependency.** Either would add a dependency to both runtime graphs.

## Consequences

- `roots_from_pem` misses, without refusing, a section with damaged markers whose body is wrapped below 60 columns and a bundle cut before the end of its last BEGIN line, and refuses a comment line that is only a 64-digit hash. Either way no extra certificate is trusted.
- Each kept order that is not preference order leaks one verifier table and one key provider per rule and curve setting ([usage](../usage.md), section 11).
