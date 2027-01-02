//! Bounded decoding and profile admission of peer certificate public keys.
use crate::{PeerCertificateViolation, PeerKey, Profile, TlsError};
use rustls::pki_types::CertificateDer;

use crate::{MlDsaParameterSet, PeerCurve, RsaSizeRule, peer_certificate_rule};
use PeerCertificateViolation::Malformed;

struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn byte(&mut self) -> Result<u8, PeerCertificateViolation> {
        let (&byte, rest) = self.0.split_first().ok_or(Malformed)?;
        self.0 = rest;
        Ok(byte)
    }

    fn value(&mut self, tag: u8) -> Result<&'a [u8], PeerCertificateViolation> {
        if self.byte()? != tag {
            return Err(Malformed);
        }
        let first = self.byte()?;
        let len = if first < 128 {
            usize::from(first)
        } else {
            let count = first & 0x7f;
            if !(1..=2).contains(&count) {
                return Err(Malformed);
            }
            let leading = self.byte()?;
            if leading == 0 {
                return Err(Malformed);
            }
            let len = if count == 2 {
                usize::from(leading) * 256 + usize::from(self.byte()?)
            } else {
                usize::from(leading)
            };
            if len < 128 {
                return Err(Malformed);
            }
            len
        };
        let (value, rest) = self.0.split_at_checked(len).ok_or(Malformed)?;
        self.0 = rest;
        Ok(value)
    }

    fn end(self) -> Result<(), PeerCertificateViolation> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    fn oid(&mut self) -> Result<&'a [u8], PeerCertificateViolation> {
        let value = self.value(6)?;
        if value.is_empty() {
            return Err(Malformed);
        }
        let mut start = true;
        for byte in value {
            if start && *byte == 0x80 {
                return Err(Malformed);
            }
            start = byte & 0x80 == 0;
        }
        if !start {
            return Err(Malformed);
        }
        Ok(value)
    }
}

fn sequence(der: &[u8]) -> Result<Der<'_>, PeerCertificateViolation> {
    let mut outer = Der(der);
    let inner = outer.value(0x30)?;
    outer.end()?;
    Ok(Der(inner))
}

fn positive_integer<'a>(der: &mut Der<'a>) -> Result<&'a [u8], PeerCertificateViolation> {
    let value = der.value(2)?;
    let (&first, rest) = value.split_first().ok_or(Malformed)?;
    if first & 0x80 != 0 {
        return Err(Malformed);
    }
    if first == 0 {
        if rest.first().is_none_or(|b| b & 0x80 == 0) {
            return Err(Malformed);
        }
        Ok(rest)
    } else {
        Ok(value)
    }
}

/// Whether a minimal big-endian exponent is odd with 2^16 < e < 2^256. An odd value of three
/// minimal bytes is at least 2^16 + 1.
fn exponent_in_range(e: &[u8]) -> bool {
    (3..=32).contains(&e.len()) && e.last().is_some_and(|b| b & 1 == 1)
}

/// Decodes a complete DER SubjectPublicKeyInfo into a bounded key descriptor.
///
/// Input is limited to 16384 bytes. Structural checks do not replace the verifier's
/// cryptographic key and point validation. Unsupported OIDs become `PeerKey::Unknown`.
pub fn parse_spki(der: &[u8]) -> Result<PeerKey, PeerCertificateViolation> {
    if der.len() > 16384 {
        return Err(Malformed);
    }
    let mut spki = sequence(der)?;
    let mut algorithm = Der(spki.value(0x30)?);
    let oid = algorithm.oid()?;
    let params = algorithm.0;
    let bit_string = spki.value(3)?;
    spki.end()?;
    let (&unused, key) = bit_string.split_first().ok_or(Malformed)?;
    if unused != 0 || key.is_empty() {
        return Err(Malformed);
    }
    match oid {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1] => {
            if !params.is_empty() && params != [5, 0] {
                return Err(Malformed);
            }
            let mut rsa = sequence(key)?;
            let modulus = positive_integer(&mut rsa)?;
            let exponent = positive_integer(&mut rsa)?;
            rsa.end()?;
            let bits = modulus.len() * 8 - modulus[0].leading_zeros() as usize;
            let bits = u16::try_from(bits).map_err(|_| Malformed)?;
            Ok(if exponent_in_range(exponent) {
                PeerKey::Rsa(bits)
            } else {
                PeerKey::RsaExponentOutOfRange(bits)
            })
        }
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1] => {
            let curve = algorithm.oid()?;
            algorithm.end()?;
            let (curve, len) = match curve {
                [0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7] => (PeerCurve::P256, 65),
                [0x2b, 0x81, 4, 0, 0x22] => (PeerCurve::P384, 97),
                [0x2b, 0x81, 4, 0, 0x23] => (PeerCurve::P521, 133),
                _ => return Ok(PeerKey::Unknown),
            };
            if key.len() != len || key[0] != 4 {
                return Err(Malformed);
            }
            Ok(PeerKey::Ec(curve))
        }
        [0x2b, 0x65, 0x70] => {
            algorithm.end()?;
            if key.len() != 32 {
                return Err(Malformed);
            }
            Ok(PeerKey::Ed25519)
        }
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, set @ 0x11..=0x13] => {
            algorithm.end()?;
            let (set, len) = match set {
                0x11 => (MlDsaParameterSet::MlDsa44, 1312),
                0x12 => (MlDsaParameterSet::MlDsa65, 1952),
                _ => (MlDsaParameterSet::MlDsa87, 2592),
            };
            if key.len() != len {
                return Err(Malformed);
            }
            Ok(PeerKey::MlDsa(set))
        }
        _ => {
            if let Some(&tag) = params.first() {
                algorithm.value(tag)?;
            }
            algorithm.end()?;
            Ok(PeerKey::Unknown)
        }
    }
}

fn leaf_key(cert: &CertificateDer<'_>) -> Result<PeerKey, PeerCertificateViolation> {
    if cert.len() > 65535 {
        return Err(Malformed);
    }
    let mut certificate = sequence(cert.as_ref())?;
    let mut tbs = Der(certificate.value(0x30)?);
    certificate.value(0x30)?;
    let signature = certificate.value(3)?;
    if signature.first() != Some(&0) {
        return Err(Malformed);
    }
    certificate.end()?;
    if tbs.0.first() == Some(&0xa0) {
        let mut version = Der(tbs.value(0xa0)?);
        if !matches!(version.value(2)?, [1] | [2]) {
            return Err(Malformed);
        }
        version.end()?;
    }
    tbs.value(2)?;
    for _ in 0..4 {
        tbs.value(0x30)?;
    }
    let spki = tbs.0;
    tbs.value(0x30)?;
    let spki = &spki[..spki.len() - tbs.0.len()];
    for tag in [0x81, 0x82, 0xa3] {
        if tbs.0.first() == Some(&tag) {
            tbs.value(tag)?;
        }
    }
    tbs.end()?;
    parse_spki(spki)
}

const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// Counts the URI entries (`[6]`) in the certificate's subjectAltName extension; 0 without one.
/// A duplicate subjectAltName extension, or a GeneralName form rustls-webpki does not decode,
/// is malformed.
pub(crate) fn uri_name_count(cert: &CertificateDer<'_>) -> Result<usize, PeerCertificateViolation> {
    let mut certificate = sequence(cert.as_ref())?;
    let mut tbs = Der(certificate.value(0x30)?);
    if tbs.0.first() == Some(&0xa0) {
        tbs.value(0xa0)?;
    }
    tbs.value(2)?;
    for _ in 0..5 {
        tbs.value(0x30)?;
    }
    for tag in [0x81, 0x82] {
        if tbs.0.first() == Some(&tag) {
            tbs.value(tag)?;
        }
    }
    if tbs.0.is_empty() {
        return Ok(0);
    }
    let mut extensions = sequence(tbs.value(0xa3)?)?;
    tbs.end()?;
    let mut uris = None;
    while !extensions.0.is_empty() {
        let mut extension = Der(extensions.value(0x30)?);
        let oid = extension.oid()?;
        if extension.0.first() == Some(&1) {
            extension.value(1)?;
        }
        let value = extension.value(4)?;
        extension.end()?;
        if oid == SUBJECT_ALT_NAME {
            if uris.is_some() {
                return Err(Malformed);
            }
            let mut names = sequence(value)?;
            let mut n = 0;
            while !names.0.is_empty() {
                let tag = *names.0.first().ok_or(Malformed)?;
                names.value(tag)?;
                match tag {
                    0x86 => n += 1,
                    0xa0 | 0x81 | 0x82 | 0xa3 | 0xa4 | 0xa5 | 0x87 | 0x88 => {}
                    _ => return Err(Malformed),
                }
            }
            uris = Some(n);
        }
    }
    Ok(uris.unwrap_or(0))
}

/// Checks the actual leaf SPKI against the profile's certificate key rule.
///
/// RSA admission also respects the verifier's 8192-bit implementation ceiling.
/// Baseline certificate validation remains the caller's responsibility.
pub fn check_leaf(profile: Profile, cert: &CertificateDer<'_>) -> Result<(), TlsError> {
    let check = || {
        let key = leaf_key(cert)?;
        let rule = &peer_certificate_rule(profile).leaf_keys;
        let allowed = key_allowed(rule, key);
        if allowed {
            Ok(())
        } else {
            Err(PeerCertificateViolation::LeafKey(key))
        }
    };
    check().map_err(|violation| TlsError::PeerCertificate { profile, violation })
}

fn key_allowed(rule: &crate::PeerKeyRule, key: PeerKey) -> bool {
    match key {
        PeerKey::Ec(curve) => rule.ec_curves.contains(&curve),
        PeerKey::Rsa(bits) => rsa_size_allowed(rule, bits),
        PeerKey::RsaExponentOutOfRange(bits) => {
            !rule.rsa_exponent_bounded && rsa_size_allowed(rule, bits)
        }
        PeerKey::Ed25519 => rule.ed25519,
        PeerKey::MlDsa(set) => rule.ml_dsa.contains(&set),
        _ => false,
    }
}

fn rsa_size_allowed(rule: &crate::PeerKeyRule, bits: u16) -> bool {
    bits <= 8192
        && (!rule.rsa_even_bits || bits.is_multiple_of(2))
        && match rule.rsa {
            Some(RsaSizeRule::Minimum(min)) => bits >= min,
            Some(RsaSizeRule::Exact(sizes)) => sizes.contains(&bits),
            None => false,
            Some(_) => false,
        }
}

fn digest(der: &[u8]) -> Result<Option<crate::HashAlgorithm>, PeerCertificateViolation> {
    use crate::HashAlgorithm::{Sha256, Sha384, Sha512};
    let mut alg = sequence(der)?;
    let hash = match alg.oid()? {
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1] => Some(Sha256),
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2] => Some(Sha384),
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3] => Some(Sha512),
        _ => None,
    };
    if !alg.0.is_empty() && !alg.value(5)?.is_empty() {
        return Err(Malformed);
    }
    alg.end()?;
    Ok(hash)
}

fn signature(
    der: &[u8],
    issuer: PeerKey,
) -> Result<crate::CertificateSignature, PeerCertificateViolation> {
    use crate::{
        CertificateSignature as S,
        HashAlgorithm::{Sha256, Sha384, Sha512},
    };
    let mut alg = Der(der);
    let oid = alg.oid()?;
    let result = match oid {
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, hash @ 2..=4] => {
            alg.end()?;
            let hash = match hash {
                2 => Sha256,
                3 => Sha384,
                _ => Sha512,
            };
            match issuer {
                PeerKey::Ec(curve) => S::Ecdsa(curve, hash),
                _ => S::Unknown,
            }
        }
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, hash @ 11..=13] => {
            if !alg.0.is_empty() && !alg.value(5)?.is_empty() {
                return Err(Malformed);
            }
            alg.end()?;
            S::RsaPkcs1(match hash {
                11 => Sha256,
                12 => Sha384,
                _ => Sha512,
            })
        }
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10] => {
            let mut params = Der(alg.value(0x30)?);
            alg.end()?;
            let hash = digest(params.value(0xa0)?)?;
            let mut mgf = sequence(params.value(0xa1)?)?;
            let mgf_oid = mgf.oid()?;
            let mgf_hash = digest(mgf.0)?;
            let mut salt = Der(params.value(0xa2)?);
            let salt_value = positive_integer(&mut salt)?;
            salt.end()?;
            let trailer_ok = if params.0.is_empty() {
                true
            } else {
                params.value(0xa3)? == [2, 1, 1]
            };
            params.end()?;
            match hash {
                Some(hash)
                    if mgf_oid == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 8]
                        && mgf_hash == Some(hash)
                        && trailer_ok
                        && u8::try_from(hash.output_len()).is_ok_and(|len| salt_value == [len]) =>
                {
                    S::RsaPss(hash)
                }
                Some(_) | None => S::Unknown,
            }
        }
        [0x2b, 0x65, 0x70] => {
            alg.end()?;
            S::Ed25519
        }
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, set @ 0x11..=0x13] => {
            alg.end()?;
            S::MlDsa(match set {
                0x11 => MlDsaParameterSet::MlDsa44,
                0x12 => MlDsaParameterSet::MlDsa65,
                _ => MlDsaParameterSet::MlDsa87,
            })
        }
        _ => S::Unknown,
    };
    Ok(result)
}

fn check_edge(
    profile: Profile,
    child: &CertificateDer<'_>,
    issuer: PeerKey,
) -> Result<(), PeerCertificateViolation> {
    let mut cert = sequence(child.as_ref())?;
    cert.value(0x30)?;
    let signature = signature(cert.value(0x30)?, issuer)?;
    let rule = peer_certificate_rule(profile);
    if !rule.signatures.contains(&signature) {
        return Err(PeerCertificateViolation::ChainSignature(signature));
    }
    if !key_allowed(&rule.issuer_keys, issuer) {
        return Err(PeerCertificateViolation::IssuerKey(issuer));
    }
    Ok(())
}

pub(crate) fn check_verified_path(
    profile: Profile,
    path: &webpki::VerifiedPath<'_>,
) -> Result<(), TlsError> {
    check_leaf(profile, &path.end_entity().der())?;
    let check = || {
        let mut child = path.end_entity().der();
        for issuer in path.intermediate_certificates() {
            check_edge(
                profile,
                &child,
                parse_spki(issuer.subject_public_key_info().as_ref())?,
            )?;
            child = issuer.der();
        }
        check_edge(profile, &child, anchor_key(path.anchor())?)
    };
    check().map_err(|violation| TlsError::PeerCertificate { profile, violation })
}

fn anchor_key(
    anchor: &rustls::pki_types::TrustAnchor<'_>,
) -> Result<PeerKey, PeerCertificateViolation> {
    parse_spki(webpki::spki_for_anchor(anchor).as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MlDsaParameterSet::*;

    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
    const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
    const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
    const P384: &[u8] = &[0x2b, 0x81, 4, 0, 0x22];
    const P521: &[u8] = &[0x2b, 0x81, 4, 0, 0x23];
    const ED: &[u8] = &[0x2b, 0x65, 0x70];
    const ML44: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 0x11];
    const ML65: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 0x12];
    const ML87: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 0x13];

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            let bytes = body.len().to_be_bytes();
            let significant = &bytes[bytes.iter().position(|b| *b != 0).unwrap()..];
            out.push(0x80 | significant.len() as u8);
            out.extend_from_slice(significant);
        }
        out.extend_from_slice(body);
        out
    }

    const SAN: &[u8] = &[0x55, 0x1d, 0x11];
    const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];

    fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let mut body = tlv(6, oid);
        if critical {
            body.extend(tlv(1, &[0xff]));
        }
        body.extend(tlv(4, value));
        tlv(0x30, &body)
    }

    fn general_names(names: &[(u8, &[u8])]) -> Vec<u8> {
        tlv(
            0x30,
            &names
                .iter()
                .map(|(tag, body)| tlv(*tag, body))
                .collect::<Vec<_>>()
                .concat(),
        )
    }

    fn san_certificate(unique_ids: bool, extensions: Option<Vec<u8>>) -> Vec<u8> {
        let mut tbs = [
            tlv(0xa0, &tlv(2, &[2])),
            tlv(2, &[1]),
            tlv(0x30, &[]),
            tlv(0x30, &[]),
            tlv(0x30, &[]),
            tlv(0x30, &[]),
            tlv(0x30, &[]),
        ]
        .concat();
        if unique_ids {
            tbs.extend(tlv(0x81, &[0]));
            tbs.extend(tlv(0x82, &[0]));
        }
        if let Some(extensions) = extensions {
            tbs.extend(tlv(0xa3, &tlv(0x30, &extensions)));
        }
        tlv(
            0x30,
            &[tlv(0x30, &tbs), tlv(0x30, &[]), tlv(3, &[0])].concat(),
        )
    }

    fn count(der: Vec<u8>) -> Result<usize, PeerCertificateViolation> {
        uri_name_count(&CertificateDer::from(der))
    }

    #[test]
    fn uri_name_count_counts_every_uri_entry_and_only_those() {
        let long = [b'a'; 200];
        let names = general_names(&[
            (0x86, b"spiffe://example.org/a"),
            (0x82, b"a.example"),
            (0x86, &[0xff]),
            (0x86, &long),
        ]);
        let extensions = [
            extension(KEY_USAGE, true, &[3, 2, 7, 0x80]),
            extension(SAN, true, &names),
        ]
        .concat();
        assert_eq!(count(san_certificate(true, Some(extensions))), Ok(3));
    }

    #[test]
    fn uri_name_count_is_zero_without_the_extension() {
        assert_eq!(count(san_certificate(false, None)), Ok(0));
        let other = extension(KEY_USAGE, false, &[3, 2, 7, 0x80]);
        assert_eq!(count(san_certificate(false, Some(other))), Ok(0));
        let dns_only = extension(SAN, false, &general_names(&[(0x82, b"a.example")]));
        assert_eq!(count(san_certificate(false, Some(dns_only))), Ok(0));
    }

    #[test]
    fn uri_name_count_refuses_a_duplicate_or_malformed_extension() {
        let san = extension(
            SAN,
            false,
            &general_names(&[(0x86, b"spiffe://example.org/a")]),
        );
        assert_eq!(
            count(san_certificate(false, Some([san.clone(), san].concat()))),
            Err(Malformed)
        );
        let not_a_sequence = extension(SAN, false, &tlv(0x86, b"x"));
        assert_eq!(
            count(san_certificate(false, Some(not_a_sequence))),
            Err(Malformed)
        );
        let truncated = extension(SAN, false, &[0x30, 0x05, 0x86, 0x03, b'a']);
        assert_eq!(
            count(san_certificate(false, Some(truncated))),
            Err(Malformed)
        );
        assert_eq!(count(vec![0x30, 0x00]), Err(Malformed));
    }

    #[test]
    fn uri_name_count_refuses_a_name_form_webpki_cannot_decode() {
        let constructed_uri = tlv(0x16, b"spiffe://example.org/b");
        let undecodable: [(u8, &[u8]); 3] =
            [(0xa6, &constructed_uri), (0x89, &[]), (0x9f, &[0x05])];
        let counts = undecodable.map(|(tag, body)| {
            let names = general_names(&[(0x86, b"spiffe://example.org/a"), (tag, body)]);
            (
                tag,
                count(san_certificate(false, Some(extension(SAN, false, &names)))),
            )
        });
        assert_eq!(
            counts,
            [
                (0xa6, Err(Malformed)),
                (0x89, Err(Malformed)),
                (0x9f, Err(Malformed))
            ]
        );
    }

    #[test]
    fn uri_name_count_admits_every_name_form_webpki_decodes() {
        let other_name = [tlv(6, &[0x2b, 6, 1]), tlv(0xa0, &tlv(0x0c, b"x"))].concat();
        let directory = tlv(0x30, &[]);
        let names = general_names(&[
            (0xa0, &other_name),
            (0x81, b"a@example.org"),
            (0x82, b"a.example"),
            (0xa3, &tlv(0x30, &[])),
            (0xa4, &directory),
            (0xa5, &tlv(0x30, &[])),
            (0x86, b"spiffe://example.org/a"),
            (0x87, &[127, 0, 0, 1]),
            (0x88, &[0x2a, 0x03]),
        ]);
        assert_eq!(
            count(san_certificate(false, Some(extension(SAN, false, &names)))),
            Ok(1)
        );
    }

    #[test]
    fn an_anchor_key_is_read_and_bounded_like_any_issuer_key() {
        let contents = |len: usize| {
            [
                tlv(0x30, &tlv(6, &[0x2a, 3])),
                tlv(3, &[&[0][..], &vec![1; len]].concat()),
            ]
            .concat()
        };
        let anchor = |spki: &[u8]| rustls::pki_types::TrustAnchor {
            subject: (&[][..]).into(),
            subject_public_key_info: spki.to_vec().into(),
            name_constraints: None,
        };
        assert_eq!(anchor_key(&anchor(&contents(16))), Ok(PeerKey::Unknown));
        assert_eq!(anchor_key(&anchor(&contents(180))), Ok(PeerKey::Unknown));
        let at = |total| (0..).find(|&len| contents(len).len() == total).unwrap();
        assert_eq!(
            anchor_key(&anchor(&contents(at(16380)))),
            Ok(PeerKey::Unknown)
        );
        assert_eq!(anchor_key(&anchor(&contents(at(16381)))), Err(Malformed));
        assert_eq!(anchor_key(&anchor(&contents(17000))), Err(Malformed));
    }

    fn spki(oid: &[u8], params: &[u8], key: &[u8]) -> Vec<u8> {
        let alg = tlv(0x30, &[tlv(6, oid), params.to_vec()].concat());
        tlv(0x30, &[alg, tlv(3, &[&[0][..], key].concat())].concat())
    }

    fn rsa_integer(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
        spki(
            RSA,
            &[5, 0],
            &tlv(0x30, &[tlv(2, modulus), tlv(2, exponent)].concat()),
        )
    }

    fn rsa(bits: u16) -> Vec<u8> {
        rsa_with_exponent(bits, &[1, 0, 1])
    }

    fn rsa_with_exponent(bits: u16, exponent: &[u8]) -> Vec<u8> {
        let mut n = vec![0; usize::from(bits).div_ceil(8)];
        n[0] = 1 << ((bits - 1) % 8);
        let last = n.len() - 1;
        n[last] |= 1;
        if n[0] & 0x80 != 0 {
            n.insert(0, 0);
        }
        rsa_integer(&n, exponent)
    }

    fn ec(curve: &[u8], size: usize) -> Vec<u8> {
        let mut point = vec![1; size];
        point[0] = 4;
        spki(EC, &tlv(6, curve), &point)
    }

    fn certificate(key: &[u8], version: bool) -> CertificateDer<'static> {
        let mut tbs = Vec::new();
        if version {
            tbs.extend(tlv(0xa0, &[2, 1, 2]));
        }
        tbs.extend([2, 1, 1]);
        for _ in 0..4 {
            tbs.extend([0x30, 0]);
        }
        tbs.extend_from_slice(key);
        CertificateDer::from(tlv(
            0x30,
            &[tlv(0x30, &tbs), tlv(0x30, &[]), tlv(3, &[0, 1])].concat(),
        ))
    }

    #[test]
    fn chain_predicates_pin_signatures_and_issuer_bounds() {
        use crate::{CertificateSignature as CS, HashAlgorithm as H};
        let profiles = [
            Profile::Unrestricted,
            Profile::Preferred,
            Profile::Cnsa2,
            Profile::Cnsa1,
            Profile::Bsi,
            Profile::Fips1403,
            Profile::Fips1402,
            Profile::Kcmvp,
        ];
        for (sig, allowed) in [
            (
                CS::RsaPkcs1(H::Sha384),
                [true, true, false, true, false, true, true, false],
            ),
            (
                CS::RsaPkcs1(H::Sha256),
                [true, true, false, false, false, true, true, false],
            ),
            (
                CS::RsaPss(H::Sha384),
                [true, true, false, true, true, true, true, false],
            ),
            (
                CS::RsaPss(H::Sha256),
                [true, true, false, false, true, true, true, true],
            ),
            (
                CS::Ecdsa(PeerCurve::P384, H::Sha384),
                [true, true, false, true, true, true, true, false],
            ),
            (
                CS::Ecdsa(PeerCurve::P256, H::Sha384),
                [true, true, false, false, false, true, true, false],
            ),
            (
                CS::Ecdsa(PeerCurve::P256, H::Sha256),
                [true, true, false, false, true, true, true, true],
            ),
            (
                CS::Ed25519,
                [true, false, false, false, false, false, false, false],
            ),
            (
                CS::MlDsa(MlDsa87),
                [true, false, true, false, false, true, false, false],
            ),
            (CS::MlDsa(MlDsa65), [false; 8]),
            (CS::Unknown, [false; 8]),
        ] {
            for (profile, allowed) in profiles.into_iter().zip(allowed) {
                assert_eq!(
                    peer_certificate_rule(profile).signatures.contains(&sig),
                    allowed
                );
            }
        }
        for (profile, bits, allowed) in [
            (Profile::Cnsa1, 2048, false),
            (Profile::Cnsa1, 3072, true),
            (Profile::Cnsa1, 4096, true),
            (Profile::Cnsa1, 8192, false),
            (Profile::Preferred, 3071, false),
            (Profile::Preferred, 3072, true),
            (Profile::Preferred, 8192, true),
            (Profile::Bsi, 2999, false),
            (Profile::Bsi, 3000, true),
            (Profile::Bsi, 8192, true),
            (Profile::Fips1403, 2049, false),
            (Profile::Fips1403, 2050, true),
            (Profile::Kcmvp, 2047, false),
            (Profile::Kcmvp, 2048, true),
            (Profile::Kcmvp, 2049, false),
            (Profile::Kcmvp, 3071, false),
            (Profile::Kcmvp, 3072, true),
            (Profile::Kcmvp, 3073, false),
            (Profile::Kcmvp, 4096, false),
        ] {
            assert_eq!(
                key_allowed(
                    &peer_certificate_rule(profile).issuer_keys,
                    PeerKey::Rsa(bits)
                ),
                allowed
            );
        }
    }

    fn pss_digest(id: u8) -> Vec<u8> {
        tlv(
            0x30,
            &[
                tlv(6, &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, id]),
                vec![5, 0],
            ]
            .concat(),
        )
    }

    fn pss_mgf(id: u8) -> Vec<u8> {
        tlv(
            0x30,
            &[
                tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 8]),
                pss_digest(id),
            ]
            .concat(),
        )
    }

    fn pss_identifier(id: u8, salt: u8, mgf: &[u8]) -> Vec<u8> {
        [
            tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10]),
            tlv(
                0x30,
                &[
                    tlv(0xa0, &pss_digest(id)),
                    tlv(0xa1, mgf),
                    tlv(0xa2, &[2, 1, salt]),
                ]
                .concat(),
            ),
        ]
        .concat()
    }

    fn signed_with(alg: &[u8]) -> CertificateDer<'static> {
        let leaf = certificate(&ec(P384, 97), true);
        let mut seq = sequence(leaf.as_ref()).unwrap();
        CertificateDer::from(tlv(
            0x30,
            &[
                tlv(0x30, seq.value(0x30).unwrap()),
                tlv(0x30, alg),
                tlv(3, &[0, 1]),
            ]
            .concat(),
        ))
    }

    #[test]
    fn certificate_signature_identifiers_and_pss_parameters() {
        use crate::{CertificateSignature as CS, HashAlgorithm as H};
        for (last, hash) in [(11, H::Sha256), (12, H::Sha384), (13, H::Sha512)] {
            for params in [vec![], vec![5, 0]] {
                let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, last];
                let alg = [tlv(6, &oid), params].concat();
                assert_eq!(signature(&alg, PeerKey::Rsa(3072)), Ok(CS::RsaPkcs1(hash)));
            }
        }
        for (id, hash, salt) in [(1, H::Sha256, 32), (2, H::Sha384, 48), (3, H::Sha512, 64)] {
            let mgf = pss_mgf(id);
            let make = |salt, mgf: &[u8]| pss_identifier(id, salt, mgf);
            assert_eq!(
                signature(&make(salt, &mgf), PeerKey::Rsa(3072)),
                Ok(CS::RsaPss(hash))
            );
            assert_eq!(
                signature(&make(salt + 1, &mgf), PeerKey::Rsa(3072)),
                Ok(CS::Unknown)
            );
            assert!(signature(&make(salt, &[]), PeerKey::Rsa(3072)).is_err());
        }
    }

    #[test]
    fn chain_edges_check_actual_signature_and_issuer_independently() {
        use crate::{CertificateSignature as CS, HashAlgorithm as H};
        for (oid, issuer, sig) in [
            (
                vec![0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2],
                PeerKey::Ec(PeerCurve::P256),
                CS::Ecdsa(PeerCurve::P256, H::Sha256),
            ),
            (
                vec![0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3],
                PeerKey::Ec(PeerCurve::P384),
                CS::Ecdsa(PeerCurve::P384, H::Sha384),
            ),
            (
                vec![0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 4],
                PeerKey::Ec(PeerCurve::P521),
                CS::Ecdsa(PeerCurve::P521, H::Sha512),
            ),
            (ED.to_vec(), PeerKey::Ed25519, CS::Ed25519),
            (ML44.to_vec(), PeerKey::MlDsa(MlDsa44), CS::MlDsa(MlDsa44)),
            (ML65.to_vec(), PeerKey::MlDsa(MlDsa65), CS::MlDsa(MlDsa65)),
            (ML87.to_vec(), PeerKey::MlDsa(MlDsa87), CS::MlDsa(MlDsa87)),
            (vec![0x2a, 3], PeerKey::Unknown, CS::Unknown),
        ] {
            let alg = tlv(6, &oid);
            assert_eq!(signature(&alg, issuer), Ok(sig));
            for profile in [
                Profile::Unrestricted,
                Profile::Preferred,
                Profile::Cnsa2,
                Profile::Cnsa1,
                Profile::Bsi,
                Profile::Fips1403,
                Profile::Fips1402,
                Profile::Kcmvp,
            ] {
                let rule = peer_certificate_rule(profile);
                let expected = if !rule.signatures.contains(&sig) {
                    Err(PeerCertificateViolation::ChainSignature(sig))
                } else if !key_allowed(&rule.issuer_keys, issuer) {
                    Err(PeerCertificateViolation::IssuerKey(issuer))
                } else {
                    Ok(())
                };
                assert_eq!(check_edge(profile, &signed_with(&alg), issuer), expected);
            }
        }
        let alg = tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 12]);
        for bits in [2048, 3072, 4096, 8192] {
            let key = PeerKey::Rsa(bits);
            assert_eq!(
                check_edge(Profile::Cnsa1, &signed_with(&alg), key),
                if [3072, 4096].contains(&bits) {
                    Ok(())
                } else {
                    Err(PeerCertificateViolation::IssuerKey(key))
                }
            );
        }
        let ecdsa = tlv(6, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3]);
        for key in [
            PeerKey::Rsa(3072),
            PeerKey::Ed25519,
            PeerKey::MlDsa(MlDsa87),
            PeerKey::Unknown,
        ] {
            assert_eq!(signature(&ecdsa, key), Ok(CS::Unknown));
        }
        for alg in [tlv(6, ED), tlv(6, ML87), ecdsa] {
            assert_eq!(
                signature(&[alg, vec![5, 0]].concat(), PeerKey::Ec(PeerCurve::P384)),
                Err(Malformed)
            );
        }
        for alg in [
            vec![],
            vec![6],
            [
                tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 12]),
                vec![5, 1, 0],
            ]
            .concat(),
        ] {
            assert_eq!(signature(&alg, PeerKey::Rsa(3072)), Err(Malformed));
        }
        assert_eq!(
            check_edge(
                Profile::Cnsa1,
                &CertificateDer::from(&[0x30, 0][..]),
                PeerKey::Rsa(3072)
            ),
            Err(Malformed)
        );
    }

    #[test]
    fn kcmvp_takes_rsa_pss_sha256_from_2048_and_3072_bit_issuers_only() {
        use crate::{CertificateSignature as CS, HashAlgorithm as H};
        let pss_sha256 = signed_with(&pss_identifier(1, 32, &pss_mgf(1)));
        for (issuer, allowed) in [
            (PeerKey::Rsa(2047), false),
            (PeerKey::Rsa(2048), true),
            (PeerKey::Rsa(2049), false),
            (PeerKey::Rsa(3071), false),
            (PeerKey::Rsa(3072), true),
            (PeerKey::Rsa(3073), false),
            (PeerKey::Rsa(4096), false),
            (PeerKey::RsaExponentOutOfRange(2048), false),
            (PeerKey::RsaExponentOutOfRange(3072), false),
        ] {
            let expected = if allowed {
                Ok(())
            } else {
                Err(PeerCertificateViolation::IssuerKey(issuer))
            };
            assert_eq!(
                check_edge(Profile::Kcmvp, &pss_sha256, issuer),
                expected,
                "{issuer:?}"
            );
        }
        let pss_sha384 = signed_with(&pss_identifier(2, 48, &pss_mgf(2)));
        let pkcs1_sha256 = signed_with(&tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11]));
        for (cert, sig) in [
            (pss_sha384, CS::RsaPss(H::Sha384)),
            (pkcs1_sha256, CS::RsaPkcs1(H::Sha256)),
        ] {
            for bits in [2048, 3072] {
                assert_eq!(
                    check_edge(Profile::Kcmvp, &cert, PeerKey::Rsa(bits)),
                    Err(PeerCertificateViolation::ChainSignature(sig)),
                    "{sig:?} {bits}"
                );
            }
        }
    }

    #[test]
    fn pss_rejects_mismatched_hash_mgf_salt_and_trailer() {
        use crate::{CertificateSignature as CS, HashAlgorithm as H};
        let hash = |id| {
            tlv(
                0x30,
                &[
                    tlv(6, &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, id]),
                    vec![5, 0],
                ]
                .concat(),
            )
        };
        let make = |id, mgf_oid, mgf_id, salt: &[u8], trailer: &[u8]| {
            [
                tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10]),
                tlv(
                    0x30,
                    &[
                        tlv(0xa0, &hash(id)),
                        tlv(
                            0xa1,
                            &tlv(
                                0x30,
                                &[
                                    tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, mgf_oid]),
                                    hash(mgf_id),
                                ]
                                .concat(),
                            ),
                        ),
                        tlv(0xa2, salt),
                        trailer.to_vec(),
                    ]
                    .concat(),
                ),
            ]
            .concat()
        };
        for (id, mgf_oid, mgf_id, salt, trailer) in [
            (2, 8, 1, vec![2, 1, 48], vec![]),
            (2, 9, 2, vec![2, 1, 48], vec![]),
            (4, 8, 4, vec![2, 1, 48], vec![]),
            (2, 8, 2, vec![2, 1, 47], vec![]),
            (2, 8, 2, vec![2, 1, 48], tlv(0xa3, &[2, 1, 2])),
        ] {
            assert_eq!(
                signature(
                    &make(id, mgf_oid, mgf_id, &salt, &trailer),
                    PeerKey::Rsa(3072)
                ),
                Ok(CS::Unknown)
            );
        }
        assert_eq!(
            signature(
                &make(2, 8, 2, &[2, 1, 48], &tlv(0xa3, &[2, 1, 1])),
                PeerKey::Rsa(3072)
            ),
            Ok(CS::RsaPss(H::Sha384))
        );
        assert_eq!(
            signature(&make(2, 8, 2, &[2, 1, 48, 0], &[]), PeerKey::Rsa(3072)),
            Err(Malformed)
        );
        let valid = make(2, 8, 2, &[2, 1, 48], &[]);
        for end in 0..valid.len() {
            assert!(signature(&valid[..end], PeerKey::Rsa(3072)).is_err());
        }
        for params in [vec![], vec![5, 0]] {
            assert_eq!(
                digest(&tlv(
                    0x30,
                    &[tlv(6, &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1]), params].concat()
                )),
                Ok(Some(H::Sha256))
            );
        }
        assert_eq!(
            digest(&tlv(0x30, &[tlv(6, &[0x2a, 3]), vec![5, 1, 0]].concat())),
            Err(Malformed)
        );
    }

    #[test]
    fn supported_families_and_significant_rsa_bits() {
        for bits in [
            1, 7, 8, 9, 2047, 2048, 2049, 2999, 3000, 3071, 3072, 4096, 8192, 8193,
        ] {
            assert_eq!(parse_spki(&rsa(bits)), Ok(PeerKey::Rsa(bits)), "{bits}");
        }
        for (oid, size, key) in [
            (P256, 65, PeerKey::Ec(crate::PeerCurve::P256)),
            (P384, 97, PeerKey::Ec(crate::PeerCurve::P384)),
            (P521, 133, PeerKey::Ec(crate::PeerCurve::P521)),
        ] {
            assert_eq!(parse_spki(&ec(oid, size)), Ok(key));
        }
        for (oid, size, key) in [
            (ED, 32, PeerKey::Ed25519),
            (ML44, 1312, PeerKey::MlDsa(MlDsa44)),
            (ML65, 1952, PeerKey::MlDsa(MlDsa65)),
            (ML87, 2592, PeerKey::MlDsa(MlDsa87)),
        ] {
            assert_eq!(parse_spki(&spki(oid, &[], &vec![1; size])), Ok(key));
        }
        let absent = spki(RSA, &[], &tlv(0x30, &[2, 1, 1, 2, 1, 3]));
        assert_eq!(parse_spki(&absent), Ok(PeerKey::RsaExponentOutOfRange(1)));
    }

    #[test]
    fn an_rsa_exponent_is_classified_at_its_bounds() {
        let below_2_256 = [&[0][..], &[0xff; 32]].concat();
        let above_2_256 = [&[1][..], &[0; 31], &[1]].concat();
        for (exponent, in_range) in [
            (&[1][..], false),
            (&[3], false),
            (&[0, 0xff, 0xff], false),
            (&[1, 0, 0], false),
            (&[1, 0, 1], true),
            (&[1, 0, 2], false),
            (&[1, 0, 3], true),
            (&below_2_256, true),
            (&above_2_256, false),
        ] {
            let expected = if in_range {
                PeerKey::Rsa(2048)
            } else {
                PeerKey::RsaExponentOutOfRange(2048)
            };
            assert_eq!(
                parse_spki(&rsa_with_exponent(2048, exponent)),
                Ok(expected),
                "{exponent:?}"
            );
        }
    }

    #[test]
    fn an_rsa_exponent_out_of_range_is_refused_where_the_profile_bounds_it() {
        use Profile::*;
        for (profile, bits, allowed) in [
            (Unrestricted, 2047, false),
            (Unrestricted, 2048, true),
            (Unrestricted, 2049, true),
            (Unrestricted, 8192, true),
            (Unrestricted, 8193, false),
            (Preferred, 2048, false),
            (Preferred, 3072, true),
            (Cnsa2, 3072, false),
            (Cnsa1, 3072, false),
            (Cnsa1, 4096, false),
            (Bsi, 3000, false),
            (Bsi, 3072, false),
            (Fips1403, 2048, false),
            (Fips1403, 3072, false),
            (Fips1402, 2048, false),
            (Fips1402, 3072, false),
            (Kcmvp, 2048, false),
            (Kcmvp, 3072, false),
        ] {
            let key = PeerKey::RsaExponentOutOfRange(bits);
            let cert = certificate(&rsa_with_exponent(bits, &[3]), true);
            let expected = if allowed {
                Ok(())
            } else {
                Err(TlsError::PeerCertificate {
                    profile,
                    violation: PeerCertificateViolation::LeafKey(key),
                })
            };
            assert_eq!(check_leaf(profile, &cert), expected, "{profile:?} {bits}");
            assert_eq!(
                key_allowed(&peer_certificate_rule(profile).issuer_keys, key),
                allowed,
                "{profile:?} {bits}"
            );
        }
    }

    #[test]
    fn unsupported_oids_are_bounded_unknown_descriptors() {
        for der in [
            spki(&[0x2a, 3], &[], &[1]),
            ec(&[0x2a, 3], 65),
            spki(
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10],
                &tlv(0x30, &[]),
                &[1],
            ),
        ] {
            assert_eq!(parse_spki(&der), Ok(PeerKey::Unknown));
        }
    }

    #[test]
    fn malformed_keys_fail_closed() {
        let mut cases = vec![
            vec![],
            vec![0x30, 0x80, 0, 0],
            vec![0x30, 0x81, 0],
            vec![0x30, 0x82, 0, 0x80],
            vec![0x30, 0xff],
            vec![0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            spki(EC, &[], &[4; 65]),
            spki(EC, &[5, 0], &[4; 65]),
            spki(RSA, &tlv(6, ED), &[1]),
            rsa_integer(&[], &[3]),
            rsa_integer(&[0], &[3]),
            rsa_integer(&[0x80], &[3]),
            rsa_integer(&[0, 1], &[3]),
            rsa_integer(&[0, 0x80], &[0]),
            rsa_integer(&[1], &[]),
            rsa_integer(&[1], &[0x80]),
            rsa_integer(&[1], &[0, 1]),
            spki(RSA, &[5, 0], &tlv(0x30, &[2, 1, 1, 2, 1, 3, 0])),
            spki(RSA, &[5, 1, 0], &[1]),
            spki(ED, &[5, 0], &[1; 32]),
            spki(ED, &[], &[1; 31]),
            spki(ED, &[], &[1; 33]),
            spki(ML44, &[5, 0], &vec![1; 1312]),
            spki(ML65, &[], &vec![1; 1312]),
            spki(ML87, &[], &vec![1; 1952]),
            spki(&[], &[], &[1]),
            spki(&[0x2a, 0x80, 0], &[], &[1]),
            spki(&[0x2a, 0x81], &[], &[1]),
            ec(P256, 64),
            ec(P384, 98),
            ec(P521, 132),
            spki(EC, &tlv(6, P256), &[2; 65]),
            spki(&[0x2a, 3], &[5, 0, 5, 0], &[1]),
            vec![0; 16385],
        ];
        let valid = ec(P384, 97);
        for end in 0..valid.len() {
            cases.push(valid[..end].to_vec());
        }
        cases.push([valid.clone(), vec![0]].concat());
        let mut unused_bits = spki(ED, &[], &[1; 32]);
        let offset = unused_bits.len() - 33;
        unused_bits[offset] = 1;
        cases.push(unused_bits);
        for der in cases {
            assert_eq!(
                parse_spki(&der),
                Err(PeerCertificateViolation::Malformed),
                "{der:?}"
            );
        }
    }

    #[test]
    fn literal_leaf_rule_matrix() {
        use Profile::*;
        let profiles = [
            Unrestricted,
            Preferred,
            Cnsa2,
            Cnsa1,
            Bsi,
            Fips1403,
            Fips1402,
            Kcmvp,
        ];
        let mut cases = vec![
            (
                ec(P256, 65),
                PeerKey::Ec(crate::PeerCurve::P256),
                [true, true, false, false, true, true, true, true],
            ),
            (
                ec(P384, 97),
                PeerKey::Ec(crate::PeerCurve::P384),
                [true, true, false, true, true, true, true, false],
            ),
            (
                ec(P521, 133),
                PeerKey::Ec(crate::PeerCurve::P521),
                [true, true, false, false, true, true, true, false],
            ),
            (
                spki(ED, &[], &[1; 32]),
                PeerKey::Ed25519,
                [true, false, false, false, false, false, false, false],
            ),
            (
                spki(ML44, &[], &vec![1; 1312]),
                PeerKey::MlDsa(MlDsa44),
                [false; 8],
            ),
            (
                spki(ML65, &[], &vec![1; 1952]),
                PeerKey::MlDsa(MlDsa65),
                [false, true, false, false, false, false, false, false],
            ),
            (
                spki(ML87, &[], &vec![1; 2592]),
                PeerKey::MlDsa(MlDsa87),
                [true, true, true, false, false, true, false, false],
            ),
            (spki(&[0x2a, 3], &[], &[1]), PeerKey::Unknown, [false; 8]),
        ];
        for (bits, expected) in [
            (2047, [false; 8]),
            (2048, [true, false, false, false, false, true, true, true]),
            (2049, [true, false, false, false, false, false, true, false]),
            (2999, [true, false, false, false, false, false, true, false]),
            (3000, [true, false, false, false, true, true, true, false]),
            (3071, [true, false, false, false, true, false, true, false]),
            (3072, [true, true, false, true, true, true, true, true]),
            (3073, [true, true, false, false, true, false, true, false]),
            (4096, [true, true, false, true, true, true, true, false]),
            (8192, [true, true, false, false, true, true, true, false]),
            (8193, [false; 8]),
        ] {
            cases.push((rsa(bits), PeerKey::Rsa(bits), expected));
        }
        for (spki, key, allowed) in cases {
            for (profile, allowed) in profiles.into_iter().zip(allowed) {
                for version in [false, true] {
                    let expected = if allowed {
                        Ok(())
                    } else {
                        Err(TlsError::PeerCertificate {
                            profile,
                            violation: PeerCertificateViolation::LeafKey(key),
                        })
                    };
                    assert_eq!(
                        check_leaf(profile, &certificate(&spki, version)),
                        expected,
                        "{profile:?} {key:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn certificate_spki_is_not_the_outer_signature() {
        for (algorithm, expected) in [
            (
                crate::SignatureAlgorithm::EcdsaP256Sha256,
                PeerKey::Ec(PeerCurve::P256),
            ),
            (
                crate::SignatureAlgorithm::EcdsaP384Sha384,
                PeerKey::Ec(PeerCurve::P384),
            ),
            (crate::SignatureAlgorithm::Ed25519, PeerKey::Ed25519),
        ] {
            let pki = super::super::test_support::pki(
                crate::SignatureAlgorithm::EcdsaP384Sha384,
                algorithm,
            )
            .unwrap();
            assert_eq!(leaf_key(&pki.chain[0]), Ok(expected));
            assert_eq!(check_leaf(Profile::Unrestricted, &pki.chain[0]), Ok(()));
        }
    }

    #[test]
    fn malformed_certificates_fail_closed_without_panics() {
        let valid = certificate(&ec(P384, 97), true);
        let expected = Err(TlsError::PeerCertificate {
            profile: Profile::Cnsa1,
            violation: PeerCertificateViolation::Malformed,
        });
        for end in 0..valid.len() {
            assert_eq!(
                check_leaf(Profile::Cnsa1, &CertificateDer::from(&valid[..end])),
                expected
            );
        }
        assert_eq!(
            check_leaf(
                Profile::Cnsa1,
                &CertificateDer::from([valid.as_ref(), &[0]].concat())
            ),
            expected
        );
        assert_eq!(
            check_leaf(Profile::Cnsa1, &certificate(&[], false)),
            expected
        );
    }
    #[test]
    fn nested_certificate_fields_and_optional_order_are_checked() {
        let key = ec(P384, 97);
        let mut tbs = vec![2, 1, 1];
        for _ in 0..4 {
            tbs.extend([0x30, 0]);
        }
        tbs.extend(&key);
        let wrap = |body: &[u8], alg: &[u8], sig: &[u8]| {
            CertificateDer::from(tlv(
                0x30,
                &[tlv(0x30, body), alg.to_vec(), tlv(3, sig)].concat(),
            ))
        };
        let check = |cert: CertificateDer<'_>| check_leaf(Profile::Cnsa1, &cert);
        let bad = Err(TlsError::PeerCertificate {
            profile: Profile::Cnsa1,
            violation: PeerCertificateViolation::Malformed,
        });
        assert_eq!(check(wrap(&tbs, &[0x30, 0], &[0, 1])), Ok(()));
        assert_eq!(check(wrap(&tbs, &[0x30, 0], &[])), bad);
        assert_eq!(check(wrap(&tbs, &[0x30, 0], &[1, 1])), bad);
        assert_eq!(check(wrap(&tbs, &[0x31, 0], &[0, 1])), bad);
        for end in 0..tbs.len() {
            assert_eq!(check(wrap(&tbs[..end], &[0x30, 0], &[0, 1])), bad);
        }
        for version in [
            vec![],
            vec![2, 0],
            vec![2, 1, 0],
            vec![2, 1, 3],
            vec![2, 1, 2, 0],
        ] {
            let body = [tlv(0xa0, &version), tbs.clone()].concat();
            assert_eq!(check(wrap(&body, &[0x30, 0], &[0, 1])), bad);
        }
        let v2 = [tlv(0xa0, &[2, 1, 1]), tbs.clone()].concat();
        assert_eq!(check(wrap(&v2, &[0x30, 0], &[0, 1])), Ok(()));
        let optional = [
            tlv(0x81, &[0, 1]),
            tlv(0x82, &[0, 1]),
            tlv(0xa3, &[0x30, 0]),
        ]
        .concat();
        assert_eq!(
            check(wrap(&[tbs.clone(), optional].concat(), &[0x30, 0], &[0, 1])),
            Ok(())
        );
        for tail in [
            vec![0],
            vec![0x81, 0, 0x81, 0],
            vec![0xa3, 0, 0x82, 0],
            vec![0x82, 9],
        ] {
            assert_eq!(
                check(wrap(&[tbs.clone(), tail].concat(), &[0x30, 0], &[0, 1])),
                bad
            );
        }
        let huge = CertificateDer::from(vec![0; 65536]);
        assert_eq!(check(huge), bad);
        let malformed_key = certificate(&spki(ED, &[], &[1]), false);
        assert_eq!(check(malformed_key), bad);
        let extra_outer = CertificateDer::from(tlv(
            0x30,
            &[tlv(0x30, &tbs), vec![0x30, 0, 3, 1, 0, 0]].concat(),
        ));
        assert_eq!(check(extra_outer), bad);
    }

    #[test]
    fn der_length_and_integer_boundaries() {
        for len in [127, 128, 255, 256, 16300] {
            assert_eq!(
                parse_spki(&spki(&[0x2a, 3], &[], &vec![1; len])),
                Ok(PeerKey::Unknown)
            );
        }
        for der in [
            vec![0x31, 0],
            vec![0x30],
            vec![0x30, 0x81],
            vec![0x30, 0x82, 1],
            vec![0x30, 0x81, 0x7f],
            vec![0x30, 0x82, 0, 0x80],
            vec![0x30, 0x82, 1, 0],
            tlv(0x30, &[0x30, 0, 3, 1, 0]),
            tlv(0x30, &[tlv(0x30, &tlv(6, ED)), vec![3, 0]].concat()),
            spki(RSA, &[5, 0], &tlv(0x30, &[2, 1, 1])),
            spki(RSA, &[5, 0], &tlv(0x30, &[2, 1, 1, 3, 1, 3])),
            rsa_integer(&[1], &[0, 0x80]),
        ] {
            if der == rsa_integer(&[1], &[0, 0x80]) {
                assert_eq!(parse_spki(&der), Ok(PeerKey::RsaExponentOutOfRange(1)));
            } else {
                assert_eq!(parse_spki(&der), Err(PeerCertificateViolation::Malformed));
            }
        }
        assert_eq!(
            parse_spki(&rsa_integer(&vec![1; 8193], &[3])),
            Err(PeerCertificateViolation::Malformed)
        );
        for (oid, len) in [(ML44, 1312), (ML65, 1952), (ML87, 2592)] {
            for size in [0, len - 1, len + 1] {
                assert_eq!(
                    parse_spki(&spki(oid, &[], &vec![1; size])),
                    Err(PeerCertificateViolation::Malformed)
                );
            }
        }
        for params in [vec![5], vec![5, 1], tlv(6, &[0x2a])] {
            let der = spki(&[0x2a, 3], &params, &[1]);
            if params == tlv(6, &[0x2a]) {
                assert_eq!(parse_spki(&der), Ok(PeerKey::Unknown));
            } else {
                assert_eq!(parse_spki(&der), Err(PeerCertificateViolation::Malformed));
            }
        }
    }
    #[test]
    fn bounded_inputs_include_the_exact_limit() {
        let der = spki(&[0x2a, 3], &[], &vec![1; 16369]);
        assert_eq!(der.len(), 16384);
        assert_eq!(parse_spki(&der), Ok(PeerKey::Unknown));
        let too_large = spki(&[0x2a, 3], &[], &vec![1; 16370]);
        assert_eq!(
            parse_spki(&too_large),
            Err(PeerCertificateViolation::Malformed)
        );
        let base = certificate(&ec(P384, 97), false);
        let mut outer = sequence(base.as_ref()).unwrap();
        let mut tbs = outer.value(0x30).unwrap().to_vec();
        let padding = tlv(0xa3, &vec![0; 65386]);
        tbs.extend(padding);
        let cert = CertificateDer::from(tlv(
            0x30,
            &[tlv(0x30, &tbs), vec![0x30, 0, 3, 2, 0, 1]].concat(),
        ));
        assert_eq!(cert.len(), 65535);
        assert_eq!(check_leaf(Profile::Cnsa1, &cert), Ok(()));
    }
    #[test]
    fn indefinite_length_cannot_masquerade_as_a_short_length() {
        let valid = spki(&[0x2a, 3], &[], &[1; 119]);
        assert_eq!(&valid[..3], &[0x30, 0x81, 0x80]);
        let indefinite = [&[0x30, 0x80][..], &valid[3..]].concat();
        assert_eq!(
            parse_spki(&indefinite),
            Err(PeerCertificateViolation::Malformed)
        );
    }
}
