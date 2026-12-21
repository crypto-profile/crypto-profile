//! The sealed box's framings. Version 1: version, ephemeral P-384 point, nonce, ciphertext and tag.
//! Version 2: version, ML-KEM-1024 ciphertext, nonce, ciphertext and tag.
use crate::algorithm::KemAlgorithm;
use crate::error::CryptoError;

/// The sealed-blob format version byte.
pub const VERSION: u8 = 1;
/// The length of the uncompressed ephemeral P-384 point.
pub const EPHEMERAL_KEY_LEN: usize = 97;
/// The AES-GCM nonce length in a sealed blob.
pub const NONCE_LEN: usize = 12;
/// The AES-GCM tag length in a sealed blob.
pub const TAG_LEN: usize = 16;
/// The length of the version, ephemeral point and nonce that precede the ciphertext.
pub const HEADER_LEN: usize = 1 + EPHEMERAL_KEY_LEN + NONCE_LEN;
/// The shortest valid blob: a header, one ciphertext byte and a tag.
pub const MIN_BLOB_LEN: usize = HEADER_LEN + 1 + TAG_LEN;
const UNCOMPRESSED_POINT: u8 = 0x04;

/// The fields of a parsed sealed blob.
#[derive(Debug)]
pub struct BlobParts<'a> {
    /// The uncompressed ephemeral P-384 point.
    pub ephemeral: &'a [u8],
    /// The AES-GCM nonce.
    pub nonce: [u8; NONCE_LEN],
    /// The ciphertext followed by the tag.
    pub sealed: &'a [u8],
}

/// The blob length for a plaintext of `plaintext_len` bytes.
pub fn sealed_len(plaintext_len: usize) -> usize {
    HEADER_LEN + plaintext_len + TAG_LEN
}

/// Splits a blob into its parts, refusing a short blob, another version or a non-uncompressed point.
pub fn parse_blob(blob: &[u8]) -> Result<BlobParts<'_>, CryptoError> {
    if blob.len() < MIN_BLOB_LEN {
        return Err(CryptoError::SealBlob);
    }
    if blob[0] != VERSION {
        return Err(CryptoError::SealVersion);
    }
    if blob[1] != UNCOMPRESSED_POINT {
        return Err(CryptoError::SealEphemeralKey);
    }
    let nonce = blob[1 + EPHEMERAL_KEY_LEN..HEADER_LEN]
        .try_into()
        .map_err(|_| CryptoError::SealBlob)?;
    Ok(BlobParts {
        ephemeral: &blob[1..1 + EPHEMERAL_KEY_LEN],
        nonce,
        sealed: &blob[HEADER_LEN..],
    })
}

/// The version byte of the ML-KEM-1024 sealed-blob format.
pub const VERSION_MLKEM: u8 = 2;
/// The length of the ML-KEM-1024 ciphertext in a version-2 blob.
pub const KEM_CIPHERTEXT_LEN: usize = KemAlgorithm::MlKem1024.ciphertext_len();
/// The length of the version, KEM ciphertext and nonce that precede the ciphertext in version 2.
pub const HEADER_LEN_MLKEM: usize = 1 + KEM_CIPHERTEXT_LEN + NONCE_LEN;
/// The shortest valid version-2 blob: a header, one ciphertext byte and a tag.
pub const MIN_BLOB_LEN_MLKEM: usize = HEADER_LEN_MLKEM + 1 + TAG_LEN;

/// The fields of a parsed version-2 sealed blob.
#[derive(Debug)]
pub struct BlobPartsMlKem<'a> {
    /// The ML-KEM-1024 ciphertext.
    pub kem_ciphertext: &'a [u8],
    /// The AES-GCM nonce.
    pub nonce: [u8; NONCE_LEN],
    /// The ciphertext followed by the tag.
    pub sealed: &'a [u8],
}

/// The version-2 blob length for a plaintext of `plaintext_len` bytes.
pub fn sealed_len_mlkem(plaintext_len: usize) -> usize {
    HEADER_LEN_MLKEM + plaintext_len + TAG_LEN
}

/// Splits a version-2 blob into its parts, refusing an empty blob, another version or a short blob.
pub fn parse_blob_mlkem(blob: &[u8]) -> Result<BlobPartsMlKem<'_>, CryptoError> {
    let Some(&version) = blob.first() else {
        return Err(CryptoError::SealBlob);
    };
    if version != VERSION_MLKEM {
        return Err(CryptoError::SealVersion);
    }
    if blob.len() < MIN_BLOB_LEN_MLKEM {
        return Err(CryptoError::SealBlob);
    }
    let nonce = blob[1 + KEM_CIPHERTEXT_LEN..HEADER_LEN_MLKEM]
        .try_into()
        .map_err(|_| CryptoError::SealBlob)?;
    Ok(BlobPartsMlKem {
        kem_ciphertext: &blob[1..1 + KEM_CIPHERTEXT_LEN],
        nonce,
        sealed: &blob[HEADER_LEN_MLKEM..],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(len: usize) -> Vec<u8> {
        let mut b = vec![0u8; len];
        b[0] = VERSION;
        b[1] = 0x04;
        b
    }

    #[test]
    fn the_v1_layout_is_pinned() {
        assert_eq!(
            (VERSION, EPHEMERAL_KEY_LEN, NONCE_LEN, TAG_LEN, HEADER_LEN),
            (1, 97, 12, 16, 110)
        );
        assert_eq!(MIN_BLOB_LEN, 127);
        assert_eq!(sealed_len(95), 110 + 95 + 16);
    }

    #[test]
    fn a_blob_splits_into_ephemeral_nonce_and_sealed_bytes() {
        let mut b = blob(MIN_BLOB_LEN);
        b[EPHEMERAL_KEY_LEN] = 0xEE;
        b[1 + EPHEMERAL_KEY_LEN] = 0xAA;
        b[HEADER_LEN - 1] = 0xAB;
        b[HEADER_LEN] = 0xBB;
        let p = parse_blob(&b).unwrap();
        assert_eq!(
            (
                p.ephemeral.len(),
                p.ephemeral[0],
                p.ephemeral[EPHEMERAL_KEY_LEN - 1]
            ),
            (EPHEMERAL_KEY_LEN, 0x04, 0xEE)
        );
        assert_eq!((p.nonce[0], p.nonce[NONCE_LEN - 1]), (0xAA, 0xAB));
        assert_eq!((p.sealed.len(), p.sealed[0]), (1 + TAG_LEN, 0xBB));
        assert_eq!(
            parse_blob(&blob(4096)).unwrap().sealed.len(),
            4096 - HEADER_LEN
        );
    }

    #[test]
    fn a_short_blob_or_another_version_or_point_form_is_refused_in_that_order() {
        assert!(matches!(
            parse_blob(&blob(MIN_BLOB_LEN - 1)),
            Err(CryptoError::SealBlob)
        ));
        assert!(matches!(parse_blob(&[]), Err(CryptoError::SealBlob)));
        let mut short_v2 = blob(MIN_BLOB_LEN - 1);
        short_v2[0] = 2;
        assert!(matches!(parse_blob(&short_v2), Err(CryptoError::SealBlob)));
        let mut v2 = blob(MIN_BLOB_LEN);
        v2[0] = 2;
        v2[1] = 0x02;
        assert!(matches!(parse_blob(&v2), Err(CryptoError::SealVersion)));
        let mut compressed = blob(MIN_BLOB_LEN);
        compressed[1] = 0x02;
        assert!(matches!(
            parse_blob(&compressed),
            Err(CryptoError::SealEphemeralKey)
        ));
    }

    fn blob_v2(len: usize) -> Vec<u8> {
        let mut b = vec![0u8; len];
        if let Some(v) = b.first_mut() {
            *v = 2;
        }
        b
    }

    #[test]
    fn v2_constants() {
        assert_eq!(KEM_CIPHERTEXT_LEN, 1568);
        assert_eq!(HEADER_LEN_MLKEM, 1581);
        assert_eq!(MIN_BLOB_LEN_MLKEM, 1598);
        assert_eq!(VERSION_MLKEM, 2);
        assert_eq!(sealed_len_mlkem(1), 1598);
    }

    #[test]
    fn v2_min_length_boundary() {
        let b = blob_v2(1598);
        let p = parse_blob_mlkem(&b).unwrap();
        assert_eq!((p.kem_ciphertext.len(), p.sealed.len()), (1568, 17));
        assert!(matches!(
            parse_blob_mlkem(&blob_v2(1597)),
            Err(CryptoError::SealBlob)
        ));
    }

    #[test]
    fn v2_parse_refuses_empty_and_other_versions() {
        assert!(matches!(parse_blob_mlkem(&[]), Err(CryptoError::SealBlob)));
        let mut long_v1 = blob_v2(2000);
        long_v1[0] = 1;
        assert!(matches!(
            parse_blob_mlkem(&long_v1),
            Err(CryptoError::SealVersion)
        ));
        let mut short_v1 = blob_v2(10);
        short_v1[0] = 1;
        assert!(matches!(
            parse_blob_mlkem(&short_v1),
            Err(CryptoError::SealVersion)
        ));
    }

    #[test]
    fn v1_parser_refuses_a_v2_blob() {
        assert!(matches!(
            parse_blob(&blob_v2(1598)),
            Err(CryptoError::SealVersion)
        ));
    }

    #[test]
    fn v2_fields_are_sliced_in_order() {
        let mut b = blob_v2(HEADER_LEN_MLKEM + 20);
        b[1..1569].fill(0xAA);
        b[1569..1581].fill(0xBB);
        b[1581..].fill(0xCC);
        let p = parse_blob_mlkem(&b).unwrap();
        assert_eq!(p.kem_ciphertext, &[0xAA; 1568][..]);
        assert_eq!(p.nonce, [0xBB; NONCE_LEN]);
        assert_eq!(p.sealed, &[0xCC; 20][..]);
    }
}
