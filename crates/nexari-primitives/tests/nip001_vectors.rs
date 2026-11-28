use nexari_primitives::codec::{CodecError, CompactSize, Decode, Encode};
use nexari_primitives::{Hash256, HashDomain};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Deserialize)]
struct Nip001Vectors {
    compact_size_valid: Vec<CompactSizeValidVector>,
    compact_size_invalid: Vec<CompactSizeInvalidVector>,
    domain_hashes: Vec<DomainHashVector>,
}

#[derive(Debug, Deserialize)]
struct CompactSizeValidVector {
    value: u64,
    hex: String,
}

#[derive(Debug, Deserialize)]
struct CompactSizeInvalidVector {
    hex: String,
    expected_error: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
struct DomainHashVector {
    domain: String,
    payload_hex: String,
    expected_digest_hex: String,
}

#[test]
fn verify_nip001_test_vectors() {
    let vector_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../specs/test-vectors/nip001-codec-and-hash.json");
    let raw = std::fs::read_to_string(&vector_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", vector_path.display()));
    let vectors: Nip001Vectors =
        serde_json::from_str(&raw).expect("valid NIP-001 test vector JSON");

    assert!(!vectors.compact_size_valid.is_empty());
    for case in &vectors.compact_size_valid {
        let encoded = CompactSize(case.value).encode_to_vec();
        assert_eq!(
            hex::encode(&encoded),
            case.hex,
            "encoding mismatch for CompactSize({})",
            case.value
        );
        let decoded = CompactSize::decode_exact(&encoded).expect("valid CompactSize must decode");
        assert_eq!(decoded.0, case.value);
    }

    assert!(!vectors.compact_size_invalid.is_empty());
    for case in &vectors.compact_size_invalid {
        let bytes = hex::decode(&case.hex).expect("valid hex in invalid vector");
        let err = CompactSize::decode_exact(&bytes).expect_err(&format!(
            "expected failure for {}: {}",
            case.hex, case.reason
        ));
        match case.expected_error.as_str() {
            "NonCanonicalCompactSize" => assert_eq!(err, CodecError::NonCanonicalCompactSize),
            "UnexpectedEof" => assert_eq!(err, CodecError::UnexpectedEof),
            "TrailingBytes" => assert!(matches!(err, CodecError::TrailingBytes(_))),
            other => panic!("unexpected expected_error tag in test vector: {other}"),
        }
    }

    assert!(!vectors.domain_hashes.is_empty());
    for case in &vectors.domain_hashes {
        let domain: HashDomain = case.domain.parse().expect("valid HashDomain tag");
        let payload = hex::decode(&case.payload_hex).expect("valid hex payload");
        let digest = Hash256::domain_hash(domain, &payload);
        assert_eq!(
            digest.to_string(),
            case.expected_digest_hex,
            "digest mismatch for domain {} payload {}",
            case.domain,
            case.payload_hex
        );
    }
}
