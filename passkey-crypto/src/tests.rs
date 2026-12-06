//! Tests for compatibility between the RustCryptoBackend and the AwsLcRsBackend.

use coset::{
    CoseKey, CoseKeyBuilder, MlDsaVariant,
    cbor::Value,
    iana::{self, EnumI64},
};

use crate::{
    CryptoBackend, PublicKeyT, SecretKeyT,
    aws_lc_rs::{AwsLcRsBackend, AwsLcRsPublicKey, AwsLcRsSecretKey, AwsLcRsSha2},
    hash::Sha256Backend,
    rust_crypto::{RustCryptoBackend, RustCryptoPublicKey, RustCryptoSecretKey, RustCryptoSha2},
};

const TEST_MESSAGES: &[&[u8]] = &[b"", b"\x72", b"passkey-rs", &[0x5a; 512]];

// RFC 6979 §A.2.5 P-256 test key.
const P256_D: [u8; 32] = [
    0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93,
    0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
];
const P256_X: [u8; 32] = [
    0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d, 0x68,
    0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6,
];
const P256_Y: [u8; 32] = [
    0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64,
    0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99,
];

// RFC 6979 §A.2.6 P-384 test key.
const P384_D: [u8; 48] = [
    0x6b, 0x9d, 0x3d, 0xad, 0x2e, 0x1b, 0x8c, 0x1c, 0x05, 0xb1, 0x98, 0x75, 0xb6, 0x65, 0x9f, 0x4d,
    0xe2, 0x3c, 0x3b, 0x66, 0x7b, 0xf2, 0x97, 0xba, 0x9a, 0xa4, 0x77, 0x40, 0x78, 0x71, 0x37, 0xd8,
    0x96, 0xd5, 0x72, 0x4e, 0x4c, 0x70, 0xa8, 0x25, 0xf8, 0x72, 0xc9, 0xea, 0x60, 0xd2, 0xed, 0xf5,
];
const P384_X: [u8; 48] = [
    0xec, 0x3a, 0x4e, 0x41, 0x5b, 0x4e, 0x19, 0xa4, 0x56, 0x86, 0x18, 0x02, 0x9f, 0x42, 0x7f, 0xa5,
    0xda, 0x9a, 0x8b, 0xc4, 0xae, 0x92, 0xe0, 0x2e, 0x06, 0xaa, 0xe5, 0x28, 0x6b, 0x30, 0x0c, 0x64,
    0xde, 0xf8, 0xf0, 0xea, 0x90, 0x55, 0x86, 0x60, 0x64, 0xa2, 0x54, 0x51, 0x54, 0x80, 0xbc, 0x13,
];
const P384_Y: [u8; 48] = [
    0x80, 0x15, 0xd9, 0xb7, 0x2d, 0x7d, 0x57, 0x24, 0x4e, 0xa8, 0xef, 0x9a, 0xc0, 0xc6, 0x21, 0x89,
    0x67, 0x08, 0xa5, 0x93, 0x67, 0xf9, 0xdf, 0xb9, 0xf5, 0x4c, 0xa8, 0x4b, 0x3f, 0x1c, 0x9d, 0xb1,
    0x28, 0x8b, 0x23, 0x1c, 0x3a, 0xe0, 0xd4, 0xfe, 0x73, 0x44, 0xfd, 0x25, 0x33, 0x26, 0x47, 0x20,
];

// RFC 6979 §A.2.7 P-521 test key.
const P521_D: [u8; 66] = [
    0x00, 0xfa, 0xd0, 0x6d, 0xaa, 0x62, 0xba, 0x3b, 0x25, 0xd2, 0xfb, 0x40, 0x13, 0x3d, 0xa7, 0x57,
    0x20, 0x5d, 0xe6, 0x7f, 0x5b, 0xb0, 0x01, 0x8f, 0xee, 0x8c, 0x86, 0xe1, 0xb6, 0x8c, 0x7e, 0x75,
    0xca, 0xa8, 0x96, 0xeb, 0x32, 0xf1, 0xf4, 0x7c, 0x70, 0x85, 0x58, 0x36, 0xa6, 0xd1, 0x6f, 0xcc,
    0x14, 0x66, 0xf6, 0xd8, 0xfb, 0xec, 0x67, 0xdb, 0x89, 0xec, 0x0c, 0x08, 0xb0, 0xe9, 0x96, 0xb8,
    0x35, 0x38,
];
const P521_X: [u8; 66] = [
    0x01, 0x89, 0x45, 0x50, 0xd0, 0x78, 0x59, 0x32, 0xe0, 0x0e, 0xaa, 0x23, 0xb6, 0x94, 0xf2, 0x13,
    0xf8, 0xc3, 0x12, 0x1f, 0x86, 0xdc, 0x97, 0xa0, 0x4e, 0x5a, 0x71, 0x67, 0xdb, 0x4e, 0x5b, 0xcd,
    0x37, 0x11, 0x23, 0xd4, 0x6e, 0x45, 0xdb, 0x6b, 0x5d, 0x53, 0x70, 0xa7, 0xf2, 0x0f, 0xb6, 0x33,
    0x15, 0x5d, 0x38, 0xff, 0xa1, 0x6d, 0x2b, 0xd7, 0x61, 0xdc, 0xac, 0x47, 0x4b, 0x9a, 0x2f, 0x50,
    0x23, 0xa4,
];
const P521_Y: [u8; 66] = [
    0x00, 0x49, 0x31, 0x01, 0xc9, 0x62, 0xcd, 0x4d, 0x2f, 0xdd, 0xf7, 0x82, 0x28, 0x5e, 0x64, 0x58,
    0x41, 0x39, 0xc2, 0xf9, 0x1b, 0x47, 0xf8, 0x7f, 0xf8, 0x23, 0x54, 0xd6, 0x63, 0x0f, 0x74, 0x6a,
    0x28, 0xa0, 0xdb, 0x25, 0x74, 0x1b, 0x5b, 0x34, 0xa8, 0x28, 0x00, 0x8b, 0x22, 0xac, 0xc2, 0x3f,
    0x92, 0x4f, 0xaa, 0xfb, 0xd4, 0xd3, 0x3f, 0x81, 0xea, 0x66, 0x95, 0x6d, 0xfe, 0xaa, 0x2b, 0xfd,
    0xfc, 0xf5,
];

// RFC 8032 §7.1 test 2 Ed25519 keypair.
const ED25519_SEED: [u8; 32] = [
    0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
    0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
];
const ED25519_PUB: [u8; 32] = [
    0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
    0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
];

fn p256_pub_cose() -> CoseKey {
    CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, P256_X.to_vec(), P256_Y.to_vec())
        .algorithm(iana::Algorithm::ES256)
        .build()
}

fn p256_priv_cose() -> CoseKey {
    CoseKeyBuilder::new_ec2_priv_key(
        iana::EllipticCurve::P_256,
        P256_X.to_vec(),
        P256_Y.to_vec(),
        P256_D.to_vec(),
    )
    .algorithm(iana::Algorithm::ES256)
    .build()
}

fn p384_pub_cose() -> CoseKey {
    CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_384, P384_X.to_vec(), P384_Y.to_vec())
        .algorithm(iana::Algorithm::ES384)
        .build()
}

fn p384_priv_cose() -> CoseKey {
    CoseKeyBuilder::new_ec2_priv_key(
        iana::EllipticCurve::P_384,
        P384_X.to_vec(),
        P384_Y.to_vec(),
        P384_D.to_vec(),
    )
    .algorithm(iana::Algorithm::ES384)
    .build()
}

fn p521_pub_cose() -> CoseKey {
    CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_521, P521_X.to_vec(), P521_Y.to_vec())
        .algorithm(iana::Algorithm::ES512)
        .build()
}

fn p521_priv_cose() -> CoseKey {
    CoseKeyBuilder::new_ec2_priv_key(
        iana::EllipticCurve::P_521,
        P521_X.to_vec(),
        P521_Y.to_vec(),
        P521_D.to_vec(),
    )
    .algorithm(iana::Algorithm::ES512)
    .build()
}

fn ed25519_pub_cose() -> CoseKey {
    CoseKeyBuilder::new_okp_key()
        .algorithm(iana::Algorithm::EdDSA)
        .param(
            iana::OkpKeyParameter::Crv.to_i64(),
            Value::from(iana::EllipticCurve::Ed25519.to_i64()),
        )
        .param(
            iana::OkpKeyParameter::X.to_i64(),
            Value::from(ED25519_PUB.as_slice()),
        )
        .build()
}

fn ed25519_priv_cose() -> CoseKey {
    CoseKeyBuilder::new_okp_key()
        .algorithm(iana::Algorithm::EdDSA)
        .param(
            iana::OkpKeyParameter::Crv.to_i64(),
            Value::from(iana::EllipticCurve::Ed25519.to_i64()),
        )
        .param(
            iana::OkpKeyParameter::X.to_i64(),
            Value::from(ED25519_PUB.as_slice()),
        )
        .param(
            iana::OkpKeyParameter::D.to_i64(),
            Value::from(ED25519_SEED.as_slice()),
        )
        .build()
}

#[test]
fn sha256_matches() {
    let inputs: &[&[u8]] = &[
        b"",
        b"abc",
        b"The quick brown fox jumps over the lazy dog",
        &[0xa5; 1024],
    ];
    for input in inputs {
        assert_eq!(AwsLcRsSha2::sha256(input), RustCryptoSha2::sha256(input));
    }
}

#[test]
fn hmac_sha256_matches() {
    let cases: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"key", b"The quick brown fox jumps over the lazy dog"),
        // RFC 4231 test case 1.
        (&[0x0b; 20], b"Hi There"),
        (&[0xaa; 131], &[0xdd; 250]),
    ];
    for (key, data) in cases {
        assert_eq!(
            AwsLcRsSha2::hmac_sha256(key, data),
            RustCryptoSha2::hmac_sha256(key, data),
        );
    }
}

#[test]
fn p256_public_der_from_cose_matches() {
    let cose = p256_pub_cose();
    let aws = AwsLcRsPublicKey::der_from_cose_key(&cose).unwrap();
    let rc = RustCryptoPublicKey::der_from_cose_key(&cose).unwrap();
    assert_eq!(aws, rc);
}

#[test]
fn p384_public_der_from_cose_matches() {
    let cose = p384_pub_cose();
    let aws = AwsLcRsPublicKey::der_from_cose_key(&cose).unwrap();
    let rc = RustCryptoPublicKey::der_from_cose_key(&cose).unwrap();
    assert_eq!(aws, rc);
}

#[test]
fn p521_public_der_from_cose_matches() {
    let cose = p521_pub_cose();
    let aws = AwsLcRsPublicKey::der_from_cose_key(&cose).unwrap();
    let rc = RustCryptoPublicKey::der_from_cose_key(&cose).unwrap();
    assert_eq!(aws, rc);
}

#[test]
fn ed25519_public_der_from_cose_matches() {
    let cose = ed25519_pub_cose();
    let aws = AwsLcRsPublicKey::der_from_cose_key(&cose).unwrap();
    let rc = RustCryptoPublicKey::der_from_cose_key(&cose).unwrap();
    assert_eq!(aws, rc);
}

#[test]
fn p256_secret_public_key_matches() {
    let cose = p256_priv_cose();
    let aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    assert_eq!(
        aws_sec.public_key().to_cose_key(),
        rc_sec.public_key().to_cose_key(),
    );
}

#[test]
fn p384_secret_public_key_matches() {
    let cose = p384_priv_cose();
    let aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    let expected = p384_pub_cose();
    assert_eq!(aws_sec.public_key().to_cose_key(), expected);
    assert_eq!(rc_sec.public_key().to_cose_key(), expected);
}

#[test]
fn p521_secret_public_key_matches() {
    let cose = p521_priv_cose();
    let aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    let expected = p521_pub_cose();
    assert_eq!(aws_sec.public_key().to_cose_key(), expected);
    assert_eq!(rc_sec.public_key().to_cose_key(), expected);
}

#[test]
fn ed25519_secret_public_key_matches() {
    let cose = ed25519_priv_cose();
    let aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    assert_eq!(
        aws_sec.public_key().to_cose_key(),
        rc_sec.public_key().to_cose_key(),
    );
}

#[test]
fn p256_secret_to_cose_matches() {
    let cose = p256_priv_cose();
    let aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    assert_eq!(aws_sec.to_cose_key(), rc_sec.to_cose_key());
}

#[test]
fn p384_secret_to_cose_matches() {
    let cose = p384_priv_cose();
    let aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    assert_eq!(aws_sec.to_cose_key(), cose);
    assert_eq!(rc_sec.to_cose_key(), cose);
}

#[test]
fn p521_secret_to_cose_matches() {
    let cose = p521_priv_cose();
    let aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    assert_eq!(aws_sec.to_cose_key(), cose);
    assert_eq!(rc_sec.to_cose_key(), cose);
}

#[test]
fn ed25519_secret_to_cose_matches() {
    let cose = ed25519_priv_cose();
    let aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    assert_eq!(aws_sec.to_cose_key(), rc_sec.to_cose_key());
}

#[test]
fn ed25519_sign_matches() {
    // Ed25519 signatures are deterministic per RFC 8032, so both backends must
    // produce identical signatures for a given key + message.
    let cose = ed25519_priv_cose();
    let mut aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let mut rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    for msg in TEST_MESSAGES {
        assert_eq!(aws_sec.sign(msg), rc_sec.sign(msg));
    }
}

// Cross-backend sign/verify tests: sign with one backend and verify with the
// other.

#[test]
fn p256_sign_rust_crypto_verify_aws_lc_rs() {
    let cose = p256_priv_cose();
    let mut rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    let aws_pub = AwsLcRsSecretKey::from_cose_key(&cose).unwrap().public_key();
    for msg in TEST_MESSAGES {
        let sig = rc_sec.sign(msg);
        aws_pub
            .verify(msg, &sig)
            .expect("aws-lc-rs must verify a RustCrypto P-256 signature");
    }
}

#[test]
fn p384_sign_rust_crypto_verify_aws_lc_rs() {
    let cose = p384_priv_cose();
    let mut rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    let aws_pub = AwsLcRsSecretKey::from_cose_key(&cose).unwrap().public_key();
    for msg in TEST_MESSAGES {
        let sig = rc_sec.sign(msg);
        aws_pub
            .verify(msg, &sig)
            .expect("aws-lc-rs must verify a RustCrypto P-384 signature");
    }
}

#[test]
fn p521_sign_rust_crypto_verify_aws_lc_rs() {
    let cose = p521_priv_cose();
    let mut rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    let aws_pub = AwsLcRsSecretKey::from_cose_key(&cose).unwrap().public_key();
    for msg in TEST_MESSAGES {
        let sig = rc_sec.sign(msg);
        aws_pub
            .verify(msg, &sig)
            .expect("aws-lc-rs must verify a RustCrypto P-521 signature");
    }
}

#[test]
fn p256_sign_aws_lc_rs_verify_rust_crypto() {
    let cose = p256_priv_cose();
    let mut aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_pub = RustCryptoSecretKey::from_cose_key(&cose)
        .unwrap()
        .public_key();
    for msg in TEST_MESSAGES {
        let sig = aws_sec.sign(msg);
        rc_pub
            .verify(msg, &sig)
            .expect("RustCrypto must verify an aws-lc-rs P-256 signature");
    }
}

#[test]
fn p384_sign_aws_lc_rs_verify_rust_crypto() {
    let cose = p384_priv_cose();
    let mut aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_pub = RustCryptoSecretKey::from_cose_key(&cose)
        .unwrap()
        .public_key();
    for msg in TEST_MESSAGES {
        let sig = aws_sec.sign(msg);
        rc_pub
            .verify(msg, &sig)
            .expect("RustCrypto must verify an aws-lc-rs P-384 signature");
    }
}

#[test]
fn p521_sign_aws_lc_rs_verify_rust_crypto() {
    let cose = p521_priv_cose();
    let mut aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_pub = RustCryptoSecretKey::from_cose_key(&cose)
        .unwrap()
        .public_key();
    for msg in TEST_MESSAGES {
        let sig = aws_sec.sign(msg);
        rc_pub
            .verify(msg, &sig)
            .expect("RustCrypto must verify an aws-lc-rs P-521 signature");
    }
}

#[test]
fn ed25519_sign_rust_crypto_verify_aws_lc_rs() {
    let cose = ed25519_priv_cose();
    let mut rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    let aws_pub = AwsLcRsSecretKey::from_cose_key(&cose).unwrap().public_key();
    for msg in TEST_MESSAGES {
        let sig = rc_sec.sign(msg);
        aws_pub
            .verify(msg, &sig)
            .expect("aws-lc-rs must verify a RustCrypto Ed25519 signature");
    }
}

#[test]
fn ed25519_sign_aws_lc_rs_verify_rust_crypto() {
    let cose = ed25519_priv_cose();
    let mut aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_pub = RustCryptoSecretKey::from_cose_key(&cose)
        .unwrap()
        .public_key();
    for msg in TEST_MESSAGES {
        let sig = aws_sec.sign(msg);
        rc_pub
            .verify(msg, &sig)
            .expect("RustCrypto must verify an aws-lc-rs Ed25519 signature");
    }
}

// ML-DSA tests.
const ML_DSA_SEED_44: [u8; 32] = [0x11; 32];
const ML_DSA_SEED_65: [u8; 32] = [0x22; 32];
const ML_DSA_SEED_87: [u8; 32] = [0x33; 32];

fn ml_dsa_priv_cose(variant: MlDsaVariant, seed: &[u8]) -> CoseKey {
    // Derive the raw public key with the RustCrypto backend so we can put it in the COSE key
    // alongside the seed.
    let priv_cose_no_pub = CoseKeyBuilder::new_mldsa_pub_key(variant, Vec::new())
        .param(
            iana::AkpKeyParameter::Priv.to_i64(),
            Value::from(seed.to_vec()),
        )
        .build();
    let secret = RustCryptoSecretKey::from_cose_key(&priv_cose_no_pub).expect("valid ml-dsa seed");
    secret.to_cose_key()
}

fn ml_dsa_pub_cose(variant: MlDsaVariant, seed: &[u8]) -> CoseKey {
    let priv_cose = ml_dsa_priv_cose(variant, seed);
    RustCryptoSecretKey::from_cose_key(&priv_cose)
        .unwrap()
        .public_key()
        .to_cose_key()
}

fn ml_dsa_der_matches(variant: MlDsaVariant, seed: &[u8]) {
    let cose = ml_dsa_pub_cose(variant, seed);
    let aws = AwsLcRsPublicKey::der_from_cose_key(&cose).unwrap();
    let rc = RustCryptoPublicKey::der_from_cose_key(&cose).unwrap();
    assert_eq!(aws, rc, "ML-DSA {:?} DER mismatch", variant);
}

#[test]
fn ml_dsa_public_der_from_cose_matches() {
    ml_dsa_der_matches(MlDsaVariant::MlDsa44, &ML_DSA_SEED_44);
    ml_dsa_der_matches(MlDsaVariant::MlDsa65, &ML_DSA_SEED_65);
    ml_dsa_der_matches(MlDsaVariant::MlDsa87, &ML_DSA_SEED_87);
}

fn ml_dsa_public_key_matches(variant: MlDsaVariant, seed: &[u8]) {
    let cose = ml_dsa_priv_cose(variant, seed);
    let aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    assert_eq!(
        aws_sec.public_key().to_cose_key(),
        rc_sec.public_key().to_cose_key(),
        "ML-DSA {:?} public key mismatch",
        variant,
    );
}

#[test]
fn ml_dsa_secret_public_key_matches() {
    ml_dsa_public_key_matches(MlDsaVariant::MlDsa44, &ML_DSA_SEED_44);
    ml_dsa_public_key_matches(MlDsaVariant::MlDsa65, &ML_DSA_SEED_65);
    ml_dsa_public_key_matches(MlDsaVariant::MlDsa87, &ML_DSA_SEED_87);
}

fn ml_dsa_secret_cose_matches(variant: MlDsaVariant, seed: &[u8]) {
    let cose = ml_dsa_priv_cose(variant, seed);
    let aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    assert_eq!(
        aws_sec.to_cose_key(),
        rc_sec.to_cose_key(),
        "ML-DSA {:?} secret COSE mismatch",
        variant,
    );
}

#[test]
fn ml_dsa_secret_to_cose_matches() {
    ml_dsa_secret_cose_matches(MlDsaVariant::MlDsa44, &ML_DSA_SEED_44);
    ml_dsa_secret_cose_matches(MlDsaVariant::MlDsa65, &ML_DSA_SEED_65);
    ml_dsa_secret_cose_matches(MlDsaVariant::MlDsa87, &ML_DSA_SEED_87);
}

fn ml_dsa_cross_verify(variant: MlDsaVariant, seed: &[u8]) {
    let cose = ml_dsa_priv_cose(variant, seed);
    let mut rc_sec = RustCryptoSecretKey::from_cose_key(&cose).unwrap();
    let mut aws_sec = AwsLcRsSecretKey::from_cose_key(&cose).unwrap();
    let aws_pub = aws_sec.public_key();
    let rc_pub = rc_sec.public_key();

    for msg in TEST_MESSAGES {
        let rc_sig = rc_sec.sign(msg);
        aws_pub
            .verify(msg, &rc_sig)
            .expect("aws-lc-rs must verify a RustCrypto ML-DSA signature");

        let aws_sig = aws_sec.sign(msg);
        rc_pub
            .verify(msg, &aws_sig)
            .expect("RustCrypto must verify an aws-lc-rs ML-DSA signature");
    }
}

#[test]
fn ml_dsa_cross_backend_sign_verify() {
    ml_dsa_cross_verify(MlDsaVariant::MlDsa44, &ML_DSA_SEED_44);
    ml_dsa_cross_verify(MlDsaVariant::MlDsa65, &ML_DSA_SEED_65);
    ml_dsa_cross_verify(MlDsaVariant::MlDsa87, &ML_DSA_SEED_87);
}

// PKCS8 Tests
mod pkcs8_keys;
use crate::Pkcs8;
use pkcs8_keys::{
    ED25519_PKCS8, MLDSA44_PKCS8, MLDSA65_PKCS8, MLDSA87_PKCS8, P256_PKCS8, P384_PKCS8, P521_PKCS8,
};

#[derive(Debug)]
pub enum KeyAlgorithm {
    P256,
    P384,
    P521,
    Ed25519,
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

fn pkcs8_cross_verify(variant: KeyAlgorithm, key: &[u8]) {
    let mut rc_sec =
        RustCryptoSecretKey::from_pkcs8(key).expect("RustCrypto failed to parse OpenSSL pkcs8");
    let mut aws_sec =
        AwsLcRsSecretKey::from_pkcs8(key).expect("AwsLcRs failed to parse OpenSSL pkcs8");

    assert_eq!(variant, rc_sec);
    assert_eq!(variant, aws_sec);

    let mut rc2aws = AwsLcRsSecretKey::from_pkcs8(&rc_sec.to_pkcs8().unwrap())
        .expect("AwsLcRs could not parse PKCS8 from RustCrypto");
    let mut aws2rc = RustCryptoSecretKey::from_pkcs8(&aws_sec.to_pkcs8().unwrap())
        .expect("RustCrypto could not parse PKCS8 from AwsLcRs");

    assert_eq!(variant, rc2aws);
    assert_eq!(variant, aws2rc);

    let rc_pub = rc_sec.public_key();
    let aws_pub = aws_sec.public_key();
    let rc2aws_pub = rc2aws.public_key();
    let aws2rc_pub = aws2rc.public_key();

    for msg in TEST_MESSAGES {
        let signatures = [
            (rc_sec.sign(msg), "rc"),
            (aws_sec.sign(msg), "aws"),
            (rc2aws.sign(msg), "rc2aws"),
            (aws2rc.sign(msg), "aws2rc"),
        ];
        for (sign, src) in signatures {
            assert!(
                rc_pub.verify(msg, &sign).is_ok(),
                "Rust crypto could not verify signature from {}",
                src
            );
            assert!(
                aws_pub.verify(msg, &sign).is_ok(),
                "AwsLcRs could not verify signature from {}",
                src
            );
            assert!(
                rc2aws_pub.verify(msg, &sign).is_ok(),
                "AwsLcRs from Rust Crypto could not verify signature from {}",
                src
            );
            assert!(
                aws2rc_pub.verify(msg, &sign).is_ok(),
                "Rust crypto from AwsLcRs could not verify signature from {}",
                src
            );
        }
    }
}

#[test]
fn p256_pkcs8_cross_verify() {
    pkcs8_cross_verify(KeyAlgorithm::P256, &P256_PKCS8);
}

#[test]
fn p384_pkcs8_cross_verify() {
    pkcs8_cross_verify(KeyAlgorithm::P384, &P384_PKCS8);
}

#[test]
fn p521_pkcs8_cross_verify() {
    pkcs8_cross_verify(KeyAlgorithm::P521, &P521_PKCS8);
}

#[test]
fn p384_cross_verify() {
    for algorithm in [iana::Algorithm::ES384, iana::Algorithm::ESP384] {
        ec2_cross_verify(algorithm, KeyAlgorithm::P384);
    }
}

#[test]
fn p521_cross_verify() {
    for algorithm in [iana::Algorithm::ES512, iana::Algorithm::ESP512] {
        ec2_cross_verify(algorithm, KeyAlgorithm::P521);
    }
}

fn ec2_cross_verify(algorithm: iana::Algorithm, variant: KeyAlgorithm) {
    assert!(
        RustCryptoBackend
            .enumerate_algorithms()
            .contains(&algorithm)
    );
    assert!(AwsLcRsBackend.enumerate_algorithms().contains(&algorithm));

    let mut rc = RustCryptoBackend.generate_key(algorithm).unwrap();
    let mut aws = AwsLcRsBackend.generate_key(algorithm).unwrap();

    let rc_cose = rc.to_cose_key();
    let aws_cose = aws.to_cose_key();
    assert_eq!(rc_cose.alg, Some(coset::Algorithm::Assigned(algorithm)));
    assert_eq!(aws_cose.alg, Some(coset::Algorithm::Assigned(algorithm)));

    let mut rc_import = RustCryptoSecretKey::from_cose_key(&aws_cose).unwrap();
    let mut aws_import = AwsLcRsSecretKey::from_cose_key(&rc_cose).unwrap();
    assert_eq!(rc_import.to_cose_key(), aws_cose);
    assert_eq!(aws_import.to_cose_key(), rc_cose);

    for public_key in [
        rc.public_key().to_cose_key(),
        aws.public_key().to_cose_key(),
    ] {
        assert_eq!(public_key.alg, Some(coset::Algorithm::Assigned(algorithm)));
        assert_eq!(
            RustCryptoPublicKey::der_from_cose_key(&public_key).unwrap(),
            AwsLcRsPublicKey::der_from_cose_key(&public_key).unwrap(),
        );
    }

    for message in TEST_MESSAGES {
        aws_import
            .public_key()
            .verify(message, &rc.sign(message))
            .unwrap();
        rc.public_key()
            .verify(message, &aws_import.sign(message))
            .unwrap();
        rc_import
            .public_key()
            .verify(message, &aws.sign(message))
            .unwrap();
        aws.public_key()
            .verify(message, &rc_import.sign(message))
            .unwrap();
    }

    let mut wrong_curve = rc_cose.clone();
    let (_, curve) = wrong_curve
        .params
        .iter_mut()
        .find(|(label, _)| *label == coset::Label::Int(iana::Ec2KeyParameter::Crv.to_i64()))
        .unwrap();
    *curve = Value::from(iana::EllipticCurve::P_256.to_i64());
    assert!(RustCryptoSecretKey::from_cose_key(&wrong_curve).is_err());
    assert!(AwsLcRsSecretKey::from_cose_key(&wrong_curve).is_err());
    assert!(RustCryptoPublicKey::der_from_cose_key(&wrong_curve).is_err());
    assert!(AwsLcRsPublicKey::der_from_cose_key(&wrong_curve).is_err());

    pkcs8_cross_verify(variant, &rc.to_pkcs8().unwrap());
}

#[test]
fn ed25519_pkcs8_cross_verify() {
    pkcs8_cross_verify(KeyAlgorithm::Ed25519, &ED25519_PKCS8);
}

#[test]
fn mldsa44_pkcs8_cross_verify() {
    pkcs8_cross_verify(KeyAlgorithm::MlDsa44, &MLDSA44_PKCS8);
}

#[test]
fn mldsa65_pkcs8_cross_verify() {
    pkcs8_cross_verify(KeyAlgorithm::MlDsa65, &MLDSA65_PKCS8);
}

#[test]
fn mldsa87_pkcs8_cross_verify() {
    pkcs8_cross_verify(KeyAlgorithm::MlDsa87, &MLDSA87_PKCS8);
}
