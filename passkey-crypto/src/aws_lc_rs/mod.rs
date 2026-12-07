use coset::{
    CoseKey, CoseKeyBuilder, MlDsaVariant,
    cbor::Value,
    iana::{self, EnumI64},
};

use std::ops::RangeInclusive;

use crate::{
    CoseKeyConversionError, CryptoBackend, Pkcs8, PublicKeyT, SecretKeyT,
    cose::{
        ED25519_KEY_LEN, Ec2Curve, ML_DSA_SEED_LEN, extract_akp_priv, extract_akp_pub,
        extract_ec2_d, extract_okp_d, extract_okp_x, find_okp_crv, find_okp_x,
    },
    hash::Sha256Backend,
    rng::RngBackend,
};
use aws_lc_rs::{
    digest,
    encoding::{AsBigEndian, AsDer},
    hmac,
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1,
        ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P521_SHA512_ASN1, ECDSA_P521_SHA512_ASN1_SIGNING,
        ED25519, EcdsaKeyPair, EcdsaSigningAlgorithm, EcdsaVerificationAlgorithm, Ed25519KeyPair,
        KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87,
        ML_DSA_87_SIGNING, ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm,
        PqdsaVerificationAlgorithm, UnparsedPublicKey,
    },
};

/// Secret key backed by aws-lc-rs.
#[cfg_attr(test, derive(Debug))]
pub struct AwsLcRsSecretKey(AwsLcRsSecretKeyInner);

#[cfg_attr(test, derive(Debug))]
enum AwsLcRsSecretKeyInner {
    Ecdsa {
        curve: Ec2Curve,
        algorithm: iana::Algorithm,
        key_pair: EcdsaKeyPair,
    },
    // Secret key that uses the Ed25519 EdDSA algorithm.
    Ed25519(Ed25519KeyPair),
    // Secret key that uses an ML-DSA algorithm.
    MlDsa {
        variant: MlDsaVariant,
        key_pair: PqdsaKeyPair,
    },
}

/// Public key backed by aws-lc-rs.
pub struct AwsLcRsPublicKey(AwsLcRsPublicKeyInner);

enum AwsLcRsPublicKeyInner {
    Ecdsa {
        curve: Ec2Curve,
        algorithm: iana::Algorithm,
        point: Box<[u8]>,
    },
    // Raw 32-byte Ed25519 public key.
    Ed25519([u8; ED25519_KEY_LEN]),
    // Raw ML-DSA public key bytes together with its variant.
    MlDsa {
        variant: MlDsaVariant,
        bytes: Box<[u8]>,
    },
}

impl PublicKeyT for AwsLcRsPublicKey {
    fn verify(&self, target: &[u8], signature: &[u8]) -> Result<(), crate::Error> {
        match &self.0 {
            AwsLcRsPublicKeyInner::Ecdsa { curve, point, .. } => {
                UnparsedPublicKey::new(curve.verify_algorithm(), point.as_ref())
                    .verify(target, signature)?;
            }
            AwsLcRsPublicKeyInner::Ed25519(bytes) => {
                UnparsedPublicKey::new(&ED25519, bytes.as_slice()).verify(target, signature)?;
            }
            AwsLcRsPublicKeyInner::MlDsa { variant, bytes } => {
                UnparsedPublicKey::new(pqdsa_verify_alg(*variant), bytes.as_ref())
                    .verify(target, signature)?;
            }
        }
        Ok(())
    }

    fn der_from_cose_key(cose_key: &CoseKey) -> Result<Vec<u8>, CoseKeyConversionError> {
        let Some(coset::RegisteredLabelWithPrivate::Assigned(alg)) = cose_key.alg else {
            return Err(CoseKeyConversionError::UnsupportedAlgorithm);
        };
        if let Some(curve) = Ec2Curve::for_algorithm(alg) {
            let validation = curve.validate(cose_key)?;
            let point = curve.sec1_from_cose(validation, cose_key)?;
            let parsed = ParsedPublicKey::new(curve.verify_algorithm(), point.as_slice())
                .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
            let der = parsed
                .as_der()
                .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
            return Ok(der.as_ref().to_vec());
        }

        match alg {
            iana::Algorithm::EdDSA | iana::Algorithm::Ed25519 => {
                if !matches!(
                    cose_key.kty,
                    coset::RegisteredLabel::Assigned(iana::KeyType::OKP)
                ) {
                    return Err(CoseKeyConversionError::InvalidCredential);
                }
                if find_okp_crv(cose_key)? != Some(iana::EllipticCurve::Ed25519.to_i64()) {
                    return Err(CoseKeyConversionError::InvalidCredential);
                }
                let x = extract_okp_x(cose_key)?;
                let parsed = ParsedPublicKey::new(&ED25519, x.as_slice())
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                let der = parsed
                    .as_der()
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                Ok(der.as_ref().to_vec())
            }
            iana::Algorithm::ML_DSA_44
            | iana::Algorithm::ML_DSA_65
            | iana::Algorithm::ML_DSA_87 => {
                if !matches!(
                    cose_key.kty,
                    coset::RegisteredLabel::Assigned(iana::KeyType::AKP)
                ) {
                    return Err(CoseKeyConversionError::InvalidCredential);
                }
                let variant = MlDsaVariant::try_from(alg)
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                let pub_bytes = extract_akp_pub(cose_key)?;
                let parsed = ParsedPublicKey::new(pqdsa_verify_alg(variant), pub_bytes.as_slice())
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                let der = parsed
                    .as_der()
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                Ok(der.as_ref().to_vec())
            }
            _ => Err(CoseKeyConversionError::UnsupportedAlgorithm),
        }
    }

    fn to_cose_key(&self) -> CoseKey {
        match &self.0 {
            AwsLcRsPublicKeyInner::Ecdsa {
                curve,
                algorithm,
                point,
            } => curve.to_cose_key(*algorithm, point, None),
            AwsLcRsPublicKeyInner::Ed25519(bytes) => CoseKeyBuilder::new_okp_key()
                .algorithm(iana::Algorithm::EdDSA)
                .param(
                    iana::OkpKeyParameter::Crv.to_i64(),
                    Value::from(iana::EllipticCurve::Ed25519.to_i64()),
                )
                .param(
                    iana::OkpKeyParameter::X.to_i64(),
                    Value::from(bytes.as_slice()),
                )
                .build(),
            AwsLcRsPublicKeyInner::MlDsa { variant, bytes } => {
                CoseKeyBuilder::new_mldsa_pub_key(*variant, bytes.to_vec()).build()
            }
        }
    }
}

impl SecretKeyT for AwsLcRsSecretKey {
    type PublicKey = AwsLcRsPublicKey;

    fn from_cose_key(cose_key: &CoseKey) -> Result<Self, CoseKeyConversionError>
    where
        Self: Sized,
    {
        let Some(coset::RegisteredLabelWithPrivate::Assigned(alg)) = cose_key.alg else {
            return Err(CoseKeyConversionError::UnsupportedAlgorithm);
        };
        if let Some(curve) = Ec2Curve::for_algorithm(alg) {
            let validation = curve.validate(cose_key)?;
            let point = curve.sec1_from_cose(validation, cose_key)?;
            let d = extract_ec2_d(validation, cose_key, curve)?;
            // This constructor checks that the scalar and point belong to the same key.
            let key_pair =
                EcdsaKeyPair::from_private_key_and_public_key(curve.sign_algorithm(), d, &point)
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
            return Ok(Self(AwsLcRsSecretKeyInner::Ecdsa {
                curve,
                algorithm: ec2_cose_algorithm(alg),
                key_pair,
            }));
        }

        match alg {
            iana::Algorithm::EdDSA | iana::Algorithm::Ed25519 => {
                if !matches!(
                    cose_key.kty,
                    coset::RegisteredLabel::Assigned(iana::KeyType::OKP)
                ) {
                    return Err(CoseKeyConversionError::InvalidCredential);
                }
                if find_okp_crv(cose_key)? != Some(iana::EllipticCurve::Ed25519.to_i64()) {
                    return Err(CoseKeyConversionError::InvalidCredential);
                }
                let seed = extract_okp_d(cose_key)?;
                // When the COSE key carries the public key alongside the seed, use
                // aws-lc-rs' consistency-checked constructor so a mismatched X is rejected.
                let key_pair = match find_okp_x(cose_key)? {
                    Some(public_key) => {
                        Ed25519KeyPair::from_seed_and_public_key(seed.as_slice(), &public_key)
                    }
                    None => Ed25519KeyPair::from_seed_unchecked(seed.as_slice()),
                }
                .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                Ok(Self(AwsLcRsSecretKeyInner::Ed25519(key_pair)))
            }
            iana::Algorithm::ML_DSA_44
            | iana::Algorithm::ML_DSA_65
            | iana::Algorithm::ML_DSA_87 => {
                if !matches!(
                    cose_key.kty,
                    coset::RegisteredLabel::Assigned(iana::KeyType::AKP)
                ) {
                    return Err(CoseKeyConversionError::InvalidCredential);
                }
                let variant = MlDsaVariant::try_from(alg)
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                let seed = extract_akp_priv(cose_key)?;
                let key_pair = PqdsaKeyPair::from_seed(pqdsa_sign_alg(variant), seed.as_slice())
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                Ok(Self(AwsLcRsSecretKeyInner::MlDsa { variant, key_pair }))
            }
            _ => Err(CoseKeyConversionError::UnsupportedAlgorithm),
        }
    }

    fn sign(&mut self, target: &[u8]) -> Vec<u8> {
        match &self.0 {
            AwsLcRsSecretKeyInner::Ecdsa { key_pair, .. } => {
                let rng = SystemRandom::new();
                let signature = key_pair
                    .sign(&rng, target)
                    .expect("aws-lc-rs ECDSA signing failed");
                signature.as_ref().to_vec()
            }
            AwsLcRsSecretKeyInner::Ed25519(key_pair) => key_pair.sign(target).as_ref().to_vec(),
            AwsLcRsSecretKeyInner::MlDsa { key_pair, .. } => {
                let sig_len = key_pair.algorithm().signature_len();
                let mut signature = vec![0u8; sig_len];
                key_pair
                    .sign(target, &mut signature)
                    .expect("aws-lc-rs ML-DSA signing failed");
                signature
            }
        }
    }

    fn public_key(&self) -> Self::PublicKey {
        match &self.0 {
            AwsLcRsSecretKeyInner::Ecdsa {
                curve,
                algorithm,
                key_pair,
            } => AwsLcRsPublicKey(AwsLcRsPublicKeyInner::Ecdsa {
                curve: *curve,
                algorithm: *algorithm,
                point: key_pair.public_key().as_ref().into(),
            }),
            AwsLcRsSecretKeyInner::Ed25519(key_pair) => {
                let mut bytes = [0u8; ED25519_KEY_LEN];
                bytes.copy_from_slice(key_pair.public_key().as_ref());
                AwsLcRsPublicKey(AwsLcRsPublicKeyInner::Ed25519(bytes))
            }
            AwsLcRsSecretKeyInner::MlDsa {
                variant, key_pair, ..
            } => {
                let bytes = key_pair.public_key().as_ref().to_vec().into_boxed_slice();
                AwsLcRsPublicKey(AwsLcRsPublicKeyInner::MlDsa {
                    variant: *variant,
                    bytes,
                })
            }
        }
    }

    fn to_cose_key(&self) -> CoseKey {
        match &self.0 {
            AwsLcRsSecretKeyInner::Ecdsa {
                curve,
                algorithm,
                key_pair,
            } => {
                let d = key_pair
                    .private_key()
                    .as_be_bytes()
                    .expect("aws-lc-rs failed to marshal an EC private scalar");
                curve.to_cose_key(*algorithm, key_pair.public_key().as_ref(), Some(d.as_ref()))
            }
            AwsLcRsSecretKeyInner::Ed25519(key_pair) => {
                let seed = key_pair
                    .seed()
                    .and_then(|s| s.as_be_bytes())
                    .expect("aws-lc-rs failed to marshal an Ed25519 seed");
                CoseKeyBuilder::new_okp_key()
                    .algorithm(iana::Algorithm::EdDSA)
                    .param(
                        iana::OkpKeyParameter::Crv.to_i64(),
                        Value::from(iana::EllipticCurve::Ed25519.to_i64()),
                    )
                    .param(
                        iana::OkpKeyParameter::X.to_i64(),
                        Value::from(key_pair.public_key().as_ref()),
                    )
                    .param(
                        iana::OkpKeyParameter::D.to_i64(),
                        Value::from(seed.as_ref()),
                    )
                    .build()
            }
            AwsLcRsSecretKeyInner::MlDsa { variant, key_pair } => {
                let seed = pqdsa_extract_seed(key_pair)
                    .expect("aws-lc-rs failed to marshal an ML-DSA seed");
                CoseKeyBuilder::new_mldsa_pub_key(*variant, key_pair.public_key().as_ref().to_vec())
                    .param(
                        iana::AkpKeyParameter::Priv.to_i64(),
                        Value::from(seed.as_slice()),
                    )
                    .build()
            }
        }
    }
}

impl Pkcs8 for AwsLcRsSecretKey {
    fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, crate::Error> {
        // Aws-lc does not provide a way to parse the algorithm identifier from the pkcs8 payload
        // So we're stuck with doing trial and error.
        for (curve, algorithm) in [
            (Ec2Curve::P256, iana::Algorithm::ES256),
            (Ec2Curve::P384, iana::Algorithm::ES384),
            (Ec2Curve::P521, iana::Algorithm::ES512),
        ] {
            if let Ok(key_pair) = EcdsaKeyPair::from_pkcs8(curve.sign_algorithm(), pkcs8) {
                return Ok(Self(AwsLcRsSecretKeyInner::Ecdsa {
                    curve,
                    algorithm,
                    key_pair,
                }));
            }
        }

        if let Ok(ed_private_key) = Ed25519KeyPair::from_pkcs8(pkcs8) {
            Ok(Self(AwsLcRsSecretKeyInner::Ed25519(ed_private_key)))
        } else if let Ok(ml_dsa_pk) = PqdsaKeyPair::from_pkcs8(&ML_DSA_44_SIGNING, pkcs8) {
            Ok(Self(AwsLcRsSecretKeyInner::MlDsa {
                variant: MlDsaVariant::MlDsa44,
                key_pair: ml_dsa_pk,
            }))
        } else if let Ok(ml_dsa_pk) = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, pkcs8) {
            Ok(Self(AwsLcRsSecretKeyInner::MlDsa {
                variant: MlDsaVariant::MlDsa65,
                key_pair: ml_dsa_pk,
            }))
        } else if let Ok(ml_dsa_pk) = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, pkcs8) {
            Ok(Self(AwsLcRsSecretKeyInner::MlDsa {
                variant: MlDsaVariant::MlDsa87,
                key_pair: ml_dsa_pk,
            }))
        } else {
            Err("Unsupported algorithm in PKCS#8 payload".to_string().into())
        }
    }

    fn to_pkcs8(&self) -> Result<Vec<u8>, crate::Error> {
        match &self.0 {
            AwsLcRsSecretKeyInner::Ecdsa {
                key_pair: ecdsa_key_pair,
                ..
            } => Ok(ecdsa_key_pair.to_pkcs8v1()?.as_ref().to_vec()),
            AwsLcRsSecretKeyInner::Ed25519(ed25519_key_pair) => {
                Ok(ed25519_key_pair.to_pkcs8v1()?.as_ref().to_vec())
            }
            AwsLcRsSecretKeyInner::MlDsa { key_pair, .. } => {
                Ok(key_pair.to_pkcs8v1()?.as_ref().to_vec())
            }
        }
    }
}

#[cfg(all(test, feature = "rust-crypto", feature = "aws-lc-rs"))]
impl PartialEq<AwsLcRsSecretKey> for crate::tests::KeyAlgorithm {
    fn eq(&self, other: &AwsLcRsSecretKey) -> bool {
        match (self, &other.0) {
            (
                Self::P256,
                AwsLcRsSecretKeyInner::Ecdsa {
                    curve: Ec2Curve::P256,
                    ..
                },
            )
            | (
                Self::P384,
                AwsLcRsSecretKeyInner::Ecdsa {
                    curve: Ec2Curve::P384,
                    ..
                },
            )
            | (
                Self::P521,
                AwsLcRsSecretKeyInner::Ecdsa {
                    curve: Ec2Curve::P521,
                    ..
                },
            )
            | (Self::Ed25519, AwsLcRsSecretKeyInner::Ed25519(_)) => true,
            (_, AwsLcRsSecretKeyInner::MlDsa { variant, .. }) => matches!(
                (self, variant),
                (Self::MlDsa44, MlDsaVariant::MlDsa44)
                    | (Self::MlDsa65, MlDsaVariant::MlDsa65)
                    | (Self::MlDsa87, MlDsaVariant::MlDsa87)
            ),
            _ => false,
        }
    }
}

/// [Sha256Backend] backed by aws-lc-rs.
pub struct AwsLcRsSha2;

impl Sha256Backend for AwsLcRsSha2 {
    fn sha256(data: &[u8]) -> [u8; 32] {
        let out = digest::digest(&digest::SHA256, data);
        out.as_ref().try_into().expect("SHA-256 output is 32 bytes")
    }

    fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        let tag = hmac::sign(&key, data);
        tag.as_ref()
            .try_into()
            .expect("HMAC-SHA-256 tag is 32 bytes")
    }
}

/// [RngBackend] backed by [`aws_lc_rs::rand`].
pub struct AwsLcRsRng;

impl RngBackend for AwsLcRsRng {
    fn random_vec(len: usize) -> Vec<u8> {
        let mut data = vec![0u8; len];
        aws_lc_rs::rand::fill(&mut data).expect("aws-lc-rs RNG failure");
        data
    }

    fn random_array<const N: usize>() -> [u8; N] {
        let mut bytes = [0u8; N];
        aws_lc_rs::rand::fill(&mut bytes).expect("aws-lc-rs RNG failure");
        bytes
    }

    fn from_range(range: RangeInclusive<u8>) -> u8 {
        let low = *range.start();
        let high = *range.end();
        if low >= high {
            return low;
        }
        // span is in 2..=256 here (low < high, so at least 2 possibilities).
        let span: u16 = u16::from(high - low) + 1;
        // Largest multiple of `span` that fits in a byte: reject samples above it
        // so the modulus doesn't bias the low residues.
        let cutoff: u16 = 256 - (256 % span);
        loop {
            let mut buf = [0u8; 1];
            aws_lc_rs::rand::fill(&mut buf).expect("aws-lc-rs RNG failure");
            let sample = u16::from(buf[0]);
            if sample < cutoff {
                let offset =
                    u8::try_from(sample % span).expect("sample % span is < 256 by construction");
                return low + offset;
            }
        }
    }
}

/// [CryptoBackend] backed by aws-lc-rs.
pub struct AwsLcRsBackend;

impl CryptoBackend for AwsLcRsBackend {
    type Rng = AwsLcRsRng;

    type Sha256 = AwsLcRsSha2;

    type SecretKey = AwsLcRsSecretKey;

    fn enumerate_algorithms(&self) -> Vec<iana::Algorithm> {
        vec![
            iana::Algorithm::ES256,
            iana::Algorithm::ESP256,
            iana::Algorithm::ES384,
            iana::Algorithm::ESP384,
            iana::Algorithm::ES512,
            iana::Algorithm::ESP512,
            iana::Algorithm::EdDSA,
            iana::Algorithm::Ed25519,
            iana::Algorithm::ML_DSA_44,
            iana::Algorithm::ML_DSA_65,
            iana::Algorithm::ML_DSA_87,
        ]
    }

    fn generate_key(&self, algorithm: iana::Algorithm) -> Result<Self::SecretKey, crate::Error> {
        if let Some(curve) = Ec2Curve::for_algorithm(algorithm) {
            let key_pair = EcdsaKeyPair::generate(curve.sign_algorithm())?;
            return Ok(AwsLcRsSecretKey(AwsLcRsSecretKeyInner::Ecdsa {
                curve,
                algorithm: ec2_cose_algorithm(algorithm),
                key_pair,
            }));
        }

        match algorithm {
            iana::Algorithm::EdDSA | iana::Algorithm::Ed25519 => {
                let key_pair = Ed25519KeyPair::generate()?;
                Ok(AwsLcRsSecretKey(AwsLcRsSecretKeyInner::Ed25519(key_pair)))
            }
            iana::Algorithm::ML_DSA_44
            | iana::Algorithm::ML_DSA_65
            | iana::Algorithm::ML_DSA_87 => {
                let variant = MlDsaVariant::try_from(algorithm)
                    .expect("algorithm was matched as an ML-DSA variant");
                let key_pair = PqdsaKeyPair::generate(pqdsa_sign_alg(variant))?;
                Ok(AwsLcRsSecretKey(AwsLcRsSecretKeyInner::MlDsa {
                    variant,
                    key_pair,
                }))
            }
            _ => Err("Algorithm is unsupported".to_string().into()),
        }
    }
}

impl Ec2Curve {
    fn for_algorithm(algorithm: iana::Algorithm) -> Option<Self> {
        match algorithm {
            iana::Algorithm::ES256 | iana::Algorithm::ESP256 => Some(Self::P256),
            iana::Algorithm::ES384 | iana::Algorithm::ESP384 => Some(Self::P384),
            iana::Algorithm::ES512 | iana::Algorithm::ESP512 => Some(Self::P521),
            _ => None,
        }
    }

    fn sign_algorithm(self) -> &'static EcdsaSigningAlgorithm {
        match self {
            Self::P256 => &ECDSA_P256_SHA256_ASN1_SIGNING,
            Self::P384 => &ECDSA_P384_SHA384_ASN1_SIGNING,
            Self::P521 => &ECDSA_P521_SHA512_ASN1_SIGNING,
        }
    }

    fn verify_algorithm(self) -> &'static EcdsaVerificationAlgorithm {
        match self {
            Self::P256 => &ECDSA_P256_SHA256_ASN1,
            Self::P384 => &ECDSA_P384_SHA384_ASN1,
            Self::P521 => &ECDSA_P521_SHA512_ASN1,
        }
    }
}

fn ec2_cose_algorithm(algorithm: iana::Algorithm) -> iana::Algorithm {
    // Preserve the existing P-256 COSE encoding.
    match algorithm {
        iana::Algorithm::ESP256 => iana::Algorithm::ES256,
        _ => algorithm,
    }
}

fn pqdsa_sign_alg(variant: MlDsaVariant) -> &'static PqdsaSigningAlgorithm {
    match variant {
        MlDsaVariant::MlDsa44 => &ML_DSA_44_SIGNING,
        MlDsaVariant::MlDsa65 => &ML_DSA_65_SIGNING,
        MlDsaVariant::MlDsa87 => &ML_DSA_87_SIGNING,
    }
}

fn pqdsa_verify_alg(variant: MlDsaVariant) -> &'static PqdsaVerificationAlgorithm {
    match variant {
        MlDsaVariant::MlDsa44 => &ML_DSA_44,
        MlDsaVariant::MlDsa65 => &ML_DSA_65,
        MlDsaVariant::MlDsa87 => &ML_DSA_87,
    }
}

/// Pull the 32-byte seed out of an ML-DSA key pair's PKCS#8 v1 encoding.
fn pqdsa_extract_seed(
    key_pair: &PqdsaKeyPair,
) -> Option<zeroize::Zeroizing<[u8; ML_DSA_SEED_LEN]>> {
    // 0x04 0x22: OCTET STRING of length 34 (the PrivateKeyInfo.privateKey).
    // 0x80 0x20: [0] IMPLICIT OCTET STRING of length 32 (the seed itself).
    const TRAILER: [u8; 4] = [0x04, 0x22, 0x80, 0x20];
    let pkcs8 = key_pair.to_pkcs8v1().ok()?;
    let bytes = pkcs8.as_ref();
    let split = bytes.len().checked_sub(TRAILER.len() + ML_DSA_SEED_LEN)?;
    let (framing, seed) = bytes[split..].split_at(TRAILER.len());
    if framing != TRAILER {
        return None;
    }
    let mut out: zeroize::Zeroizing<[u8; ML_DSA_SEED_LEN]> =
        zeroize::Zeroizing::new([0u8; ML_DSA_SEED_LEN]);
    out.copy_from_slice(seed);
    Some(out)
}
