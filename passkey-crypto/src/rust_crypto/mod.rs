use coset::{
    CoseKey, CoseKeyBuilder, MlDsaVariant,
    cbor::Value,
    iana::{self, EnumI64},
};

use crate::{
    CoseKeyConversionError, CryptoBackend, Pkcs8, PublicKeyT, SecretKeyT,
    cose::{
        Ec2Curve, ML_DSA_SEED_LEN, extract_akp_priv, extract_akp_pub, extract_ec2_d, extract_okp_d,
        extract_okp_x, find_okp_crv,
    },
    hash::Sha256Backend,
};
use ed25519_dalek::{Signer, ed25519::SignatureEncoding};
use hmac::{Hmac, KeyInit};
use ml_dsa::pkcs8::{der::AnyRef, spki::AssociatedAlgorithmIdentifier};
use ml_dsa::{
    MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed as MlDsaSeed, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey, signature::Keypair,
};
use p256::{
    elliptic_curve::Generate,
    pkcs8::{
        AssociatedOid, DecodePrivateKey, EncodePrivateKey, EncodePublicKey, PrivateKeyInfoRef,
    },
};
use sha2::{Digest, Sha256};
use signature::Verifier;

/// Secret key backed by the RustCrypto crates.
#[cfg_attr(test, derive(Debug))]
pub struct RustCryptoSecretKey(RustCryptoSecretKeyInner);

#[cfg_attr(test, derive(Debug))]
enum RustCryptoSecretKeyInner {
    // Secret key that uses the P256 ECDSA algorithm.
    P256(p256::ecdsa::SigningKey),
    // Secret key that uses the P384 ECDSA algorithm.
    P384(p384::ecdsa::SigningKey, iana::Algorithm),
    P521(p521::ecdsa::SigningKey, iana::Algorithm),
    // Secret key that uses the Ed25519 EdDSA algorithm
    Ed25519(ed25519_dalek::SigningKey),
    // Secret key that uses ML-DSA-44.
    MlDsa44(MlDsaSigningKey<MlDsa44>),
    // Secret key that uses ML-DSA-65.
    MlDsa65(MlDsaSigningKey<MlDsa65>),
    // Secret key that uses ML-DSA-87.
    MlDsa87(MlDsaSigningKey<MlDsa87>),
}

/// Public key backed by the RustCrypto crates.
pub struct RustCryptoPublicKey(RustCryptoPublicKeyInner);

enum RustCryptoPublicKeyInner {
    // Public key that uses the P256 ECDSA algorithm.
    P256(p256::ecdsa::VerifyingKey),
    // Public key that uses the P384 ECDSA algorithm.
    P384(p384::ecdsa::VerifyingKey, iana::Algorithm),
    P521(p521::ecdsa::VerifyingKey, iana::Algorithm),
    // Public key that uses the Ed25519 EdDSA algorithm
    Ed25519(ed25519_dalek::VerifyingKey),
    // Public key that uses ML-DSA-44.
    MlDsa44(MlDsaVerifyingKey<MlDsa44>),
    // Public key that uses ML-DSA-65.
    MlDsa65(MlDsaVerifyingKey<MlDsa65>),
    // Public key that uses ML-DSA-87.
    MlDsa87(MlDsaVerifyingKey<MlDsa87>),
}

impl PublicKeyT for RustCryptoPublicKey {
    fn verify(&self, target: &[u8], signature: &[u8]) -> Result<(), crate::Error> {
        match &self.0 {
            RustCryptoPublicKeyInner::P256(public_key) => {
                let signature = p256::ecdsa::Signature::from_der(signature)?;
                public_key.verify(target, &signature)?;
            }
            RustCryptoPublicKeyInner::P384(public_key, _) => {
                let signature = p384::ecdsa::Signature::from_der(signature)?;
                public_key.verify(target, &signature)?;
            }
            RustCryptoPublicKeyInner::P521(public_key, _) => {
                let signature = p521::ecdsa::Signature::from_der(signature)?;
                public_key.verify(target, &signature)?;
            }
            RustCryptoPublicKeyInner::Ed25519(public_key) => {
                let signature = ed25519_dalek::ed25519::Signature::from_slice(signature)?;
                public_key.verify(target, &signature)?;
            }
            RustCryptoPublicKeyInner::MlDsa44(public_key) => {
                verify_ml_dsa(public_key, target, signature)?;
            }
            RustCryptoPublicKeyInner::MlDsa65(public_key) => {
                verify_ml_dsa(public_key, target, signature)?;
            }
            RustCryptoPublicKeyInner::MlDsa87(public_key) => {
                verify_ml_dsa(public_key, target, signature)?;
            }
        }
        Ok(())
    }

    fn der_from_cose_key(cose_key: &CoseKey) -> Result<Vec<u8>, CoseKeyConversionError> {
        let Some(coset::RegisteredLabelWithPrivate::Assigned(alg)) = cose_key.alg else {
            return Err(CoseKeyConversionError::UnsupportedAlgorithm);
        };
        match alg {
            iana::Algorithm::ES256 | iana::Algorithm::ESP256 => {
                let curve = Ec2Curve::P256;
                let validation = curve.validate(cose_key)?;
                let point = curve.sec1_from_cose(validation, cose_key)?;
                let public_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                public_key_der(&public_key)
            }
            iana::Algorithm::ES384 | iana::Algorithm::ESP384 => {
                let curve = Ec2Curve::P384;
                let validation = curve.validate(cose_key)?;
                let point = curve.sec1_from_cose(validation, cose_key)?;
                let public_key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                public_key_der(&public_key)
            }
            iana::Algorithm::ES512 | iana::Algorithm::ESP512 => {
                let curve = Ec2Curve::P521;
                let validation = curve.validate(cose_key)?;
                let point = curve.sec1_from_cose(validation, cose_key)?;
                let public_key = p521::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                public_key_der(&public_key)
            }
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
                let public_key = ed25519_dalek::VerifyingKey::from_bytes(&x)
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;

                public_key_der(&public_key)
            }
            iana::Algorithm::ML_DSA_44 => ml_dsa_der_from_cose_key::<MlDsa44>(cose_key),
            iana::Algorithm::ML_DSA_65 => ml_dsa_der_from_cose_key::<MlDsa65>(cose_key),
            iana::Algorithm::ML_DSA_87 => ml_dsa_der_from_cose_key::<MlDsa87>(cose_key),
            _ => Err(CoseKeyConversionError::UnsupportedAlgorithm),
        }
    }

    fn to_cose_key(&self) -> CoseKey {
        match &self.0 {
            RustCryptoPublicKeyInner::P256(public_key) => Ec2Curve::P256.to_cose_key(
                iana::Algorithm::ES256,
                public_key.to_sec1_point(false).as_bytes(),
                None,
            ),
            RustCryptoPublicKeyInner::P384(public_key, algorithm) => Ec2Curve::P384.to_cose_key(
                *algorithm,
                public_key.to_sec1_point(false).as_bytes(),
                None,
            ),
            RustCryptoPublicKeyInner::P521(public_key, algorithm) => Ec2Curve::P521.to_cose_key(
                *algorithm,
                public_key.to_sec1_point(false).as_bytes(),
                None,
            ),
            RustCryptoPublicKeyInner::Ed25519(public_key) => CoseKeyBuilder::new_okp_key()
                .algorithm(iana::Algorithm::EdDSA)
                .param(
                    iana::OkpKeyParameter::Crv.to_i64(),
                    Value::from(iana::EllipticCurve::Ed25519.to_i64()),
                )
                .param(
                    iana::OkpKeyParameter::X.to_i64(),
                    Value::from(public_key.to_bytes().as_slice()),
                )
                .build(),
            RustCryptoPublicKeyInner::MlDsa44(public_key) => {
                ml_dsa_public_to_cose_key(public_key, MlDsaVariant::MlDsa44)
            }
            RustCryptoPublicKeyInner::MlDsa65(public_key) => {
                ml_dsa_public_to_cose_key(public_key, MlDsaVariant::MlDsa65)
            }
            RustCryptoPublicKeyInner::MlDsa87(public_key) => {
                ml_dsa_public_to_cose_key(public_key, MlDsaVariant::MlDsa87)
            }
        }
    }
}

impl SecretKeyT for RustCryptoSecretKey {
    type PublicKey = RustCryptoPublicKey;

    fn from_cose_key(cose_key: &CoseKey) -> Result<Self, CoseKeyConversionError>
    where
        Self: Sized,
    {
        let Some(coset::RegisteredLabelWithPrivate::Assigned(alg)) = cose_key.alg else {
            return Err(CoseKeyConversionError::UnsupportedAlgorithm);
        };
        match alg {
            iana::Algorithm::ES256 | iana::Algorithm::ESP256 => {
                let curve = Ec2Curve::P256;
                let validation = curve.validate(cose_key)?;
                let d = extract_ec2_d(validation, cose_key, curve)?;
                let secret_key = p256::ecdsa::SigningKey::from_slice(d)
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                Ok(Self(RustCryptoSecretKeyInner::P256(secret_key)))
            }
            iana::Algorithm::ES384 | iana::Algorithm::ESP384 => {
                let curve = Ec2Curve::P384;
                let validation = curve.validate(cose_key)?;
                let d = extract_ec2_d(validation, cose_key, curve)?;
                let secret_key = p384::ecdsa::SigningKey::from_slice(d)
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                let point = curve.sec1_from_cose(validation, cose_key)?;
                if secret_key.verifying_key().to_sec1_point(false).as_bytes() != point {
                    return Err(CoseKeyConversionError::InvalidCredential);
                }
                Ok(Self(RustCryptoSecretKeyInner::P384(secret_key, alg)))
            }
            iana::Algorithm::ES512 | iana::Algorithm::ESP512 => {
                let curve = Ec2Curve::P521;
                let validation = curve.validate(cose_key)?;
                let d = extract_ec2_d(validation, cose_key, curve)?;
                let secret_key = p521::ecdsa::SigningKey::from_slice(d)
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                let point = curve.sec1_from_cose(validation, cose_key)?;
                if secret_key.verifying_key().to_sec1_point(false).as_bytes() != point {
                    return Err(CoseKeyConversionError::InvalidCredential);
                }
                Ok(Self(RustCryptoSecretKeyInner::P521(secret_key, alg)))
            }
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
                Ok(Self(RustCryptoSecretKeyInner::Ed25519(
                    ed25519_dalek::SigningKey::from_bytes(&seed),
                )))
            }
            iana::Algorithm::ML_DSA_44 => Ok(Self(RustCryptoSecretKeyInner::MlDsa44(
                ml_dsa_secret_from_cose_key(cose_key)?,
            ))),
            iana::Algorithm::ML_DSA_65 => Ok(Self(RustCryptoSecretKeyInner::MlDsa65(
                ml_dsa_secret_from_cose_key(cose_key)?,
            ))),
            iana::Algorithm::ML_DSA_87 => Ok(Self(RustCryptoSecretKeyInner::MlDsa87(
                ml_dsa_secret_from_cose_key(cose_key)?,
            ))),
            _ => Err(CoseKeyConversionError::UnsupportedAlgorithm),
        }
    }

    fn sign(&mut self, target: &[u8]) -> Vec<u8> {
        match &self.0 {
            RustCryptoSecretKeyInner::P256(secret_key) => {
                let signature: p256::ecdsa::Signature = secret_key.sign(target);
                signature.to_der().to_vec()
            }
            RustCryptoSecretKeyInner::P384(secret_key, _) => {
                let signature: p384::ecdsa::Signature = secret_key.sign(target);
                signature.to_der().to_vec()
            }
            RustCryptoSecretKeyInner::P521(secret_key, _) => {
                let signature: p521::ecdsa::Signature = secret_key.sign(target);
                signature.to_der().to_vec()
            }
            RustCryptoSecretKeyInner::Ed25519(secret_key) => secret_key.sign(target).to_vec(),
            RustCryptoSecretKeyInner::MlDsa44(secret_key) => ml_dsa_sign(secret_key, target),
            RustCryptoSecretKeyInner::MlDsa65(secret_key) => ml_dsa_sign(secret_key, target),
            RustCryptoSecretKeyInner::MlDsa87(secret_key) => ml_dsa_sign(secret_key, target),
        }
    }

    fn public_key(&self) -> Self::PublicKey {
        match &self.0 {
            RustCryptoSecretKeyInner::P256(secret_key) => {
                RustCryptoPublicKey(RustCryptoPublicKeyInner::P256(*secret_key.verifying_key()))
            }
            RustCryptoSecretKeyInner::P384(secret_key, algorithm) => RustCryptoPublicKey(
                RustCryptoPublicKeyInner::P384(*secret_key.verifying_key(), *algorithm),
            ),
            RustCryptoSecretKeyInner::P521(secret_key, algorithm) => RustCryptoPublicKey(
                RustCryptoPublicKeyInner::P521(*secret_key.verifying_key(), *algorithm),
            ),
            RustCryptoSecretKeyInner::Ed25519(secret_key) => RustCryptoPublicKey(
                RustCryptoPublicKeyInner::Ed25519(secret_key.verifying_key()),
            ),
            RustCryptoSecretKeyInner::MlDsa44(secret_key) => RustCryptoPublicKey(
                RustCryptoPublicKeyInner::MlDsa44(secret_key.verifying_key()),
            ),
            RustCryptoSecretKeyInner::MlDsa65(secret_key) => RustCryptoPublicKey(
                RustCryptoPublicKeyInner::MlDsa65(secret_key.verifying_key()),
            ),
            RustCryptoSecretKeyInner::MlDsa87(secret_key) => RustCryptoPublicKey(
                RustCryptoPublicKeyInner::MlDsa87(secret_key.verifying_key()),
            ),
        }
    }

    fn to_cose_key(&self) -> CoseKey {
        match &self.0 {
            RustCryptoSecretKeyInner::P256(secret_key) => Ec2Curve::P256.to_cose_key(
                iana::Algorithm::ES256,
                secret_key.verifying_key().to_sec1_point(false).as_bytes(),
                Some(&secret_key.to_bytes()),
            ),
            RustCryptoSecretKeyInner::P384(secret_key, algorithm) => Ec2Curve::P384.to_cose_key(
                *algorithm,
                secret_key.verifying_key().to_sec1_point(false).as_bytes(),
                Some(&secret_key.to_bytes()),
            ),
            RustCryptoSecretKeyInner::P521(secret_key, algorithm) => Ec2Curve::P521.to_cose_key(
                *algorithm,
                secret_key.verifying_key().to_sec1_point(false).as_bytes(),
                Some(&secret_key.to_bytes()),
            ),
            RustCryptoSecretKeyInner::Ed25519(secret_key) => CoseKeyBuilder::new_okp_key()
                .algorithm(iana::Algorithm::EdDSA)
                .param(
                    iana::OkpKeyParameter::Crv.to_i64(),
                    Value::from(iana::EllipticCurve::Ed25519.to_i64()),
                )
                .param(
                    iana::OkpKeyParameter::X.to_i64(),
                    Value::from(secret_key.verifying_key().to_bytes().as_slice()),
                )
                .param(
                    iana::OkpKeyParameter::D.to_i64(),
                    Value::from(&secret_key.to_bytes()[..]),
                )
                .build(),
            RustCryptoSecretKeyInner::MlDsa44(secret_key) => {
                ml_dsa_secret_to_cose_key(secret_key, MlDsaVariant::MlDsa44)
            }
            RustCryptoSecretKeyInner::MlDsa65(secret_key) => {
                ml_dsa_secret_to_cose_key(secret_key, MlDsaVariant::MlDsa65)
            }
            RustCryptoSecretKeyInner::MlDsa87(secret_key) => {
                ml_dsa_secret_to_cose_key(secret_key, MlDsaVariant::MlDsa87)
            }
        }
    }
}

impl Pkcs8 for RustCryptoSecretKey {
    fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, crate::Error> {
        let info = PrivateKeyInfoRef::try_from(pkcs8)?;
        let algorithm_id = if info.algorithm.oid == p256::elliptic_curve::ALGORITHM_OID {
            info.algorithm.parameters_oid()?
        } else {
            info.algorithm.oid
        };

        const MLDSA44_OID: p256::pkcs8::ObjectIdentifier = MlDsa44::ALGORITHM_IDENTIFIER.oid;
        const MLDSA65_OID: p256::pkcs8::ObjectIdentifier = MlDsa65::ALGORITHM_IDENTIFIER.oid;
        const MLDSA87_OID: p256::pkcs8::ObjectIdentifier = MlDsa87::ALGORITHM_IDENTIFIER.oid;

        match algorithm_id {
            p256::NistP256::OID => {
                let secretkey = p256::SecretKey::from_pkcs8_der(pkcs8)?;
                Ok(Self(RustCryptoSecretKeyInner::P256(secretkey.into())))
            }
            p384::NistP384::OID => {
                let secret_key = p384::SecretKey::from_pkcs8_der(pkcs8)?;
                Ok(Self(RustCryptoSecretKeyInner::P384(
                    secret_key.into(),
                    iana::Algorithm::ES384,
                )))
            }
            p521::NistP521::OID => {
                let secret_key = p521::SecretKey::from_pkcs8_der(pkcs8)?;
                Ok(Self(RustCryptoSecretKeyInner::P521(
                    secret_key.into(),
                    iana::Algorithm::ES512,
                )))
            }
            ed25519_dalek::pkcs8::ALGORITHM_OID => {
                use ed25519_dalek::pkcs8::DecodePrivateKey;
                let private_key = ed25519_dalek::SigningKey::from_pkcs8_der(pkcs8)?;
                Ok(Self(RustCryptoSecretKeyInner::Ed25519(private_key)))
            }
            MLDSA44_OID => {
                let secretkey = ml_dsa::SigningKey::from_pkcs8_der(pkcs8)?;
                Ok(Self(RustCryptoSecretKeyInner::MlDsa44(secretkey)))
            }
            MLDSA65_OID => {
                let secretkey = ml_dsa::SigningKey::from_pkcs8_der(pkcs8)?;
                Ok(Self(RustCryptoSecretKeyInner::MlDsa65(secretkey)))
            }
            MLDSA87_OID => {
                let secretkey = ml_dsa::SigningKey::from_pkcs8_der(pkcs8)?;
                Ok(Self(RustCryptoSecretKeyInner::MlDsa87(secretkey)))
            }

            _ => Err(format!("Unsupported PKCS#8 payload of id {}", algorithm_id).into()),
        }
    }

    fn to_pkcs8(&self) -> Result<Vec<u8>, crate::Error> {
        match &self.0 {
            RustCryptoSecretKeyInner::P256(signing_key) => {
                Ok(signing_key.to_pkcs8_der()?.as_bytes().to_vec())
            }
            RustCryptoSecretKeyInner::P384(signing_key, _) => {
                Ok(signing_key.to_pkcs8_der()?.as_bytes().to_vec())
            }
            RustCryptoSecretKeyInner::P521(signing_key, _) => {
                Ok(signing_key.to_pkcs8_der()?.as_bytes().to_vec())
            }
            RustCryptoSecretKeyInner::Ed25519(signing_key) => {
                use ed25519_dalek::pkcs8::EncodePrivateKey;
                Ok(signing_key.to_pkcs8_der()?.as_bytes().to_vec())
            }
            RustCryptoSecretKeyInner::MlDsa44(signing_key) => {
                Ok(signing_key.to_pkcs8_der()?.as_bytes().to_vec())
            }
            RustCryptoSecretKeyInner::MlDsa65(signing_key) => {
                Ok(signing_key.to_pkcs8_der()?.as_bytes().to_vec())
            }
            RustCryptoSecretKeyInner::MlDsa87(signing_key) => {
                Ok(signing_key.to_pkcs8_der()?.as_bytes().to_vec())
            }
        }
    }
}

#[cfg(all(test, feature = "rust-crypto", feature = "aws-lc-rs"))]
impl PartialEq<RustCryptoSecretKey> for crate::tests::KeyAlgorithm {
    fn eq(&self, other: &RustCryptoSecretKey) -> bool {
        matches!(
            (self, &other.0),
            (Self::P256, RustCryptoSecretKeyInner::P256(_))
                | (Self::P384, RustCryptoSecretKeyInner::P384(..))
                | (Self::P521, RustCryptoSecretKeyInner::P521(..))
                | (Self::Ed25519, RustCryptoSecretKeyInner::Ed25519(_))
                | (Self::MlDsa44, RustCryptoSecretKeyInner::MlDsa44(_))
                | (Self::MlDsa65, RustCryptoSecretKeyInner::MlDsa65(_))
                | (Self::MlDsa87, RustCryptoSecretKeyInner::MlDsa87(_))
        )
    }
}

/// [Sha256Backend] backed by RustCrypto
pub struct RustCryptoSha2;

impl Sha256Backend for RustCryptoSha2 {
    /// Compute the SHA-256 of the given `data`.
    fn sha256(data: &[u8]) -> [u8; 32] {
        // SAFETY: sha256 always gives a 32 byte array
        Sha256::digest(data).into()
    }

    /// Compute the HMAC of the given data with the given key
    fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        use sha2::digest::Mac;
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac can take key of any size");
        mac.update(data);

        mac.finalize().into_bytes().into()
    }
}

/// [CryptoBackend] backed by RustCrypto.
pub struct RustCryptoBackend;

impl CryptoBackend for RustCryptoBackend {
    type Rng = crate::rng::rand::RandRng;

    type Sha256 = RustCryptoSha2;

    type SecretKey = RustCryptoSecretKey;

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
        match algorithm {
            iana::Algorithm::ES256 | iana::Algorithm::ESP256 => Ok(RustCryptoSecretKey(
                RustCryptoSecretKeyInner::P256(p256::ecdsa::SigningKey::generate()),
            )),
            iana::Algorithm::ES384 | iana::Algorithm::ESP384 => Ok(RustCryptoSecretKey(
                RustCryptoSecretKeyInner::P384(p384::ecdsa::SigningKey::generate(), algorithm),
            )),
            iana::Algorithm::ES512 | iana::Algorithm::ESP512 => Ok(RustCryptoSecretKey(
                RustCryptoSecretKeyInner::P521(p521::ecdsa::SigningKey::generate(), algorithm),
            )),
            iana::Algorithm::EdDSA | iana::Algorithm::Ed25519 => {
                let mut rng = ::rand::rng();
                Ok(RustCryptoSecretKey(RustCryptoSecretKeyInner::Ed25519(
                    ed25519_dalek::SigningKey::generate(&mut rng),
                )))
            }
            iana::Algorithm::ML_DSA_44 => Ok(RustCryptoSecretKey(
                RustCryptoSecretKeyInner::MlDsa44(ml_dsa_generate()),
            )),
            iana::Algorithm::ML_DSA_65 => Ok(RustCryptoSecretKey(
                RustCryptoSecretKeyInner::MlDsa65(ml_dsa_generate()),
            )),
            iana::Algorithm::ML_DSA_87 => Ok(RustCryptoSecretKey(
                RustCryptoSecretKeyInner::MlDsa87(ml_dsa_generate()),
            )),
            _ => Err("Algorithm is unsupported".to_string().into()),
        }
    }
}

/// Re-export of the [crate::rng::RngBackend] provided by this backend.
pub type RustCryptoRng = <RustCryptoBackend as CryptoBackend>::Rng;

fn public_key_der(public_key: &impl EncodePublicKey) -> Result<Vec<u8>, CoseKeyConversionError> {
    public_key
        .to_public_key_der()
        .map_err(|_| CoseKeyConversionError::InvalidCredential)
        .map(|key| key.as_ref().to_vec())
}

fn verify_ml_dsa<P: MlDsaParams>(
    public_key: &MlDsaVerifyingKey<P>,
    target: &[u8],
    signature: &[u8],
) -> Result<(), crate::Error> {
    let signature = MlDsaSignature::<P>::try_from(signature)?;
    public_key.verify(target, &signature)?;
    Ok(())
}

fn ml_dsa_sign<P: MlDsaParams>(secret_key: &MlDsaSigningKey<P>, target: &[u8]) -> Vec<u8> {
    let signature: MlDsaSignature<P> = secret_key.sign(target);
    signature.encode().as_slice().to_vec()
}

fn ml_dsa_generate<P: MlDsaParams>() -> MlDsaSigningKey<P> {
    MlDsaSigningKey::<P>::generate()
}

fn ml_dsa_secret_from_cose_key<P: MlDsaParams>(
    cose_key: &CoseKey,
) -> Result<MlDsaSigningKey<P>, CoseKeyConversionError> {
    if !matches!(
        cose_key.kty,
        coset::RegisteredLabel::Assigned(iana::KeyType::AKP)
    ) {
        return Err(CoseKeyConversionError::InvalidCredential);
    }
    let seed = extract_akp_priv(cose_key)?;
    let seed_bytes: [u8; ML_DSA_SEED_LEN] = *seed;
    Ok(MlDsaSigningKey::<P>::from_seed(&MlDsaSeed::from(
        seed_bytes,
    )))
}

fn ml_dsa_der_from_cose_key<P>(cose_key: &CoseKey) -> Result<Vec<u8>, CoseKeyConversionError>
where
    P: MlDsaParams + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    if !matches!(
        cose_key.kty,
        coset::RegisteredLabel::Assigned(iana::KeyType::AKP)
    ) {
        return Err(CoseKeyConversionError::InvalidCredential);
    }
    let pub_bytes = extract_akp_pub(cose_key)?;
    let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(pub_bytes.as_slice())
        .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
    let verifying_key = MlDsaVerifyingKey::<P>::decode(&encoded);
    verifying_key
        .to_public_key_der()
        .map_err(|_| CoseKeyConversionError::InvalidCredential)
        .map(|pk| pk.as_ref().to_vec())
}

fn ml_dsa_public_to_cose_key<P: MlDsaParams>(
    public_key: &MlDsaVerifyingKey<P>,
    variant: MlDsaVariant,
) -> CoseKey {
    CoseKeyBuilder::new_mldsa_pub_key(variant, public_key.encode().as_slice().to_vec()).build()
}

fn ml_dsa_secret_to_cose_key<P: MlDsaParams>(
    secret_key: &MlDsaSigningKey<P>,
    variant: MlDsaVariant,
) -> CoseKey {
    let verifying_key = secret_key.verifying_key();
    CoseKeyBuilder::new_mldsa_pub_key(variant, verifying_key.encode().as_slice().to_vec())
        .param(
            iana::AkpKeyParameter::Priv.to_i64(),
            Value::from(secret_key.to_seed().as_slice()),
        )
        .build()
}
