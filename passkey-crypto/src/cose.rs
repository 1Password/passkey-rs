//! Shared helpers for parsing signing keys out of COSE-encoded structures.

use coset::{
    CoseKey,
    iana::{self, EnumI64},
};
use zeroize::Zeroizing;

use crate::CoseKeyConversionError;

/// Length of an Ed25519 seed / public key.
pub const ED25519_KEY_LEN: usize = 32;
/// Length of an ML-DSA seed (all variants use a 32-byte seed).
pub const ML_DSA_SEED_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ec2Curve {
    P256,
    P384,
    P521,
}

/// A validation token that the cose key matches the expected cose algorithm
/// and has the expected format.
///
/// Use [`Ec2Curve::validate`] to get an instantiate version.
/// It's fields are explicitly private to prevent instantiation outside of this module.
#[derive(Clone, Copy)]
pub struct Ec2Validation(());

impl Ec2Curve {
    /// Get the IANA number from the curve.
    pub fn cose_curve(self) -> iana::EllipticCurve {
        match self {
            Self::P256 => iana::EllipticCurve::P_256,
            Self::P384 => iana::EllipticCurve::P_384,
            Self::P521 => iana::EllipticCurve::P_521,
        }
    }

    fn field_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// Validate the cose key versus the expected Ec2 Curve algorithm.
    /// Returns a validation token which must be used for further operations.
    pub fn validate(self, cose_key: &CoseKey) -> Result<Ec2Validation, CoseKeyConversionError> {
        if cose_key.kty != coset::RegisteredLabel::Assigned(iana::KeyType::EC2)
            || find_ec2_crv(cose_key)? != Some(self.cose_curve().to_i64())
        {
            return Err(CoseKeyConversionError::InvalidCredential);
        }
        Ok(Ec2Validation(()))
    }

    /// Get the Sec1 encoded key from the cose key.
    ///
    /// Use [`Self::validate`] to get the validation token.
    pub fn sec1_from_cose(
        self,
        _validation: Ec2Validation,
        cose_key: &CoseKey,
    ) -> Result<Vec<u8>, CoseKeyConversionError> {
        let (x, y) = extract_ec2_xy(cose_key, self.field_len())?;
        let mut point = Vec::with_capacity(1 + 2 * self.field_len());
        point.push(0x04);
        point.extend_from_slice(x);
        point.extend_from_slice(y);
        Ok(point)
    }

    /// Convert a private Sec1 point into a Cose key.
    pub fn to_cose_key(
        self,
        algorithm: iana::Algorithm,
        point: &[u8],
        scalar: Option<&[u8]>,
    ) -> CoseKey {
        // Both backends export uncompressed SEC1 points (0x04 || X || Y).
        let (x, y) = point[1..].split_at(self.field_len());
        let builder = match scalar {
            Some(d) => coset::CoseKeyBuilder::new_ec2_priv_key(
                self.cose_curve(),
                x.to_vec(),
                y.to_vec(),
                d.to_vec(),
            ),
            None => {
                coset::CoseKeyBuilder::new_ec2_pub_key(self.cose_curve(), x.to_vec(), y.to_vec())
            }
        };
        builder.algorithm(algorithm).build()
    }
}

/// Extract the `X` and `Y` coordinates from an EC2 COSE key. Requires both to be present.
fn extract_ec2_xy(
    cose_key: &CoseKey,
    field_len: usize,
) -> Result<(&[u8], &[u8]), CoseKeyConversionError> {
    let (mut x, mut y) = (None, None);
    for (key, value) in &cose_key.params {
        if let coset::Label::Int(i) = key {
            let key = iana::Ec2KeyParameter::from_i64(*i)
                .ok_or(CoseKeyConversionError::InvalidCredential)?;
            match key {
                iana::Ec2KeyParameter::X => {
                    if value.as_bytes().and_then(|v| x.replace(v)).is_some() {
                        log::warn!("Cose key has multiple entries for X coordinate");
                    }
                }
                iana::Ec2KeyParameter::Y => {
                    if value.as_bytes().and_then(|v| y.replace(v)).is_some() {
                        log::warn!("Cose key has multiple entries for Y coordinate");
                    }
                }
                _ => (),
            }
        }
    }
    let (Some(x), Some(y)) = (x, y) else {
        return Err(CoseKeyConversionError::InvalidCredential);
    };
    if x.len() != field_len || y.len() != field_len {
        return Err(CoseKeyConversionError::InvalidCredential);
    }
    Ok((x, y))
}

/// Borrow the fixed-width `D` scalar from an EC2 COSE key.
///
/// Takes a validation token, use [Ec2Curve::validate] to get one.
pub fn extract_ec2_d(
    _validation: Ec2Validation,
    cose_key: &CoseKey,
    curve: Ec2Curve,
) -> Result<&[u8], CoseKeyConversionError> {
    let bytes = cose_key
        .params
        .iter()
        .find_map(|(key, value)| {
            if *key == coset::Label::Int(iana::Ec2KeyParameter::D.to_i64()) {
                value.as_bytes()
            } else {
                None
            }
        })
        .ok_or(CoseKeyConversionError::InvalidCredential)?;
    if bytes.len() != curve.field_len() {
        return Err(CoseKeyConversionError::InvalidCredential);
    }
    Ok(bytes)
}

/// Extract the Ed25519 public key `X` from an OKP COSE key. Requires it to be present.
pub fn extract_okp_x(cose_key: &CoseKey) -> Result<[u8; ED25519_KEY_LEN], CoseKeyConversionError> {
    find_okp_x(cose_key)?.ok_or(CoseKeyConversionError::InvalidCredential)
}

/// Extract the Ed25519 public key `X` from an OKP COSE key if present.
pub fn find_okp_x(
    cose_key: &CoseKey,
) -> Result<Option<[u8; ED25519_KEY_LEN]>, CoseKeyConversionError> {
    let mut x = None;
    for (key, value) in &cose_key.params {
        if let coset::Label::Int(i) = key {
            let key = iana::OkpKeyParameter::from_i64(*i)
                .ok_or(CoseKeyConversionError::InvalidCredential)?;
            if key == iana::OkpKeyParameter::X
                && value.as_bytes().and_then(|v| x.replace(v)).is_some()
            {
                log::warn!("Cose key has multiple entries for X coordinate");
            }
        }
    }
    match x {
        Some(bytes) => bytes
            .as_slice()
            .try_into()
            .map(Some)
            .map_err(|_| CoseKeyConversionError::InvalidCredential),
        None => Ok(None),
    }
}

/// Extract the Ed25519 `D` seed from an OKP COSE key, wrapped so it zeroizes on drop.
pub fn extract_okp_d(
    cose_key: &CoseKey,
) -> Result<Zeroizing<[u8; ED25519_KEY_LEN]>, CoseKeyConversionError> {
    let bytes = cose_key
        .params
        .iter()
        .find_map(|(k, v)| {
            let coset::Label::Int(i) = k else {
                return None;
            };
            iana::OkpKeyParameter::from_i64(*i)
                .filter(|p| *p == iana::OkpKeyParameter::D)
                .and_then(|_| v.as_bytes())
        })
        .ok_or(CoseKeyConversionError::InvalidCredential)?;
    if bytes.len() != ED25519_KEY_LEN {
        return Err(CoseKeyConversionError::InvalidCredential);
    }
    let mut seed: Zeroizing<[u8; ED25519_KEY_LEN]> = Zeroizing::new([0u8; ED25519_KEY_LEN]);
    seed.copy_from_slice(bytes);
    Ok(seed)
}

/// Look up the `crv` value in an EC2 COSE key.
fn find_ec2_crv(cose_key: &CoseKey) -> Result<Option<i64>, CoseKeyConversionError> {
    find_crv(cose_key, iana::Ec2KeyParameter::Crv.to_i64())
}

/// Look up the `crv` value in an OKP COSE key.
pub fn find_okp_crv(cose_key: &CoseKey) -> Result<Option<i64>, CoseKeyConversionError> {
    find_crv(cose_key, iana::OkpKeyParameter::Crv.to_i64())
}

/// Extract the ML-DSA raw public key (`Pub`) from an AKP COSE key.
pub fn extract_akp_pub(cose_key: &CoseKey) -> Result<Vec<u8>, CoseKeyConversionError> {
    cose_key
        .params
        .iter()
        .find_map(|(k, v)| {
            let coset::Label::Int(i) = k else {
                return None;
            };
            iana::AkpKeyParameter::from_i64(*i)
                .filter(|p| *p == iana::AkpKeyParameter::Pub)
                .and_then(|_| v.as_bytes().cloned())
        })
        .ok_or(CoseKeyConversionError::InvalidCredential)
}

/// Extract the ML-DSA seed (`Priv`) from an AKP COSE key.
pub fn extract_akp_priv(
    cose_key: &CoseKey,
) -> Result<Zeroizing<[u8; ML_DSA_SEED_LEN]>, CoseKeyConversionError> {
    let bytes = cose_key
        .params
        .iter()
        .find_map(|(k, v)| {
            let coset::Label::Int(i) = k else {
                return None;
            };
            iana::AkpKeyParameter::from_i64(*i)
                .filter(|p| *p == iana::AkpKeyParameter::Priv)
                .and_then(|_| v.as_bytes())
        })
        .ok_or(CoseKeyConversionError::InvalidCredential)?;
    if bytes.len() != ML_DSA_SEED_LEN {
        return Err(CoseKeyConversionError::InvalidCredential);
    }
    let mut seed: Zeroizing<[u8; ML_DSA_SEED_LEN]> = Zeroizing::new([0u8; ML_DSA_SEED_LEN]);
    seed.copy_from_slice(bytes);
    Ok(seed)
}

fn find_crv(cose_key: &CoseKey, crv_label: i64) -> Result<Option<i64>, CoseKeyConversionError> {
    let Some(value) = cose_key.params.iter().find_map(|(k, v)| match k {
        coset::Label::Int(i) if *i == crv_label => Some(v),
        _ => None,
    }) else {
        return Ok(None);
    };
    let crv: i64 = value
        .as_integer()
        .ok_or(CoseKeyConversionError::InvalidCredential)?
        .try_into()
        .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
    Ok(Some(crv))
}
