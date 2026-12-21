use passkey_crypto::{CryptoBackend, iana, rng::RngBackend};
use passkey_types::{
    ctap2::{Aaguid, Ctap2Error, Flags},
    webauthn,
};

use crate::{CredentialStore, UserValidationMethod, user_validation::UiHint};

pub mod extensions;
mod get_assertion;
mod get_info;
mod make_credential;

use extensions::Extensions;

/// The length of credentialId that should be randomly generated during a credential creation operation.
///
/// The value has a maximum of `64` per the [webauthn specification]. The minimum is a library enforced as `16`.
///
/// It is recommended to randomize this if possible to avoid authenticator fingerprinting.
///
/// [webauthn specification]: https://www.w3.org/TR/webauthn-3/#user-handle
#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
pub struct CredentialIdLength(u8);

impl CredentialIdLength {
    /// The default length of a credentialId to generate.
    ///
    /// This value is the same as [`Self::default`], but available in
    /// `const` contexts.
    pub const DEFAULT: Self = Self(Self::MIN);

    const MIN: u8 = 16;

    // "A user handle is an opaque byte sequence with a maximum size of 64 bytes..."
    // Ref: https://www.w3.org/TR/webauthn-3/#user-handle
    const MAX: u8 = 64;

    /// Generates and returns a uniformly random [CredentialIdLength].
    pub fn randomized<Rng: RngBackend>() -> Self {
        let length = Rng::from_range(Self::MIN..=Self::MAX);
        Self(length)
    }
}

impl Default for CredentialIdLength {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl From<u8> for CredentialIdLength {
    fn from(value: u8) -> Self {
        // Clamp to the specification's maximum.
        let value = core::cmp::min(Self::MAX, value);
        // Round values less then what we support up to the default.
        let value = core::cmp::max(Self::MIN, value);
        Self(value)
    }
}

impl From<CredentialIdLength> for usize {
    fn from(value: CredentialIdLength) -> Self {
        usize::from(value.0)
    }
}

trait ValidationOptions {
    fn uv(&self) -> bool;
    fn up(&self) -> bool;
}

impl ValidationOptions for passkey_types::ctap2::make_credential::Options {
    fn uv(&self) -> bool {
        self.uv
    }

    fn up(&self) -> bool {
        self.up
    }
}

impl ValidationOptions for passkey_types::ctap2::get_assertion::Options {
    fn uv(&self) -> bool {
        self.uv
    }

    fn up(&self) -> bool {
        self.up
    }
}

/// A virtual authenticator with all the necessary state and information.
pub struct Authenticator<S, U, C> {
    /// The authenticator's AAGUID
    aaguid: Aaguid,
    /// Provides credential storage capabilities
    store: S,
    /// Current supported algorithms by the authenticator
    algs: Vec<iana::Algorithm>,

    /// Currently supported, but discouraged algorithms.
    ///
    /// These MUST be in [`Self::algs`], but will only be created if the RP doesn't support any other
    /// algorithm in [`Self::algs`].
    discouraged_algs: Vec<iana::Algorithm>,

    /// Current supported transports that this authenticator can use to communicate.
    ///
    /// Default values are [`webauthn::AuthenticatorTransport::Internal`] and
    /// [`webauthn::AuthenticatorTransport::Hybrid`].
    transports: Vec<webauthn::AuthenticatorTransport>,
    /// Provider of user verification factor.
    user_validation: U,

    /// Value to control whether the authenticator will save new credentials with a signature counter.
    /// The default value is `false`.
    ///
    /// NOTE: Using a counter with a credential that will sync is not recommended and can cause friction
    /// with the distributed nature of synced keys. It can also cause issues with backup and restore functionality.
    make_credentials_with_signature_counter: bool,

    /// The length of the credentialId made during a creation operation.
    credential_id_length: CredentialIdLength,

    /// Supported authenticator extensions
    extensions: Extensions,

    /// The cryptographic backend of the Authenticator
    crypto: C,
}

impl<S, U, C> Authenticator<S, U, C>
where
    S: CredentialStore,
    U: UserValidationMethod,
    C: CryptoBackend,
{
    /// Create an authenticator with a known aaguid, a backing storage and a User verification system.
    pub fn new(aaguid: Aaguid, store: S, user: U, crypto: C) -> Self {
        Self {
            aaguid,
            store,
            algs: crypto.enumerate_algorithms(),
            discouraged_algs: Vec::new(),
            transports: vec![
                webauthn::AuthenticatorTransport::Internal,
                webauthn::AuthenticatorTransport::Hybrid,
            ],
            user_validation: user,
            make_credentials_with_signature_counter: false,
            credential_id_length: CredentialIdLength::default(),
            extensions: Extensions::default(),
            crypto,
        }
    }

    /// Set whether the authenticator should save new credentials with a signature counter.
    ///
    /// NOTE: Using a counter with a credential that will sync is not recommended and can cause friction
    /// with the distributed nature of synced keys. It can also cause issues with backup and restore functionality.
    pub fn set_make_credentials_with_signature_counter(&mut self, value: bool) {
        self.make_credentials_with_signature_counter = value;
    }

    /// Get whether the authenticator will save new credentials with a signature counter.
    pub fn make_credentials_with_signature_counter(&self) -> bool {
        self.make_credentials_with_signature_counter
    }

    /// Set the length of credentialId to generate when creating a new credential.
    pub fn set_make_credential_id_length(&mut self, length: CredentialIdLength) {
        self.credential_id_length = length;
    }

    /// Get the current length of credential that will be generated when making a new credential.
    pub fn make_credential_id_length(&self) -> CredentialIdLength {
        self.credential_id_length
    }

    /// Override the crypto backend's algorithm enumeration into a subset of what it supports.
    ///
    /// If the provided list does not intersect with the crypto backend's supported algorithms,
    /// this method will return an error.
    pub fn set_algorithms(&mut self, algs: &[iana::Algorithm]) -> Result<(), Ctap2Error> {
        let retained = self.backend_supports_algs(algs)?;
        self.algs = retained;
        Ok(())
    }

    fn backend_supports_algs(
        &self,
        algs: &[iana::Algorithm],
    ) -> Result<Vec<iana::Algorithm>, Ctap2Error> {
        // iana::Algorithm doesn't implement hash, so we gotta loop
        let backend_supported = self.crypto.enumerate_algorithms();
        let retained: Vec<_> = algs
            .iter()
            .filter(|alg| backend_supported.contains(*alg))
            .cloned()
            .collect();
        if retained.is_empty() {
            Err(Ctap2Error::UnsupportedAlgorithm)
        } else {
            Ok(retained)
        }
    }

    /// Set discouraged algorithms,
    ///
    /// These algorithms must be available in the authenticator's supported algorithm list,
    /// but will only be created if the RP only supports one of these algorithms and not any others
    /// supported by the authenticator.
    ///
    /// It is recommended to call this only after [`Self::set_algorithms`] since it will check availability
    /// of these algorithms by the authenticator, otherwise it will return an error.
    pub fn set_discouraged_algorithms(
        &mut self,
        algs: &[iana::Algorithm],
    ) -> Result<(), Ctap2Error> {
        let retained = self.backend_supports_algs(algs)?;

        for alg in retained.as_slice() {
            if !self.algs.contains(alg) {
                return Err(Ctap2Error::UnsupportedAlgorithm);
            }
        }
        self.discouraged_algs = retained;
        Ok(())
    }

    /// Access the [`CredentialStore`] to look into what is stored.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Exclusively access the [`CredentialStore`] to look into what is stored and modify it if needed.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Access the authenticator's [`Aaguid`]
    pub fn aaguid(&self) -> &Aaguid {
        &self.aaguid
    }

    /// Return the current attachment type for this authenticator.
    pub fn attachment_type(&self) -> webauthn::AuthenticatorAttachment {
        // TODO: Make this variable depending on the transport.
        webauthn::AuthenticatorAttachment::Platform
    }

    /// Validate `params` with the following steps
    ///     1. For each element of `params`:
    ///         1-2: Handled during deserialization
    ///         3. If the element specifies an algorithm that is supported by the authenticator, and
    ///            no algorithm has yet been chosen by this loop, then let the algorithm specified by
    ///            the current element be the chosen algorithm.
    ///     2. If the loop completes and no algorithm was chosen then return [`Ctap2Error::UnsupportedAlgorithm`].
    /// Note: This loop chooses the first occurrence of an algorithm identifier supported by this
    ///       authenticator but always iterates over every element of `params` to validate them.
    pub fn choose_algorithm(
        &self,
        params: &[webauthn::PublicKeyCredentialParameters],
    ) -> Result<iana::Algorithm, Ctap2Error> {
        let unideal_algs = self.discouraged_algs.as_slice();
        let mut retained_unideal_algs = params
            .iter()
            .filter(|param| unideal_algs.contains(&param.alg));
        params
            .iter()
            .filter(|param| !unideal_algs.contains(&param.alg))
            .find(|param| self.algs.contains(&param.alg))
            .or_else(|| retained_unideal_algs.find(|param| self.algs.contains(&param.alg)))
            .map(|param| param.alg)
            .ok_or(Ctap2Error::UnsupportedAlgorithm)
    }

    /// Builder method for overwriting the authenticator's supported transports.
    pub fn transports(self, transports: Vec<webauthn::AuthenticatorTransport>) -> Self {
        Self { transports, ..self }
    }

    /// Collect user consent if required. This step MUST happen before the following steps due
    ///    to privacy reasons (i.e., authenticator cannot disclose existence of a credential
    ///    until the user interacted with the device):
    ///     1. If the "uv" option was specified and set to true:
    ///         1. If device doesn’t support user-identifiable gestures, return the
    ///            CTAP2_ERR_UNSUPPORTED_OPTION error.
    ///         2. Collect a user-identifiable gesture. If gesture validation fails, return the
    ///            CTAP2_ERR_OPERATION_DENIED error.
    ///     2. If the "up" option was specified and set to true, collect the user’s consent.
    ///         1. If no consent is obtained and a timeout occurs, return the
    ///            CTAP2_ERR_OPERATION_DENIED error.
    async fn check_user(
        &self,
        hint: UiHint<'_, <U as UserValidationMethod>::PasskeyItem>,
        options: &impl ValidationOptions,
    ) -> Result<Flags, Ctap2Error> {
        if options.uv() && self.user_validation.is_verification_enabled() != Some(true) {
            return Err(Ctap2Error::UnsupportedOption);
        };

        let check_result = self
            .user_validation
            .check_user(hint, options.up(), options.uv())
            .await?;

        if options.up() && !check_result.presence {
            return Err(Ctap2Error::OperationDenied);
        }

        if options.uv() && !check_result.verification {
            return Err(Ctap2Error::OperationDenied);
        }

        let mut flags = Flags::empty();
        if check_result.presence {
            flags |= Flags::UP;
        }

        if check_result.verification {
            flags |= Flags::UV;
        }

        Ok(flags)
    }

    /// Set the hmac-secret extension as a supported extension
    pub fn hmac_secret(mut self, ext: extensions::HmacSecretConfig) -> Self {
        self.extensions.hmac_secret = Some(ext);
        self
    }
}

#[cfg(test)]
mod tests;
