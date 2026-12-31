use crate::rp_id_verifier::tests::TestFetcher;

use super::*;
use coset::iana;
use passkey_authenticator::{MemoryStore, MockUserValidationMethod, StoreInfo, UserCheck};
use passkey_crypto::{AvailableBackend, AvailableRng, AvailableSha2, rng::RngBackend};
use passkey_types::{Bytes, ctap2, encoding::try_from_base64url, webauthn::CollectedClientData};
use serde::Deserialize;
use url::{ParseError, Url};

mod ext_prf;

fn good_credential_creation_options() -> webauthn::PublicKeyCredentialCreationOptions {
    webauthn::PublicKeyCredentialCreationOptions {
        rp: webauthn::PublicKeyCredentialRpEntity {
            id: Some("future.1password.com".into()),
            name: "future.1password.com".into(),
        },
        user: webauthn::PublicKeyCredentialUserEntity {
            id: AvailableRng::random_vec(16).into(),
            display_name: "wendy".into(),
            name: "wendy".into(),
        },
        challenge: AvailableRng::random_vec(32).into(),
        pub_key_cred_params: vec![webauthn::PublicKeyCredentialParameters {
            ty: webauthn::PublicKeyCredentialType::PublicKey,
            alg: iana::Algorithm::ES256,
        }],
        timeout: None,
        exclude_credentials: Default::default(),
        authenticator_selection: Default::default(),
        hints: Some(vec![webauthn::PublicKeyCredentialHints::ClientDevice]),
        attestation: Default::default(),
        attestation_formats: Default::default(),
        extensions: Default::default(),
    }
}

fn good_credential_request_options(
    credential_id: impl Into<Bytes>,
) -> webauthn::PublicKeyCredentialRequestOptions {
    webauthn::PublicKeyCredentialRequestOptions {
        challenge: AvailableRng::random_vec(32).into(),
        timeout: None,
        rp_id: Some("future.1password.com".into()),
        allow_credentials: Some(vec![webauthn::PublicKeyCredentialDescriptor {
            ty: webauthn::PublicKeyCredentialType::PublicKey,
            id: credential_id.into(),
            transports: None,
        }]),
        user_verification: Default::default(),
        hints: Some(vec![webauthn::PublicKeyCredentialHints::ClientDevice]),
        attestation: Default::default(),
        attestation_formats: Default::default(),
        extensions: Default::default(),
    }
}

fn uv_mock_with_creation(times: usize) -> MockUserValidationMethod {
    let mut user_mock = MockUserValidationMethod::new();
    user_mock
        .expect_is_verification_enabled()
        .returning(|| Some(true));
    user_mock
        .expect_check_user()
        .with(
            mockall::predicate::always(),
            mockall::predicate::eq(true),
            mockall::predicate::eq(true),
        )
        .returning(|_, _, _| {
            Ok(UserCheck {
                presence: true,
                verification: true,
            })
        })
        .times(times);
    user_mock.expect_is_presence_enabled().returning(|| true);
    user_mock
}

#[tokio::test]
async fn create_and_authenticate() {
    let auth = Authenticator::new(
        ctap2::Aaguid::new_empty(),
        MemoryStore::new(),
        uv_mock_with_creation(2),
        AvailableBackend,
    );
    let mut client = Client::new(auth);

    let origin = Url::parse("https://future.1password.com").unwrap();
    let options = webauthn::CredentialCreationOptions {
        public_key: good_credential_creation_options(),
    };
    let cred = client
        .register(&origin, options, DefaultClientData)
        .await
        .expect("failed to register with options");

    let credential_id = cred.raw_id;

    let auth_options = webauthn::CredentialRequestOptions {
        public_key: good_credential_request_options(credential_id),
    };
    client
        .authenticate(&origin, auth_options, DefaultClientData)
        .await
        .expect("failed to authenticate with freshly created credential");
}

#[tokio::test]
async fn create_and_authenticate_with_extra_client_data() {
    #[derive(Clone, Serialize, Deserialize)]
    struct AndroidClientData {
        android_package_name: String,
    }
    let auth = Authenticator::new(
        ctap2::Aaguid::new_empty(),
        MemoryStore::new(),
        uv_mock_with_creation(2),
        AvailableBackend,
    );
    let mut client = Client::new(auth);

    let origin = Url::parse("https://future.1password.com").unwrap();
    let options = webauthn::CredentialCreationOptions {
        public_key: good_credential_creation_options(),
    };
    let extra_data = AndroidClientData {
        android_package_name: "com.example.app".to_owned(),
    };
    let cred = client
        .register(
            &origin,
            options,
            DefaultClientDataWithExtra(extra_data.clone()),
        )
        .await
        .expect("failed to register with options");

    let returned_base64url_client_data_json: String = cred.response.client_data_json.into();
    let returned_client_data_json =
        try_from_base64url(returned_base64url_client_data_json.as_str())
            .expect("could not base64url decode client data");
    let returned_client_data: CollectedClientData<AndroidClientData> =
        serde_json::from_slice(&returned_client_data_json)
            .expect("could not json deserialize client data");
    assert_eq!(
        returned_client_data.extra_data.android_package_name,
        "com.example.app"
    );

    let credential_id = cred.raw_id;

    let auth_options = webauthn::CredentialRequestOptions {
        public_key: good_credential_request_options(credential_id),
    };
    let result = client
        .authenticate(
            &origin,
            auth_options,
            DefaultClientDataWithExtra(extra_data),
        )
        .await
        .expect("failed to authenticate with freshly created credential");

    let returned_base64url_client_data_json: String = result.response.client_data_json.into();
    let returned_client_data_json =
        try_from_base64url(returned_base64url_client_data_json.as_str())
            .expect("could not base64url decode client data");
    let returned_client_data: CollectedClientData<AndroidClientData> =
        serde_json::from_slice(&returned_client_data_json)
            .expect("could not json deserialize client data");
    assert_eq!(
        returned_client_data.extra_data.android_package_name,
        "com.example.app"
    );
}

#[tokio::test]
async fn create_and_authenticate_with_origin_subdomain() {
    let auth = Authenticator::new(
        ctap2::Aaguid::new_empty(),
        MemoryStore::new(),
        uv_mock_with_creation(2),
        AvailableBackend,
    );
    let mut client = Client::new(auth);

    let origin = Url::parse("https://www.future.1password.com").unwrap();
    let options = webauthn::CredentialCreationOptions {
        public_key: good_credential_creation_options(),
    };
    let cred = client
        .register(&origin, options, DefaultClientData)
        .await
        .expect("failed to register with options");

    let att_obj: ctap2::make_credential::Response =
        ciborium::de::from_reader(cred.response.attestation_object.as_slice())
            .expect("could not deserialize response");
    assert_eq!(
        att_obj.auth_data.rp_id_hash(),
        &AvailableSha2::sha256(b"future.1password.com")
    );

    let auth_options = webauthn::CredentialRequestOptions {
        public_key: good_credential_request_options(cred.raw_id),
    };
    let res = client
        .authenticate(&origin, auth_options, DefaultClientData)
        .await
        .expect("failed to authenticate with freshly created credential");
    let att_obj = ctap2::AuthenticatorData::from_slice(&res.response.authenticator_data)
        .expect("could not deserialize response");
    assert_eq!(
        att_obj.rp_id_hash(),
        &AvailableSha2::sha256(b"future.1password.com")
    );
}

#[tokio::test]
async fn create_and_authenticate_without_rp_id() {
    let auth = Authenticator::new(
        ctap2::Aaguid::new_empty(),
        MemoryStore::new(),
        uv_mock_with_creation(2),
        AvailableBackend,
    );
    let mut client = Client::new(auth);

    let origin = Url::parse("https://www.future.1password.com").unwrap();
    let options = webauthn::CredentialCreationOptions {
        public_key: webauthn::PublicKeyCredentialCreationOptions {
            rp: webauthn::PublicKeyCredentialRpEntity {
                id: None,
                name: "future.1password.com".into(),
            },
            ..good_credential_creation_options()
        },
    };
    let cred = client
        .register(&origin, options, DefaultClientData)
        .await
        .expect("failed to register with options");

    let att_obj: ctap2::make_credential::Response =
        ciborium::de::from_reader(cred.response.attestation_object.as_slice())
            .expect("could not deserialize response");
    assert_eq!(
        att_obj.auth_data.rp_id_hash(),
        &AvailableSha2::sha256(b"www.future.1password.com")
    );

    let auth_options = webauthn::CredentialRequestOptions {
        public_key: webauthn::PublicKeyCredentialRequestOptions {
            rp_id: None,
            ..good_credential_request_options(cred.raw_id)
        },
    };
    let res = client
        .authenticate(&origin, auth_options, DefaultClientData)
        .await
        .expect("failed to authenticate with freshly created credential");
    let att_obj = ctap2::AuthenticatorData::from_slice(&res.response.authenticator_data)
        .expect("could not deserialize response");
    assert_eq!(
        att_obj.rp_id_hash(),
        &AvailableSha2::sha256(b"www.future.1password.com")
    );
}

#[tokio::test]
async fn create_and_authenticate_without_cred_params() {
    let auth = Authenticator::new(
        ctap2::Aaguid::new_empty(),
        MemoryStore::new(),
        uv_mock_with_creation(2),
        AvailableBackend,
    );
    let mut client = Client::new(auth);

    let origin = Url::parse("https://future.1password.com").unwrap();
    let options = webauthn::CredentialCreationOptions {
        public_key: webauthn::PublicKeyCredentialCreationOptions {
            pub_key_cred_params: Vec::new(),
            ..good_credential_creation_options()
        },
    };
    let cred = client
        .register(&origin, options, DefaultClientData)
        .await
        .expect("failed to register with options");

    let credential_id = cred.raw_id;

    let auth_options = webauthn::CredentialRequestOptions {
        public_key: good_credential_request_options(credential_id),
    };
    client
        .authenticate(&origin, auth_options, DefaultClientData)
        .await
        .expect("failed to authenticate with freshly created credential");
}

#[tokio::test]
async fn validate_rp_id() -> Result<(), ParseError> {
    let client = RpIdVerifier::new(public_suffix::DEFAULT_PROVIDER, None::<()>);

    let example = Url::parse("https://example.com")?.into();
    let com_tld = client.assert_domain(&example, Some("com")).await;
    assert_eq!(com_tld, Err(WebauthnError::InvalidRpId));

    let example_dots = Url::parse("https://example...com")?.into();
    let bunch_of_dots = client.assert_domain(&example_dots, Some("...com")).await;
    assert_eq!(bunch_of_dots, Err(WebauthnError::InvalidRpId));

    let future = Url::parse("https://www.future.1password.com")?.into();
    let sub_domain_ignored = client
        .assert_domain(&future, Some("future.1password.com"))
        .await;
    assert_eq!(sub_domain_ignored, Ok("future.1password.com"));

    let use_effective_domain = client.assert_domain(&future, None).await;
    assert_eq!(use_effective_domain, Ok("www.future.1password.com"));

    let not_protected = Url::parse("http://example.com")?.into();
    let not_https = client
        .assert_domain(&not_protected, Some("example.com"))
        .await;
    assert_eq!(not_https, Err(WebauthnError::UnprotectedOrigin));

    let localhost = Url::parse("http://localhost:8080")?.into();
    let should_still_match = client.assert_domain(&localhost, Some("example.com")).await;
    assert_eq!(should_still_match, Err(WebauthnError::OriginRpMissmatch));

    let localhost_not_allowed = client.assert_domain(&localhost, Some("localhost")).await;
    assert_eq!(
        localhost_not_allowed,
        Err(WebauthnError::InsecureLocalhostNotAllowed)
    );
    let localhost_not_allowed = client.assert_domain(&localhost, None).await;
    assert_eq!(
        localhost_not_allowed,
        Err(WebauthnError::InsecureLocalhostNotAllowed)
    );
    let attempted_related_origins = client.assert_domain(&example, Some("example.ca")).await;
    assert_eq!(
        attempted_related_origins,
        Err(WebauthnError::OriginRpMissmatch)
    );
    let attempted_related_origins_with_subdomain =
        client.assert_domain(&future, Some("1password.ca")).await;
    assert_eq!(
        attempted_related_origins_with_subdomain,
        Err(WebauthnError::OriginRpMissmatch)
    );

    let client = client.allows_insecure_localhost(true);
    let skips_http_and_tld_check = client.assert_domain(&localhost, Some("localhost")).await;
    assert_eq!(skips_http_and_tld_check, Ok("localhost"));
    let skips_http_and_tld_check = client.assert_domain(&localhost, None).await;
    assert_eq!(skips_http_and_tld_check, Ok("localhost"));

    Ok(())
}

struct BrokenTLDProvider {}
impl public_suffix::EffectiveTLDProvider for BrokenTLDProvider {
    // Notice that this just returns Err() for every domain regardless.
    // This is only done to allow the test's assertion to prove that we
    // are actually using this verifier and not the default one.
    fn effective_tld_plus_one<'a>(
        &self,
        _domain: &'a str,
    ) -> Result<&'a str, public_suffix::Error> {
        Err(public_suffix::Error::CannotDeriveETldPlus1)
    }
}
#[tokio::test]
async fn validate_domain_with_private_list_provider() -> Result<(), ParseError> {
    let my_custom_provider = BrokenTLDProvider {};
    let client = RpIdVerifier::new(my_custom_provider, None::<()>);

    // Notice that, in this test, this is a legitimate origin/rp_id combination
    // We assert that this produces an error to prove that we are indeed using our
    // BrokenTLDProvider which always returns Err() regardless of the TLD.
    let origin = Url::parse("https://www.future.1password.com")?.into();
    let rp_id = "future.1password.com";
    let result = client.assert_domain(&origin, Some(rp_id)).await;
    assert_eq!(result, Err(WebauthnError::InvalidRpId));

    Ok(())
}

fn user_mock_with_uv() -> MockUserValidationMethod {
    let mut user_mock = MockUserValidationMethod::new();
    user_mock
        .expect_is_verification_enabled()
        .returning(|| Some(true));
    user_mock.expect_check_user().returning(|_, _, _| {
        Ok(UserCheck {
            presence: true,
            verification: true,
        })
    });
    // Always called by `get_info`
    user_mock
        .expect_is_verification_enabled()
        .returning(|| Some(true));
    user_mock.expect_is_presence_enabled().returning(|| true);
    user_mock
}

fn user_mock_without_uv() -> MockUserValidationMethod {
    let mut user_mock = MockUserValidationMethod::new();
    user_mock.expect_check_user().returning(|_, _, _| {
        Ok(UserCheck {
            presence: true,
            verification: false,
        })
    });
    // Always called by `get_info`
    user_mock
        .expect_is_verification_enabled()
        .returning(|| Some(true));
    user_mock.expect_is_presence_enabled().returning(|| true);
    user_mock
}

#[tokio::test]
async fn client_register_triggers_uv_when_uv_is_required() {
    // Arrange
    let auth = Authenticator::new(
        ctap2::Aaguid::new_empty(),
        MemoryStore::new(),
        user_mock_with_uv(),
        AvailableBackend,
    );
    let mut client = Client::new(auth);
    let origin = Url::parse("https://future.1password.com").unwrap();
    let mut options = webauthn::CredentialCreationOptions {
        public_key: good_credential_creation_options(),
    };
    options.public_key.authenticator_selection = Some(AuthenticatorSelectionCriteria {
        user_verification: UserVerificationRequirement::Required,
        authenticator_attachment: Default::default(),
        resident_key: Default::default(),
        require_resident_key: Default::default(),
    });

    // Act & Assert
    client
        .register(&origin, options, DefaultClientData)
        .await
        .expect("failed to register with options");
}

#[tokio::test]
async fn client_register_does_not_trigger_uv_when_uv_is_discouraged() {
    // Arrange
    let auth = Authenticator::new(
        ctap2::Aaguid::new_empty(),
        MemoryStore::new(),
        user_mock_without_uv(),
        AvailableBackend,
    );
    let mut client = Client::new(auth);
    let origin = Url::parse("https://future.1password.com").unwrap();
    let mut options = webauthn::CredentialCreationOptions {
        public_key: good_credential_creation_options(),
    };
    options.public_key.authenticator_selection = Some(AuthenticatorSelectionCriteria {
        user_verification: UserVerificationRequirement::Discouraged,
        authenticator_attachment: Default::default(),
        resident_key: Default::default(),
        require_resident_key: Default::default(),
    });

    // Act & Assert
    client
        .register(&origin, options, DefaultClientData)
        .await
        .expect("failed to register with options");
}

#[test]
fn map_rk_maps_criteria_to_rk_bool() {
    #[derive(Debug)]
    struct TestCase {
        resident_key: Option<ResidentKeyRequirement>,
        require_resident_key: bool,
        expected_rk: bool,
    }

    let test_cases = vec![
        // require_resident_key fallbacks
        TestCase {
            resident_key: None,
            require_resident_key: false,
            expected_rk: false,
        },
        TestCase {
            resident_key: None,
            require_resident_key: true,
            expected_rk: true,
        },
        // resident_key values
        TestCase {
            resident_key: Some(ResidentKeyRequirement::Discouraged),
            require_resident_key: false,
            expected_rk: false,
        },
        TestCase {
            resident_key: Some(ResidentKeyRequirement::Preferred),
            require_resident_key: false,
            expected_rk: true,
        },
        TestCase {
            resident_key: Some(ResidentKeyRequirement::Required),
            require_resident_key: false,
            expected_rk: true,
        },
        // resident_key overrides require_resident_key
        TestCase {
            resident_key: Some(ResidentKeyRequirement::Discouraged),
            require_resident_key: true,
            expected_rk: false,
        },
    ];

    for test_case in test_cases {
        let criteria = AuthenticatorSelectionCriteria {
            resident_key: test_case.resident_key,
            require_resident_key: test_case.require_resident_key,
            user_verification: UserVerificationRequirement::Discouraged,
            authenticator_attachment: None,
        };
        let auth_info = ctap2::get_info::Response {
            versions: vec![],
            extensions: None,
            aaguid: ctap2::Aaguid::new_empty(),
            options: Some(ctap2::get_info::Options {
                rk: true,
                uv: Some(true),
                up: true,
                plat: true,
                client_pin: None,
                ..Default::default()
            }),
            max_msg_size: None,
            pin_protocols: None,
            transports: None,
            ..Default::default()
        };

        let result = map_rk(Some(&criteria), &auth_info);

        assert_eq!(result, test_case.expected_rk, "{test_case:?}");
    }
}

#[tokio::test]
async fn create_and_authenticate_with_related_origins() {
    let auth = Authenticator::new(
        ctap2::Aaguid::new_empty(),
        MemoryStore::new(),
        uv_mock_with_creation(2),
        AvailableBackend,
    );

    let mut client = Client::new_with_custom_tld_provider(
        auth,
        public_suffix::DEFAULT_PROVIDER,
        Some(TestFetcher::default()),
    );

    let origin = Url::parse("https://1password.ca").unwrap();
    let options = webauthn::CredentialCreationOptions {
        public_key: good_credential_creation_options(),
    };
    let cred = client
        .register(&origin, options, DefaultClientData)
        .await
        .expect("failed to register with options");

    let credential_id = cred.raw_id;

    let auth_options = webauthn::CredentialRequestOptions {
        public_key: good_credential_request_options(credential_id),
    };
    client
        .authenticate(&origin, auth_options, DefaultClientData)
        .await
        .expect("failed to authenticate with freshly created credential");
}

#[tokio::test]
async fn fail_to_create_with_unrelated_origin() {
    let auth = Authenticator::new(
        ctap2::Aaguid::new_empty(),
        MemoryStore::new(),
        uv_mock_with_creation(0),
        AvailableBackend,
    );

    let mut client = Client::new_with_custom_tld_provider(
        auth,
        public_suffix::DEFAULT_PROVIDER,
        Some(TestFetcher::default()),
    );

    let origin = Url::parse("https://1password.de").unwrap();
    let options = webauthn::CredentialCreationOptions {
        public_key: good_credential_creation_options(),
    };
    let res = client
        .register(&origin, options, DefaultClientData)
        .await
        .expect_err("Succeeded in creating for a TLD that isn't in the list");

    assert_eq!(res, WebauthnError::OriginRpMissmatch);

    // We can call authenticate without a passkey in the store here
    // since RP validation is before we fetch anything from the store
    let auth_options = webauthn::CredentialRequestOptions {
        public_key: good_credential_request_options(AvailableRng::random_vec(32)),
    };
    let res = client
        .authenticate(&origin, auth_options, DefaultClientData)
        .await
        .expect_err("Succeeded in authenticating without a passkey and a tld that isn't in the related list");

    assert_eq!(res, WebauthnError::OriginRpMissmatch);
}

fn credential_descriptor(len: usize) -> webauthn::PublicKeyCredentialDescriptor {
    webauthn::PublicKeyCredentialDescriptor {
        ty: webauthn::PublicKeyCredentialType::PublicKey,
        id: AvailableRng::random_vec(len).into(),
        transports: None,
    }
}

#[derive(Default)]
struct MockStoreCredId {
    inner: MemoryStore,
}

#[async_trait::async_trait]
impl CredentialStore for MockStoreCredId {
    type PasskeyItem = Passkey;

    async fn find_credentials(
        &self,
        ids: Option<&[webauthn::PublicKeyCredentialDescriptor]>,
        rp_id: &str,
        user_handle: Option<&[u8]>,
    ) -> Result<Vec<Self::PasskeyItem>, ctap2::StatusCode> {
        if let Some(ids) = ids {
            if ids
                .iter()
                .any(|cred| cred.id.len() > MAX_CREDENTIAL_ID_LENGTH)
            {
                panic!("Max cred ID length wasn't filtered")
            }
        }
        self.inner.find_credentials(ids, rp_id, user_handle).await
    }

    /// Save the new credential into your store
    async fn save_credential(
        &mut self,
        cred: Passkey,
        user: ctap2::make_credential::PublicKeyCredentialUserEntity,
        rp: ctap2::make_credential::PublicKeyCredentialRpEntity,
        options: ctap2::make_credential::Options,
    ) -> Result<(), ctap2::StatusCode> {
        self.inner.save_credential(cred, user, rp, options).await
    }

    /// Update the credential in your store
    async fn update_credential(
        &mut self,
        cred: &Self::PasskeyItem,
    ) -> Result<(), ctap2::StatusCode> {
        self.inner.update_credential(cred).await
    }

    /// Get information about the store
    async fn get_info(&self) -> StoreInfo {
        self.inner.get_info().await
    }
}

#[tokio::test]
async fn register_validates_exclude_credentials_id_length() {
    let auth = Authenticator::new(
        ctap2::Aaguid::new_empty(),
        MockStoreCredId::default(),
        uv_mock_with_creation(2),
        AvailableBackend,
    );
    let mut client = Client::new(auth);
    let origin = Url::parse("https://future.1password.com").unwrap();
    let exclude_credentials =
        |len| Some(vec![credential_descriptor(16), credential_descriptor(len)]);

    // Rejected before the user is asked for consent: `check_user` expects exactly one call,
    // which the accepted request below makes.
    let options = webauthn::CredentialCreationOptions {
        public_key: webauthn::PublicKeyCredentialCreationOptions {
            exclude_credentials: exclude_credentials(1024),
            ..good_credential_creation_options()
        },
    };
    client
        .register(&origin, options, DefaultClientData)
        .await
        .expect("Credential ID validation errored rather than filtered");

    let options = webauthn::CredentialCreationOptions {
        public_key: webauthn::PublicKeyCredentialCreationOptions {
            exclude_credentials: exclude_credentials(1023),
            ..good_credential_creation_options()
        },
    };
    client
        .register(&origin, options, DefaultClientData)
        .await
        .expect("failed to register with a 1023 byte credential ID in exclude_credentials");
}

#[tokio::test]
async fn authenticate_validates_allow_credentials_id_length() {
    let auth = Authenticator::new(
        ctap2::Aaguid::new_empty(),
        MockStoreCredId::default(),
        uv_mock_with_creation(3),
        AvailableBackend,
    );
    let mut client = Client::new(auth);
    let origin = Url::parse("https://future.1password.com").unwrap();
    let options = webauthn::CredentialCreationOptions {
        public_key: good_credential_creation_options(),
    };
    let cred = client
        .register(&origin, options, DefaultClientData)
        .await
        .expect("failed to register with options");

    let allow_credentials = |len| {
        Some(vec![
            webauthn::PublicKeyCredentialDescriptor {
                ty: webauthn::PublicKeyCredentialType::PublicKey,
                id: cred.raw_id.clone(),
                transports: None,
            },
            credential_descriptor(len),
        ])
    };

    // Rejected before the user is asked for consent: `check_user` expects exactly two calls,
    // which the registration above and the accepted request below make.
    let auth_options = webauthn::CredentialRequestOptions {
        public_key: webauthn::PublicKeyCredentialRequestOptions {
            allow_credentials: allow_credentials(1024),
            ..good_credential_request_options(cred.raw_id.clone())
        },
    };
    client
        .authenticate(&origin, auth_options, DefaultClientData)
        .await
        .expect("Failed to filter out credential id exceeding the max length");

    let auth_options = webauthn::CredentialRequestOptions {
        public_key: webauthn::PublicKeyCredentialRequestOptions {
            allow_credentials: allow_credentials(1023),
            ..good_credential_request_options(cred.raw_id.clone())
        },
    };
    client
        .authenticate(&origin, auth_options, DefaultClientData)
        .await
        .expect("failed to authenticate with a 1023 byte credential ID in allow_credentials");
}

#[tokio::test]
async fn preferred_uv_is_skipped_when_the_authenticator_cannot_verify() {
    for enabled in [None, Some(false)] {
        let mut user_mock = MockUserValidationMethod::new();
        user_mock
            .expect_is_verification_enabled()
            .returning(move || enabled);
        user_mock.expect_is_presence_enabled().returning(|| true);
        user_mock
            .expect_check_user()
            .with(
                mockall::predicate::always(),
                mockall::predicate::eq(true),
                mockall::predicate::eq(false),
            )
            .returning(|_, _, _| {
                Ok(UserCheck {
                    presence: true,
                    verification: false,
                })
            })
            .times(2);
        let auth = Authenticator::new(
            ctap2::Aaguid::new_empty(),
            MemoryStore::new(),
            user_mock,
            AvailableBackend,
        );
        let mut client = Client::new(auth);
        let origin = Url::parse("https://future.1password.com").unwrap();

        // `userVerification` is left at its default, "preferred".
        let options = webauthn::CredentialCreationOptions {
            public_key: good_credential_creation_options(),
        };
        let cred = client
            .register(&origin, options, DefaultClientData)
            .await
            .expect("registration without user verification");

        let options = webauthn::CredentialRequestOptions {
            public_key: good_credential_request_options(cred.raw_id),
        };
        client
            .authenticate(&origin, options, DefaultClientData)
            .await
            .expect("authentication without user verification");
    }
}
