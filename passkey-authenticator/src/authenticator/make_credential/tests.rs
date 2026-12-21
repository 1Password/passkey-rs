use std::sync::Arc;

use passkey_crypto::{
    AvailableBackend, AvailableRng, coset::RegisteredLabelWithPrivate, iana, rng::RngBackend,
};
use passkey_types::{
    Bytes,
    ctap2::{
        Aaguid,
        extensions::{AuthenticatorPrfInputs, AuthenticatorPrfValues},
        make_credential::{
            ExtensionInputs, Options, PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity,
        },
    },
    webauthn,
};

use tokio::sync::Mutex;

use super::*;
use crate::{
    MemoryStore,
    credential_store::{DiscoverabilitySupport, StoreInfo},
    extensions,
    user_validation::{MockUiHint, MockUserValidationMethod},
};

fn good_request() -> Request {
    Request {
        client_data_hash: AvailableRng::random_vec(32).into(),
        rp: PublicKeyCredentialRpEntity {
            id: "future.1password.com".into(),
            name: Some("1password".into()),
        },
        user: webauthn::PublicKeyCredentialUserEntity {
            id: AvailableRng::random_vec(16).into(),
            display_name: "wendy".into(),
            name: "Appleseed".into(),
        },
        pub_key_cred_params: vec![webauthn::PublicKeyCredentialParameters {
            ty: webauthn::PublicKeyCredentialType::PublicKey,
            alg: iana::Algorithm::ES384,
        }],
        exclude_list: None,
        extensions: None,
        options: Options {
            rk: true,
            up: true,
            uv: true,
        },
        pin_auth: None,
        pin_protocol: None,
    }
}

#[tokio::test]
async fn assert_storage_on_success() {
    let request = good_request();

    let shared_store = Arc::new(Mutex::new(MemoryStore::new()));
    let user_mock = MockUserValidationMethod::verified_user_with_hint(
        1,
        MockUiHint::RequestNewCredential(request.user.clone().into(), request.rp.clone()),
    );

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    );

    authenticator
        .make_credential(request)
        .await
        .expect("error happened while trying to make a new credential");

    let store = shared_store.lock().await;

    assert_eq!(store.len(), 1);
}

#[tokio::test]
async fn assert_excluded_credentials() {
    let cred_id: Bytes = AvailableRng::random_vec(16).into();
    let response = Request {
        exclude_list: Some(vec![webauthn::PublicKeyCredentialDescriptor {
            ty: webauthn::PublicKeyCredentialType::PublicKey,
            id: cred_id.clone(),
            transports: Some(vec![webauthn::AuthenticatorTransport::Usb]),
        }]),
        ..good_request()
    };
    let passkey = Passkey {
        // contents of key doesn't matter, only the id
        key: Default::default(),
        rp_id: "".into(),
        credential_id: cred_id.clone(),
        user_handle: Some(response.user.id.clone()),
        username: Some("Appleseed".into()),
        user_display_name: Some("wendy".into()),
        counter: None,
        extensions: Default::default(),
    };
    let shared_store = Arc::new(Mutex::new(MemoryStore::new()));
    let mut user_mock = MockUserValidationMethod::verified_user_with_hint(
        1,
        MockUiHint::InformExcludedCredentialFound(passkey.clone()),
    );
    let expected_user = response.user.clone().into();
    let expected_rp = response.rp.clone();
    user_mock
        .expect_check_user()
        .withf(move |hint, _up, _uv| {
            if let UiHint::RequestNewCredential(user, rp) = *hint {
                *user == expected_user && *rp == expected_rp
            } else {
                false
            }
        })
        .returning(|_hint, up, uv| {
            Ok(crate::UserCheck {
                presence: up,
                verification: uv,
            })
        });

    shared_store.lock().await.insert(cred_id.into(), passkey);

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    );

    authenticator
        .make_credential(response)
        .await
        .expect("Excluded id gets ignored");
    // .expect_err("make credential succeeded even though store contains excluded id");

    // assert_eq!(err, Ctap2Error::CredentialExcluded.into());
    assert_eq!(shared_store.lock().await.len(), 2);
}

#[tokio::test]
async fn assert_unsupported_algorithm() {
    let user_mock = MockUserValidationMethod::verified_user(0);
    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        MemoryStore::new(),
        user_mock,
        AvailableBackend,
    );

    let request = Request {
        pub_key_cred_params: vec![webauthn::PublicKeyCredentialParameters {
            ty: webauthn::PublicKeyCredentialType::PublicKey,
            alg: iana::Algorithm::RSAES_OAEP_SHA_256,
        }],
        ..good_request()
    };

    let err = authenticator
        .make_credential(request)
        .await
        .expect_err("Succeeded with an unsupported algorithm");

    assert_eq!(err, Ctap2Error::UnsupportedAlgorithm.into());
}

#[tokio::test]
async fn make_credential_counter_is_some_0_when_counters_are_enabled() {
    // Arrange
    let shared_store = Arc::new(Mutex::new(None));
    let user_mock = MockUserValidationMethod::verified_user(1);
    let request = good_request();
    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    );
    authenticator.set_make_credentials_with_signature_counter(true);

    // Act
    authenticator.make_credential(request).await.unwrap();

    // Assert
    let store = shared_store.lock().await;
    assert_eq!(store.as_ref().and_then(|c| c.counter).unwrap(), 0);
}

#[tokio::test]
async fn unsupported_extension_with_request_gives_no_ext_output() {
    let shared_store = Arc::new(Mutex::new(MemoryStore::new()));
    let user_mock = MockUserValidationMethod::verified_user(1);

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    );

    let request = Request {
        extensions: Some(ExtensionInputs {
            prf: Some(AuthenticatorPrfInputs {
                eval: None,
                eval_by_credential: None,
            }),
            ..Default::default()
        }),
        ..good_request()
    };

    let res = authenticator
        .make_credential(request)
        .await
        .expect("error happened while trying to make a new credential");

    assert!(res.auth_data.extensions.is_none());
    assert!(res.unsigned_extension_outputs.is_none());
}

#[tokio::test]
async fn unsupported_extension_with_empty_request_gives_no_ext_output() {
    let shared_store = Arc::new(Mutex::new(MemoryStore::new()));
    let user_mock = MockUserValidationMethod::verified_user(1);
    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    );

    let request = Request {
        extensions: Some(ExtensionInputs::default()),
        ..good_request()
    };

    let res = authenticator
        .make_credential(request)
        .await
        .expect("error happened while trying to make a new credential");

    assert!(res.auth_data.extensions.is_none());
    assert!(res.unsigned_extension_outputs.is_none());
}

#[tokio::test]
async fn supported_extension_with_empty_request_gives_no_ext_output() {
    let shared_store = Arc::new(Mutex::new(MemoryStore::new()));
    let user_mock = MockUserValidationMethod::verified_user(1);

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    )
    .hmac_secret(extensions::HmacSecretConfig::new_with_uv_only());

    let request = Request {
        extensions: Some(ExtensionInputs::default()),
        ..good_request()
    };

    let res = authenticator
        .make_credential(request)
        .await
        .expect("error happened while trying to make a new credential");

    assert!(res.auth_data.extensions.is_none());
    assert!(res.unsigned_extension_outputs.is_none());
}

#[tokio::test]
async fn supported_extension_without_extension_request_gives_no_ext_output() {
    let shared_store = Arc::new(Mutex::new(MemoryStore::new()));
    let user_mock = MockUserValidationMethod::verified_user(1);

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    )
    .hmac_secret(extensions::HmacSecretConfig::new_with_uv_only());

    let request = good_request();

    let res = authenticator
        .make_credential(request)
        .await
        .expect("error happened while trying to make a new credential");

    assert!(res.auth_data.extensions.is_none());
    assert!(res.unsigned_extension_outputs.is_none());
}

#[tokio::test]
async fn supported_extension_with_request_gives_output() {
    let shared_store = Arc::new(Mutex::new(MemoryStore::new()));
    let user_mock = MockUserValidationMethod::verified_user(1);

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    )
    .hmac_secret(extensions::HmacSecretConfig::new_with_uv_only());

    let request = Request {
        extensions: Some(ExtensionInputs {
            prf: Some(AuthenticatorPrfInputs {
                eval: None,
                eval_by_credential: None,
            }),
            ..Default::default()
        }),
        ..good_request()
    };

    let res = authenticator
        .make_credential(request)
        .await
        .expect("error happened while trying to make a new credential");

    assert!(res.auth_data.extensions.is_none());
    assert!(res.unsigned_extension_outputs.is_some());
    let exts = res.unsigned_extension_outputs.unwrap();
    assert!(exts.prf.is_some());
    let prf = exts.prf.unwrap();
    assert!(prf.enabled);
    assert!(prf.results.is_none())
}

#[tokio::test]
async fn hmac_secret_mc_happy_path() {
    let shared_store = Arc::new(Mutex::new(MemoryStore::new()));
    let user_mock = MockUserValidationMethod::verified_user(1);

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    )
    .hmac_secret(extensions::HmacSecretConfig::new_with_uv_only().enable_on_make_credential());

    let request = Request {
        extensions: Some(ExtensionInputs {
            prf: Some(AuthenticatorPrfInputs {
                eval: Some(AuthenticatorPrfValues {
                    first: AvailableRng::random_vec(32).try_into().unwrap(),
                    second: Some(AvailableRng::random_vec(32).try_into().unwrap()),
                }),
                eval_by_credential: None,
            }),
            ..Default::default()
        }),
        ..good_request()
    };

    let res = authenticator
        .make_credential(request)
        .await
        .expect("error happened while trying to make a new credential");

    assert!(res.auth_data.extensions.is_none());

    assert!(res.unsigned_extension_outputs.is_some());
    let exts = res.unsigned_extension_outputs.unwrap();

    assert!(exts.prf.is_some());
    let prf = exts.prf.unwrap();

    assert!(prf.enabled);
    assert!(prf.results.is_some());
    let values = prf.results.unwrap();

    assert!(!values.first.is_empty());
    assert!(values.second.is_some());
    assert!(!values.second.unwrap().is_empty());
}

#[tokio::test]
async fn hmac_secret_mc_without_hmac_secret_support() {
    let shared_store = Arc::new(Mutex::new(MemoryStore::new()));
    let user_mock = MockUserValidationMethod::verified_user(1);

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    )
    //support on make credential is not set.
    .hmac_secret(extensions::HmacSecretConfig::new_with_uv_only());

    let request = Request {
        extensions: Some(ExtensionInputs {
            prf: Some(AuthenticatorPrfInputs {
                eval: Some(AuthenticatorPrfValues {
                    first: AvailableRng::random_vec(32).try_into().unwrap(),
                    second: None,
                }),
                eval_by_credential: None,
            }),
            ..Default::default()
        }),
        ..good_request()
    };

    let res = authenticator
        .make_credential(request)
        .await
        .expect("error happened while trying to make a new credential");

    assert!(res.auth_data.extensions.is_none());
    assert!(res.unsigned_extension_outputs.is_some());
    let exts = res.unsigned_extension_outputs.unwrap();
    assert!(exts.prf.is_some());
    let prf = exts.prf.unwrap();
    assert!(prf.enabled);
    assert!(prf.results.is_none())
}

#[tokio::test]
async fn make_credential_returns_err_when_rk_is_requested_but_not_supported() {
    struct StoreWithoutDiscoverableSupport;
    #[async_trait::async_trait]
    impl CredentialStore for StoreWithoutDiscoverableSupport {
        type PasskeyItem = Passkey;

        async fn find_credentials(
            &self,
            _id: Option<&[webauthn::PublicKeyCredentialDescriptor]>,
            _rp_id: &str,
            _user_handle: Option<&[u8]>,
        ) -> Result<Vec<Self::PasskeyItem>, StatusCode> {
            #![allow(clippy::unimplemented)]
            unimplemented!("The test should not call find_credentials")
        }

        async fn save_credential(
            &mut self,
            _cred: Passkey,
            _user: PublicKeyCredentialUserEntity,
            _rp: PublicKeyCredentialRpEntity,
            _options: Options,
        ) -> Result<(), StatusCode> {
            #![allow(clippy::unimplemented)]
            unimplemented!("The test should not call save_credential")
        }

        async fn update_credential(&mut self, _cred: &Passkey) -> Result<(), StatusCode> {
            #![allow(clippy::unimplemented)]
            unimplemented!("The test should not call update_credential")
        }

        async fn get_info(&self) -> StoreInfo {
            StoreInfo {
                discoverability: DiscoverabilitySupport::OnlyNonDiscoverable,
            }
        }
    }

    // Arrange
    let store = StoreWithoutDiscoverableSupport;
    let user_mock = MockUserValidationMethod::verified_user(0);
    let request = good_request();
    let mut authenticator =
        Authenticator::new(Aaguid::new_empty(), store, user_mock, AvailableBackend);
    authenticator.set_make_credentials_with_signature_counter(true);

    // Act
    let err = authenticator
        .make_credential(request)
        .await
        .expect_err("Succeeded with unsupported rk");

    // Assert
    assert_eq!(err, Ctap2Error::UnsupportedOption.into());
}

#[tokio::test]
async fn empty_store_with_exclude_credentials_succeeds() {
    // This test verifies the fix for the issue where an empty credential store
    // would return NoCredentials error when checking excludeCredentials,
    // causing credential creation to fail incorrectly.

    let cred_id: Bytes = AvailableRng::random_vec(16).into();
    let request = Request {
        exclude_list: Some(vec![webauthn::PublicKeyCredentialDescriptor {
            ty: webauthn::PublicKeyCredentialType::PublicKey,
            id: cred_id.clone(),
            transports: Some(vec![webauthn::AuthenticatorTransport::Usb]),
        }]),
        ..good_request()
    };

    // Use an empty store - previously this would cause NoCredentials error
    let shared_store = Arc::new(Mutex::new(MemoryStore::new()));
    let user_mock = MockUserValidationMethod::verified_user_with_hint(
        1,
        MockUiHint::RequestNewCredential(request.user.clone().into(), request.rp.clone()),
    );

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    );

    // This should succeed - an empty store means no credentials to exclude
    authenticator
        .make_credential(request)
        .await
        .expect("make_credential should succeed with empty store and exclude_credentials");

    // Verify the credential was created
    assert_eq!(shared_store.lock().await.len(), 1);
}

#[tokio::test]
async fn empty_exclude_credentials_with_empty_store_succeeds() {
    // Edge case: empty exclude list with empty store should also succeed
    let request = Request {
        exclude_list: Some(vec![]),
        ..good_request()
    };

    let shared_store = Arc::new(Mutex::new(MemoryStore::new()));
    let user_mock = MockUserValidationMethod::verified_user_with_hint(
        1,
        MockUiHint::RequestNewCredential(request.user.clone().into(), request.rp.clone()),
    );

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    );

    authenticator
        .make_credential(request)
        .await
        .expect("make_credential should succeed with empty exclude list");

    assert_eq!(shared_store.lock().await.len(), 1);
}

#[tokio::test]
async fn store_with_credentials_not_in_exclude_list_succeeds() {
    // This test verifies that when the store contains credentials,
    // but none of them are in the excludeCredentials list,
    // credential creation should succeed.

    let stored_cred_id: Bytes = AvailableRng::random_vec(16).into();
    let excluded_cred_id: Bytes = AvailableRng::random_vec(16).into();

    // Create a passkey that will be stored (with different ID than excluded)
    let passkey = Passkey {
        key: Default::default(),
        rp_id: "future.1password.com".into(),
        credential_id: stored_cred_id.clone(),
        user_handle: Some(AvailableRng::random_vec(16).into()),
        username: Some("Appleseed".into()),
        user_display_name: Some("wendy".into()),
        counter: None,
        extensions: Default::default(),
    };

    let request = Request {
        exclude_list: Some(vec![webauthn::PublicKeyCredentialDescriptor {
            ty: webauthn::PublicKeyCredentialType::PublicKey,
            id: excluded_cred_id.clone(),
            transports: Some(vec![webauthn::AuthenticatorTransport::Usb]),
        }]),
        ..good_request()
    };

    let shared_store = Arc::new(Mutex::new(MemoryStore::new()));

    // Insert the credential into the store
    shared_store
        .lock()
        .await
        .insert(stored_cred_id.into(), passkey);

    let user_mock = MockUserValidationMethod::verified_user_with_hint(
        1,
        MockUiHint::RequestNewCredential(request.user.clone().into(), request.rp.clone()),
    );

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    );

    // This should succeed - the store contains credentials, but not the excluded one
    authenticator
        .make_credential(request)
        .await
        .expect("make_credential should succeed when store has credentials not in exclude list");

    // Verify a new credential was created (now 2 credentials in store)
    assert_eq!(shared_store.lock().await.len(), 2);
}

#[tokio::test]
async fn ignores_unideal_algorithm_if_above_ideal_algorithm() {
    let request = Request {
        pub_key_cred_params: vec![
            webauthn::PublicKeyCredentialParameters {
                ty: webauthn::PublicKeyCredentialType::PublicKey,
                alg: iana::Algorithm::ES256,
            },
            webauthn::PublicKeyCredentialParameters {
                ty: webauthn::PublicKeyCredentialType::PublicKey,
                alg: iana::Algorithm::EdDSA,
            },
            webauthn::PublicKeyCredentialParameters {
                ty: webauthn::PublicKeyCredentialType::PublicKey,
                alg: iana::Algorithm::ES384,
            },
        ],
        ..good_request()
    };

    let shared_store = Arc::new(Mutex::new(None::<Passkey>));
    let user_mock = MockUserValidationMethod::verified_user_with_hint(
        1,
        MockUiHint::RequestNewCredential(request.user.clone().into(), request.rp.clone()),
    );

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    );
    authenticator
        .set_discouraged_algorithms(&[iana::Algorithm::ES256, iana::Algorithm::EdDSA])
        .expect("failed to set discouraged algorithms");

    authenticator
        .make_credential(request)
        .await
        .expect("error happened while trying to make a new credential");

    let mut store = shared_store.lock().await;

    let Some(passkey) = store.take() else {
        panic!("Did not create a key")
    };

    let key = passkey.key;

    assert_eq!(
        key.alg,
        Some(RegisteredLabelWithPrivate::Assigned(iana::Algorithm::ES384))
    )
}

#[tokio::test]
async fn creates_unideal_algorithm_if_no_other_available() {
    let request = Request {
        pub_key_cred_params: vec![
            webauthn::PublicKeyCredentialParameters {
                ty: webauthn::PublicKeyCredentialType::PublicKey,
                alg: iana::Algorithm::ES256,
            },
            webauthn::PublicKeyCredentialParameters {
                ty: webauthn::PublicKeyCredentialType::PublicKey,
                alg: iana::Algorithm::EdDSA,
            },
        ],
        ..good_request()
    };

    let shared_store = Arc::new(Mutex::new(None::<Passkey>));
    let user_mock = MockUserValidationMethod::verified_user_with_hint(
        1,
        MockUiHint::RequestNewCredential(request.user.clone().into(), request.rp.clone()),
    );

    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        user_mock,
        AvailableBackend,
    );
    authenticator
        .set_discouraged_algorithms(&[iana::Algorithm::ES256, iana::Algorithm::EdDSA])
        .expect("failed to set discouraged algorithms");

    authenticator
        .make_credential(request)
        .await
        .expect("error happened while trying to make a new credential");

    let mut store = shared_store.lock().await;

    let Some(passkey) = store.take() else {
        panic!("Did not create a key")
    };

    let key = passkey.key;

    assert_eq!(
        key.alg,
        Some(RegisteredLabelWithPrivate::Assigned(iana::Algorithm::ES256))
    )
}

#[tokio::test]
async fn make_credential_labels_keys_with_the_chosen_algorithm() {
    use passkey_crypto::{AvailableSecretKey, PublicKeyT, SecretKeyT};

    for alg in [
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
    ] {
        let shared_store = Arc::new(Mutex::new(None));
        let mut authenticator = Authenticator::new(
            Aaguid::new_empty(),
            shared_store.clone(),
            MockUserValidationMethod::verified_user(1),
            AvailableBackend,
        );
        let request = Request {
            pub_key_cred_params: vec![webauthn::PublicKeyCredentialParameters {
                ty: webauthn::PublicKeyCredentialType::PublicKey,
                alg,
            }],
            ..good_request()
        };

        let response = authenticator
            .make_credential(request)
            .await
            .unwrap_or_else(|e| panic!("make_credential failed for {alg:?}: {e:?}"));

        let expected = Some(RegisteredLabelWithPrivate::Assigned(alg));
        let attested_key = response
            .auth_data
            .attested_credential_data
            .expect("missing attested credential data")
            .key;
        assert_eq!(
            attested_key.alg, expected,
            "attested public key for {alg:?}"
        );

        let stored_key = shared_store
            .lock()
            .await
            .as_ref()
            .expect("passkey was not stored")
            .key
            .clone();
        assert_eq!(stored_key.alg, expected, "stored private key for {alg:?}");

        let mut secret = AvailableSecretKey::from_cose_key(&stored_key)
            .unwrap_or_else(|e| panic!("stored key for {alg:?} is unusable: {e:?}"));
        let public = secret.public_key();
        assert_eq!(public.to_cose_key().params, attested_key.params);
        let signature = secret.sign(b"challenge");
        public
            .verify(b"challenge", &signature)
            .unwrap_or_else(|e| panic!("signature for {alg:?} did not verify: {e:?}"));
    }
}

#[tokio::test]
async fn make_credential_uses_first_supported_algorithm_from_request() {
    let shared_store = Arc::new(Mutex::new(None));
    let mut authenticator = Authenticator::new(
        Aaguid::new_empty(),
        shared_store.clone(),
        MockUserValidationMethod::verified_user(1),
        AvailableBackend,
    );
    let request = Request {
        pub_key_cred_params: [
            iana::Algorithm::RSAES_OAEP_SHA_256,
            iana::Algorithm::Ed25519,
            iana::Algorithm::ES256,
        ]
        .into_iter()
        .map(|alg| webauthn::PublicKeyCredentialParameters {
            ty: webauthn::PublicKeyCredentialType::PublicKey,
            alg,
        })
        .collect(),
        ..good_request()
    };

    let response = authenticator.make_credential(request).await.unwrap();

    let expected = Some(RegisteredLabelWithPrivate::Assigned(
        iana::Algorithm::Ed25519,
    ));
    assert_eq!(
        response.auth_data.attested_credential_data.unwrap().key.alg,
        expected
    );
    assert_eq!(
        shared_store.lock().await.as_ref().unwrap().key.alg,
        expected
    );
}
