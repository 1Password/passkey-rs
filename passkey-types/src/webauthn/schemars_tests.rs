//! Tests for the optional `schemars` support on WebAuthn types.

use schemars::JsonSchema;
use serde_json::Value;

use super::{
    AuthenticatedPublicKeyCredential, AuthenticatorAssertionResponse,
    AuthenticatorAttestationResponse, CollectedClientData, CreatedPublicKeyCredential,
    CredentialCreationOptions, CredentialRequestOptions, PublicKeyCredentialCreationOptions,
    PublicKeyCredentialDescriptor, PublicKeyCredentialRequestOptions, WellKnown,
};
use crate::Bytes;

fn assert_json_schema<T: JsonSchema>() {}

#[test]
fn webauthn_types_implement_json_schema() {
    assert_json_schema::<PublicKeyCredentialDescriptor>();
    assert_json_schema::<PublicKeyCredentialCreationOptions>();
    assert_json_schema::<PublicKeyCredentialRequestOptions>();
    assert_json_schema::<CredentialCreationOptions>();
    assert_json_schema::<CredentialRequestOptions>();
    assert_json_schema::<AuthenticatorAssertionResponse>();
    assert_json_schema::<AuthenticatorAttestationResponse>();
    assert_json_schema::<AuthenticatedPublicKeyCredential>();
    assert_json_schema::<CreatedPublicKeyCredential>();
    assert_json_schema::<CollectedClientData<()>>();
    assert_json_schema::<WellKnown>();
    assert_json_schema::<Bytes>();
}

#[test]
fn generated_schema_uses_webauthn_json_field_names() {
    let schema = serde_json::to_value(schemars::schema_for!(PublicKeyCredentialCreationOptions))
        .expect("schema must be serializable");

    assert_eq!(schema["title"], "PublicKeyCredentialCreationOptions");
    let properties = schema["properties"].as_object().expect("object schema");
    // WebAuthn uses camelCase in JSON while the Rust fields use snake_case.
    for field in [
        "rp",
        "user",
        "challenge",
        "pubKeyCredParams",
        "excludeCredentials",
        "authenticatorSelection",
        "attestationFormats",
    ] {
        assert!(
            properties.contains_key(field),
            "missing schema field {field}"
        );
    }
    assert!(!properties.contains_key("pub_key_cred_params"));
}

#[test]
fn bytes_schema_matches_serialization_format() {
    let schema =
        serde_json::to_value(schemars::schema_for!(Bytes)).expect("schema must be serializable");

    let expected = if cfg!(feature = "serialize_bytes_as_base64_string") {
        "string"
    } else {
        "array"
    };
    assert_eq!(schema["type"], Value::from(expected));
}
