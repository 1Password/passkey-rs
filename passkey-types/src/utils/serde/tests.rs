use super::*;

#[test]
fn from_float_representations() {
    #[derive(Deserialize)]
    struct FromFloat {
        #[serde(deserialize_with = "maybe_stringified_num")]
        num: Option<u32>,
    }

    let float_with_0 = r#"{"num": 0.0}"#;
    let result: FromFloat = serde_json::from_str(float_with_0).expect("failed to parse from 0.0");
    assert_eq!(result.num, Some(0));

    let float_ends_with_0 = r#"{"num": 1800.0}"#;
    let result: FromFloat =
        serde_json::from_str(float_ends_with_0).expect("failed to parse from 1800.0");
    assert_eq!(result.num, Some(1800));

    let float_ends_with_num = r#"{"num": 1800.1234}"#;
    let result: FromFloat =
        serde_json::from_str(float_ends_with_num).expect("failed to parse from 1800.1234");
    assert_eq!(result.num, Some(1800));

    let sub_zero = r#"{"num": 0.1234}"#;
    let result: FromFloat = serde_json::from_str(sub_zero).expect("failed to parse from 0.1234");
    assert_eq!(result.num, Some(0));

    let scientific = r#"{"num": 1.0e-308}"#;
    let result: FromFloat =
        serde_json::from_str(scientific).expect("failed to parse from 1.0e-308");
    assert_eq!(result.num, Some(0));

    // Ignoring these cases because `serde_json` will fail to deserialize these values
    // https://github.com/serde-rs/json/issues/842

    // let nan = r#"{"num": NaN}"#;
    // let result: FromFloat = serde_json::from_str(nan).expect("failed to parse from NaN");
    // assert_eq!(result.num, Some(0));

    // let inf = r#"{"num": Infinity}"#;
    // let result: FromFloat = serde_json::from_str(inf).expect("failed to parse from Infinity");
    // assert_eq!(result.num, Some(0));

    // let neg_inf = r#"{"num": -Infinity}"#;
    // let result: FromFloat =
    //     serde_json::from_str(neg_inf).expect("failed to parse from -Infinity");
    // assert_eq!(result.num, Some(0));

    let float_with_0_str = r#"{"num": "0.0"}"#;
    let result: FromFloat =
        serde_json::from_str(float_with_0_str).expect("failed to parse from stringified 0.0");
    assert_eq!(result.num, Some(0));

    let float_ends_with_0_str = r#"{"num": "1800.0"}"#;
    let result: FromFloat = serde_json::from_str(float_ends_with_0_str)
        .expect("failed to parse from stringified 1800.0");
    assert_eq!(result.num, Some(1800));

    let float_ends_with_num_str = r#"{"num": "1800.1234"}"#;
    let result: FromFloat = serde_json::from_str(float_ends_with_num_str)
        .expect("failed to parse from stringified 1800.1234");
    assert_eq!(result.num, Some(1800));

    let sub_zero_str = r#"{"num": "0.1234"}"#;
    let result: FromFloat =
        serde_json::from_str(sub_zero_str).expect("failed to parse from stringified 0.1234");
    assert_eq!(result.num, Some(0));

    let scientific_str = r#"{"num": "1.0e-308"}"#;
    let result: FromFloat =
        serde_json::from_str(scientific_str).expect("failed to parse from stringified 1.0e-308");
    assert_eq!(result.num, Some(0));

    let nan_str = r#"{"num": "NaN"}"#;
    let result: FromFloat =
        serde_json::from_str(nan_str).expect("failed to parse from stringified NaN");
    assert_eq!(result.num, Some(0));

    let inf_str = r#"{"num": "Infinity"}"#;
    let result: FromFloat =
        serde_json::from_str(inf_str).expect("failed to parse from stringified Infinity");
    assert_eq!(result.num, Some(0));

    let neg_inf_str = r#"{"num": "-Infinity"}"#;
    let result: FromFloat =
        serde_json::from_str(neg_inf_str).expect("failed to parse from stringified -Infinity");
    assert_eq!(result.num, Some(0));
}

#[test]
fn unknown_values_do_not_break_the_rest_of_the_input() {
    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(rename_all = "lowercase")]
    enum Known {
        A,
    }
    #[derive(Debug, Deserialize)]
    struct Test {
        #[serde(deserialize_with = "ignore_unknown")]
        single: Option<Known>,
        #[serde(deserialize_with = "ignore_unknown_opt_vec")]
        list: Option<Vec<Known>>,
        last: u8,
    }

    for unknown in ["null", "5", r#""b""#, r#"{"b": [1]}"#, r#"["b", {}]"#] {
        let json = format!(r#"{{"single": {unknown}, "list": [{unknown}, "a"], "last": 1}}"#);
        let result: Test = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{json}: {e}"));
        assert_eq!(result.single, None);
        assert_eq!(result.list, Some(vec![Known::A]));
        assert_eq!(result.last, 1);

        let mut cbor = Vec::new();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        ciborium::into_writer(&value, &mut cbor).unwrap();
        let result: Test =
            ciborium::from_reader(cbor.as_slice()).unwrap_or_else(|e| panic!("{json}: {e}"));
        assert_eq!(result.single, None);
        assert_eq!(result.list, Some(vec![Known::A]));
        assert_eq!(result.last, 1);
    }

    let not_a_list = r#"{"single": "a", "list": {"b": 1}, "last": 1}"#;
    let result: Test = serde_json::from_str(not_a_list).unwrap();
    assert_eq!(result.single, Some(Known::A));
    assert_eq!(result.list, None);
}

#[test]
fn list_length_is_not_trusted() {
    // An array header that declares 2^62 elements without providing any.
    let cbor = [0x9b, 0x40, 0, 0, 0, 0, 0, 0, 0];
    #[derive(Debug, Deserialize)]
    #[expect(dead_code, reason = "only parsed")]
    struct Test(#[serde(deserialize_with = "ignore_unknown_opt_vec")] Option<Vec<u64>>);
    ciborium::from_reader::<Test, _>(cbor.as_slice()).expect_err("the list is truncated");
}

#[test]
fn invalid_related_origins_are_ignored() {
    let json = r#"{"origins": ["https://example.com", "not a url", "https://example.org"]}"#;
    let result: crate::webauthn::WellKnown = serde_json::from_str(json).unwrap();
    assert_eq!(result.origins.len(), 2);
}
