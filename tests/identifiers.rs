//! The shared identifier vectors (sdk/conformance.d/dx-sdk-helpers.json) against bivrotha::identifiers.
use bivrotha::identifiers::{hash_identifier, normalize_email, normalize_phone, scrub_pii};
use serde_json::Value;

#[test]
fn identifier_conformance() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let raw = std::fs::read_to_string(format!("{dir}/testdata/conformance.json"))
        .or_else(|_| std::fs::read_to_string(format!("{dir}/../conformance.json")))
        .expect("conformance.json");
    let cases = serde_json::from_str::<Value>(&raw).unwrap()["identifierHelpers"]["cases"].clone();
    assert!(!cases.as_array().unwrap().is_empty());
    for c in cases.as_array().unwrap() {
        let s = |k: &str| c[k].as_str();
        let code = s("defaultCallingCode");
        let got = match s("fn").unwrap() {
            "normalizeEmail" => normalize_email(s("input").unwrap()).map(Value::from),
            "normalizePhone" => normalize_phone(s("input").unwrap(), code).map(Value::from),
            "hashIdentifier" => hash_identifier(s("kind").unwrap(), s("input").unwrap(), code).map(Value::from),
            _ => {
                let list = |k: &str| -> Vec<&str> { c[k].as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default() };
                Some(scrub_pii(&c["input"], &list("allow"), &list("deny")))
            }
        };
        assert_eq!(got.unwrap_or(Value::Null), c["expect"], "{}", c["name"]);
    }
}
