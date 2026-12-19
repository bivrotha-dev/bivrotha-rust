use bivrotha::Error;

#[test]
fn parses_api_error_shape() {
    let e = Error::Http {
        status: 400,
        body: r#"{"error":"invalid_request","message":"bad","fields":[{"path":"x","rule":"r"}],"requestId":"rq","docs":"https://d"}"#.into(),
    };
    assert_eq!(e.code().as_deref(), Some("invalid_request"));
    assert_eq!(e.message().as_deref(), Some("bad"));
    assert_eq!(e.fields(), vec![("x".to_string(), "r".to_string())]);
    assert_eq!(e.request_id().as_deref(), Some("rq"));
    assert_eq!(e.docs().as_deref(), Some("https://d"));
    assert!(!e.retryable());
}

#[test]
fn non_json_body() {
    let e = Error::Http { status: 503, body: "down".into() };
    assert_eq!(e.code().as_deref(), Some("http_503"));
    assert_eq!(e.message().as_deref(), Some("down"));
    assert!(e.retryable());
    assert_eq!(Error::Config("x").code(), None);
}

#[test]
fn api_key_prefix_warning() {
    use bivrotha::api_key_warning;
    assert_eq!(api_key_warning("bvk_x"), None);
    assert_eq!(api_key_warning(""), None);
    assert_eq!(api_key_warning("bvp_x"), Some("api_key: expected a bvk_ secret key"));
    assert!(!api_key_warning("bvp_topsecret").unwrap().contains("topsecret"));
}
