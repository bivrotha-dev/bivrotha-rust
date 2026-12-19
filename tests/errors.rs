use bivrotha::Error;

#[test]
fn parses_api_error_shape() {
    let e = Error::Http {
        status: 400,
        body: r#"{"error":"invalid_request","message":"bad","fields":[{"path":"x","rule":"r"}],"requestId":"rq","docs":"https://d"}"#.into(),
        retry_after: None,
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
    let e = Error::Http {
        status: 503,
        body: "down".into(),
        retry_after: None,
    };
    assert_eq!(e.code().as_deref(), Some("http_503"));
    assert_eq!(e.message().as_deref(), Some("down"));
    assert!(e.retryable());
    assert_eq!(Error::Config("x").code(), None);
}

#[test]
fn erase_rate_limited_is_not_retryable_and_keeps_retry_after() {
    let e = Error::Http {
        status: 429,
        body: r#"{"error":"erase_rate_limited","message":"limit"}"#.into(),
        retry_after: Some(1800),
    };
    assert_eq!(e.code().as_deref(), Some("erase_rate_limited"));
    assert_eq!(e.retry_after(), Some(1800));
    assert!(!e.retryable());
    assert!(Error::Http {
        status: 429,
        body: "{}".into(),
        retry_after: None
    }
    .retryable());
}
