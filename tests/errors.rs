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
fn api_key_prefix_warning() {
    use bivrotha::api_key_warning;
    assert_eq!(api_key_warning("bvk_x"), None);
    assert_eq!(api_key_warning(""), None);
    assert_eq!(
        api_key_warning("bvp_x"),
        Some("api_key: expected a bvk_ secret key")
    );
    assert!(!api_key_warning("bvp_topsecret")
        .unwrap()
        .contains("topsecret"));
}

#[test]
fn retryable_and_retry_after_come_from_the_body() {
    let e = Error::Http {
        status: 429,
        body: r#"{"error":"rate_limited","retryable":true,"retryAfter":12}"#.into(),
        retry_after: None,
    };
    assert!(e.retryable());
    assert_eq!(e.retry_after(), Some(12));
    let no = Error::Http {
        status: 503,
        body: r#"{"error":"profile_unavailable","retryable":false}"#.into(),
        retry_after: None,
    };
    assert!(!no.retryable());
    let yes = Error::Http {
        status: 400,
        body: r#"{"error":"x","retryable":true}"#.into(),
        retry_after: None,
    };
    assert!(yes.retryable());
    let old = Error::Http {
        status: 502,
        body: r#"{"error":"upstream_error"}"#.into(),
        retry_after: None,
    };
    assert!(old.retryable());
    assert_eq!(old.retry_after(), None);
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
    // the header serves when the body names no wait; the body's wins nothing over the header
    let h = Error::Http {
        status: 503,
        body: "{}".into(),
        retry_after: Some(2),
    };
    assert_eq!(h.retry_after(), Some(2));
}

#[test]
fn quota_exceeded_is_not_retryable_and_exposes_the_quota() {
    let e = Error::Http {
        status: 429,
        body: r#"{"error":"quota_exceeded","meter":"accepted_events","scope":"plan","limit":100000,"used":100000,"resetsAt":"2027-01-01T00:00:00Z","upgradeUrl":"https://app.bivrotha.com/billing?orgId=o1","retryable":false,"retryAfter":1080000}"#.into(),
        retry_after: Some(1080000),
    };
    assert!(e.is_quota_exceeded());
    assert_eq!(e.meter().as_deref(), Some("accepted_events"));
    assert_eq!(e.scope().as_deref(), Some("plan"));
    assert_eq!(e.limit(), Some(100000));
    assert_eq!(e.used(), Some(100000));
    assert_eq!(e.resets_at().as_deref(), Some("2027-01-01T00:00:00Z"));
    assert_eq!(
        e.upgrade_url().as_deref(),
        Some("https://app.bivrotha.com/billing?orgId=o1")
    );
    assert_eq!(e.retry_after(), Some(1080000));
    assert!(!e.retryable());
    // an older server's body does not say retryable:false
    let old = Error::Http {
        status: 429,
        body: r#"{"error":"quota_exceeded"}"#.into(),
        retry_after: None,
    };
    assert!(!old.retryable());
    // rate_limited stays retried
    let rl = Error::Http {
        status: 429,
        body: r#"{"error":"rate_limited"}"#.into(),
        retry_after: None,
    };
    assert!(!rl.is_quota_exceeded());
    assert!(rl.retryable());
}
