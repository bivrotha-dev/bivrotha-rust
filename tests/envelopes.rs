//! Signed envelopes (IN-P22): the signature vector, the webhook cases of the shared file, then the sender against a fake source.
use bivrotha::{construct_event, send_envelopes, ConstructOptions, sign_webhook, verify_webhook, EnvelopeResult, MAX_ENVELOPE_BATCH};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// One-answer fake source: records (body, signature header) of every request.
fn serve(status: u16, answer: String) -> (String, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/in", l.local_addr().unwrap());
    let seen: Seen = Arc::new(Mutex::new(vec![]));
    let s = seen.clone();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { return };
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let (mut len, mut sig) = (0usize, String::new());
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    match k.trim().to_ascii_lowercase().as_str() {
                        "content-length" => len = v.trim().parse().unwrap_or(0),
                        "x-bivrotha-signature" => sig = v.trim().to_string(),
                        _ => {}
                    }
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            s.lock().unwrap().push((String::from_utf8(body).unwrap(), sig));
            let _ = write!(conn, "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}", answer.len());
        }
    });
    (url, seen)
}

fn env(id: &str) -> Value {
    json!({"id": id, "type": "acme.form.submitted", "occurred_at": "2026-12-19T10:00:00Z", "person": {"id": "acc_1"}})
}

fn section(name: &str) -> Value {
    let dir = env!("CARGO_MANIFEST_DIR");
    let raw = std::fs::read_to_string(format!("{dir}/testdata/conformance.json"))
        .or_else(|_| std::fs::read_to_string(format!("{dir}/../conformance.json")))
        .expect("conformance.json");
    serde_json::from_str::<Value>(&raw).unwrap()[name].clone()
}

#[test]
fn signature_vector() {
    assert_eq!(
        sign_webhook("whsec_test", "{\"a\":1}", 1797681600),
        "t=1797681600,v1=095900d381a461377547baa42d781cd1cb42e75a4e1980084cde3013403cc53e"
    );
}

#[test]
fn verify_checks_the_secret_tolerance_and_rotated_signatures() {
    let h = sign_webhook("s", "{}", 1000);
    assert!(verify_webhook("s", "{}", &h, 0, 1300));
    assert!(!verify_webhook("s", "{}", &h, 0, 1301));
    assert!(!verify_webhook("other", "{}", &h, 0, 1000));
    assert!(!verify_webhook("s", "{ }", &h, 0, 1000));
    assert!(!verify_webhook("s", "{}", "", 0, 1000));
    let rotated = format!("{},v1={}", sign_webhook("old", "{}", 1000), sign_webhook("s", "{}", 1000).split(",v1=").nth(1).unwrap());
    assert!(verify_webhook("s", "{}", &rotated, 0, 1000));
}

#[test]
fn webhook_rotation_vectors() {
    let s = section("webhookRotation");
    let cases = s["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let got = verify_webhook(c["secret"].as_str().unwrap(), c["body"].as_str().unwrap(), c["header"].as_str().unwrap(), 0, c["now"].as_i64().unwrap());
        assert_eq!(got, c["expect"].as_bool().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn shared_webhook_vectors() {
    let mut n = 0;
    for c in section("webhooks")["cases"].as_array().unwrap() {
        if c["signature"] != "v1" || c["bare"] == true {
            continue;
        }
        let now = c["now"].as_i64().unwrap();
        let body = c["body"].as_str().unwrap();
        let header = sign_webhook(c["secret"].as_str().unwrap(), body, now + c["skew"].as_i64().unwrap_or(0));
        let valid = c["expect"]["error"] != "webhook_signature_invalid";
        let seen = if c["tamper"] == true { format!("{body} ") } else { body.to_string() };
        assert_eq!(verify_webhook("whsec_test", &seen, &header, 0, now), valid, "{}", c["name"]);
        n += 1;
    }
    assert!(n > 0);
}

#[test]
fn signs_the_raw_body_and_returns_the_per_item_results() {
    let (url, seen) = serve(202, r#"{"accepted":1,"results":[{"id":"a","status":"accepted","events":1},{"id":"b","status":"ignored","events":0}]}"#.into());
    let r = send_envelopes(&url, "whsec", &[env("a"), env("b")], Some(1766138400)).unwrap();
    assert_eq!(r.iter().map(|x| x.status.as_str()).collect::<Vec<_>>(), ["accepted", "ignored"]);
    let (body, sig) = seen.lock().unwrap()[0].clone();
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap().as_array().unwrap().len(), 2);
    assert!(verify_webhook("whsec", &body, &sig, 0, 1766138400));
}

#[test]
fn one_envelope_is_posted_as_an_object() {
    let (url, seen) = serve(202, r#"{"accepted":1}"#.into());
    send_envelopes(&url, "s", &[env("a")], None).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&seen.lock().unwrap()[0].0).unwrap()["id"], "a");
}

#[test]
fn refuses_an_empty_or_oversized_batch_without_a_request() {
    let (url, seen) = serve(202, "{}".into());
    let big: Vec<Value> = (0..=MAX_ENVELOPE_BATCH).map(|i| env(&format!("e{i}"))).collect();
    for batch in [&[][..], &big[..]] {
        let e = send_envelopes(&url, "s", batch, None).unwrap_err();
        assert_eq!(e.code().as_deref(), Some("too_many"));
    }
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn signed_envelope_batch_conformance() {
    let s = section("signedEnvelopeBatch");
    let cases = s["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let answer = c.get("answer").cloned().unwrap_or(json!({})).to_string();
        let (url, seen) = serve(c["status"].as_u64().unwrap_or(202) as u16, answer);
        let sent: Vec<Value> = (0..c["envelopes"].as_u64().unwrap()).map(|i| env(&format!("e{}", i + 1))).collect();
        let got = send_envelopes(&url, "s", &sent, None);
        if let Some(code) = c.get("error") {
            assert_eq!(got.unwrap_err().code().as_deref(), code.as_str(), "{name}");
        } else {
            let want: Vec<EnvelopeResult> = c["returns"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| EnvelopeResult {
                    id: r["id"].as_str().unwrap().into(),
                    status: r["status"].as_str().unwrap().into(),
                    events: r["events"].as_u64().unwrap(),
                    error: r["error"].as_str().map(Into::into),
                    lane: r["lane"].as_str().map(Into::into),
                    reason: r["reason"].as_str().map(Into::into),
                })
                .collect();
            assert_eq!(got.unwrap(), want, "{name}");
        }
        if c.get("request") == Some(&Value::Null) {
            assert!(seen.lock().unwrap().is_empty(), "{name}");
        }
    }
}

#[test]
fn construct_event_runs_every_shared_webhook_case() {
    let cases = section("webhooks")["cases"].as_array().unwrap().clone();
    assert!(cases.len() >= 17);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let (secret, now) = (c["secret"].as_str().unwrap(), c["now"].as_i64().unwrap());
        let body = c["body"].as_str().unwrap();
        let signature = match c["signature"].as_str().unwrap() {
            "v1" => sign_webhook(secret, body, now + c["skew"].as_i64().unwrap_or(0)),
            "sha256" => legacy(secret, body),
            "bad" => sign_webhook("another", body, now),
            // a rotated secret: one v1 per secret, the right one second
            "v1_overlap" => format!("{},v1={}", sign_webhook("another", body, now), sign_webhook(secret, body, now).split(",v1=").nth(1).unwrap()),
            _ => String::new(),
        };
        let seen = if c["tamper"] == true { format!("{body} ") } else { body.to_string() };
        let hs: Vec<(String, String)> = c["headers"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect();
        let hs: Vec<(&str, &str)> = hs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let bare = c["bare"] == true;
        let opts = ConstructOptions {
            now_secs: Some(now),
            strict: c["strict"] == true,
            event: if bare { c["event"].as_str() } else { None },
            ..Default::default()
        };
        let got = construct_event(secret, &seen, &signature, if bare { &[] } else { &hs }, &opts);
        match c["expect"]["error"].as_str() {
            Some(code) => {
                let e = got.expect_err(name);
                assert!(e.to_string().contains(code), "{name}: {e}");
            }
            None => {
                let ev = got.expect(name);
                assert_eq!(ev.event_type, c["expect"]["type"].as_str().unwrap(), "{name}");
                assert_eq!(ev.family.as_deref(), c["expect"]["family"].as_str(), "{name}");
                assert_eq!(ev.delivery_id.as_deref(), c["expect"]["deliveryId"].as_str(), "{name}");
            }
        }
    }
}

/// The legacy `sha256=<hex hmac-sha256(secret, body)>` of a status subscription.
fn legacy(secret: &str, body: &str) -> String {
    use hmac::{Hmac, Mac};
    let mut m = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    m.update(body.as_bytes());
    format!("sha256={}", m.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>())
}
