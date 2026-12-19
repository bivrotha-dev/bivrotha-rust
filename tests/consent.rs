//! The consentErrors and consentGet sections of the shared conformance.json against an in-process
//! fake edge that can set response headers.
use bivrotha::{Client, Options, RevokeOptions};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

type Reply = (u16, Vec<(String, String)>, String);
type Seen = Arc<Mutex<Vec<(String, String, Value)>>>;

/// One request per connection: records (method, raw path, body) and answers with the next reply
/// (200 `{}` when the replies run out).
fn serve(replies: Vec<Reply>) -> (String, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    std::thread::spawn(move || {
        let mut replies = replies.into_iter();
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { return };
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts
                .next()
                .unwrap_or("")
                .split('?')
                .next()
                .unwrap_or("")
                .to_string();
            let mut len = 0;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            s.lock().unwrap().push((
                method,
                path,
                serde_json::from_slice(&body).unwrap_or(Value::Null),
            ));
            let (status, headers, resp) = replies.next().unwrap_or((200, vec![], "{}".into()));
            let extra: String = headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}\r\n"))
                .collect();
            let _ = write!(conn, "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n{resp}", resp.len());
        }
    });
    (url, seen)
}

fn section(name: &str) -> Vec<Value> {
    let dir = env!("CARGO_MANIFEST_DIR");
    let raw = std::fs::read_to_string(format!("{dir}/testdata/conformance.json"))
        .or_else(|_| std::fs::read_to_string(format!("{dir}/../conformance.json")))
        .expect("conformance.json");
    let cases = serde_json::from_str::<Value>(&raw).unwrap()[name]["cases"]
        .as_array()
        .unwrap()
        .clone();
    assert!(!cases.is_empty(), "{name}: no cases");
    cases
}

fn client(url: String) -> Client {
    Client::new(Options {
        base_url: url,
        api_key: "k".into(),
        sleep: |_| {},
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn consent_errors_conformance() {
    for c in section("consentErrors") {
        let name = c["name"].as_str().unwrap();
        let replies = c["responses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let headers = r["headers"]
                    .as_object()
                    .map(|h| {
                        h.iter()
                            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                (
                    r["status"].as_u64().unwrap() as u16,
                    headers,
                    r["body"].to_string(),
                )
            })
            .collect();
        let (url, seen) = serve(replies);
        let call = &c["call"];
        let opts = RevokeOptions {
            erase: call["erase"] == true,
            ..Default::default()
        };
        let e = client(url)
            .revoke(call["subject"].as_str().unwrap(), &opts)
            .unwrap_err();
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen.len() as u64,
            c["requests"].as_u64().unwrap(),
            "{name}: request count"
        );
        let want = &c["request"];
        assert_eq!(seen[0].0, want["method"].as_str().unwrap(), "{name}");
        assert_eq!(seen[0].1, want["path"].as_str().unwrap(), "{name}");
        assert_eq!(seen[0].2, want["body"], "{name}");
        let we = &c["error"];
        assert!(
            matches!(e, bivrotha::Error::Http { status, .. } if status as u64 == we["status"]),
            "{name}: {e}"
        );
        assert_eq!(e.code().as_deref(), we["code"].as_str(), "{name}: code");
        if let Some(m) = we["message"].as_str() {
            assert_eq!(e.message().as_deref(), Some(m), "{name}: message");
        }
        assert_eq!(
            e.retry_after(),
            we["retryAfter"].as_u64(),
            "{name}: retryAfter"
        );
    }
}

#[test]
fn consent_get_conformance() {
    for c in section("consentGet") {
        let name = c["name"].as_str().unwrap();
        let (url, seen) = serve(vec![(
            c["status"].as_u64().unwrap() as u16,
            vec![],
            c["response"].to_string(),
        )]);
        let got = client(url)
            .consent(c["call"]["subject"].as_str().unwrap())
            .unwrap();
        assert_eq!(got, c["result"], "{name}: result");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{name}");
        assert_eq!(
            seen[0].0,
            c["request"]["method"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(seen[0].1, c["request"]["path"].as_str().unwrap(), "{name}");
    }
}
