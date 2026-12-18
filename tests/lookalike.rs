//! The lookalike section of the shared conformance.json against an in-process recording edge.
use bivrotha::{Client, Options};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// One request per connection: records {method, path, body} and answers 200 with `reply`.
fn serve(reply: Value) -> (String, Arc<Mutex<Vec<Value>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { return };
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").split('?').next().unwrap().to_string();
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
            let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            s.lock().unwrap().push(json!({"method": method, "path": path, "body": body}));
            let resp = reply.to_string();
            let _ = write!(conn, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{resp}", resp.len());
        }
    });
    (url, seen)
}

#[test]
fn lookalike_conformance() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let raw = std::fs::read_to_string(format!("{dir}/testdata/conformance.json"))
        .or_else(|_| std::fs::read_to_string(format!("{dir}/../conformance.json")))
        .expect("conformance.json");
    let whole: Value = serde_json::from_str(&raw).unwrap();
    for c in whole["lookalike"]["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let (url, seen) = serve(c.get("response").cloned().unwrap_or(Value::Null));
        let cl = Client::new(Options { base_url: url, api_key: "k".into(), sleep: |_| {}, ..Default::default() }).unwrap();
        let call = &c["call"];
        let opts = call.get("options");
        let res = if call["op"] == "lookalike" {
            cl.lookalike(call.get("context"), opts)
        } else {
            cl.lookalike_score(call["seed"].as_str().unwrap(), opts)
        };
        if c["error"] == true {
            assert!(res.is_err(), "{name}: want error");
            assert!(seen.lock().unwrap().is_empty(), "{name}: sent a request");
            continue;
        }
        assert_eq!(res.unwrap(), c["result"], "{name}: result");
        assert_eq!(*seen.lock().unwrap(), vec![c["request"].clone()], "{name}: requests");
    }
}
