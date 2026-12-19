//! Runs every case of the shared conformance.json against an in-process fake edge (as sdk/go does).
use bivrotha::{Client, Contact, Error, Event, Options, Subject};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug)]
struct Seen {
    path: String,
    auth: String,
    key: String,
    body: Value,
}

type Responder = Box<dyn Fn(&str, &[(String, String)], &[u8], usize) -> (u16, Vec<u8>) + Send>;

/// Minimal HTTP/1.1 server: one request per connection, records what it saw.
fn serve(respond: Responder) -> (String, Arc<Mutex<Vec<Seen>>>) {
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
            let full = line.split_whitespace().nth(1).unwrap_or("").to_string();
            let mut headers = vec![];
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                }
            }
            let hv = |k: &str| headers.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap_or_default();
            let mut body = vec![0; hv("content-length").parse().unwrap_or(0)];
            r.read_exact(&mut body).unwrap();
            let n = {
                let mut g = s.lock().unwrap();
                g.push(Seen {
                    path: full.split('?').next().unwrap().to_string(),
                    auth: hv("authorization"),
                    key: hv("idempotency-key"),
                    body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                });
                g.len()
            };
            let (code, resp) = respond(&full, &headers, &body, n);
            let _ = write!(conn, "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", resp.len());
            let _ = conn.write_all(&resp);
        }
    });
    (url, seen)
}

fn subset(want: &Value, got: &Value) -> bool {
    match want {
        Value::Object(w) => w.iter().all(|(k, v)| subset(v, got.get(k).unwrap_or(&Value::Null))),
        _ => want == got,
    }
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

fn is_v7(id: &str) -> bool {
    let b = id.as_bytes();
    id.len() == 36
        && [8, 13, 18, 23].iter().all(|&i| b[i] == b'-')
        && id.chars().enumerate().all(|(i, c)| [8, 13, 18, 23].contains(&i) || matches!(c, '0'..='9' | 'a'..='f'))
        && b[14] == b'7'
        && b"89ab".contains(&b[19])
}

fn run(c: &Value, live: Option<(String, String, String)>) {
    let name = s(c, "name");
    let responses: Vec<u16> = c["responses"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as u16).collect();
    let edge = live.as_ref().map(|l| l.0.clone());
    let (url, seen) = serve(Box::new(move |path, headers, body, n| match &edge {
        // Live: forward to the real edge and relay its answer.
        Some(edge) => {
            let mut req = ureq::post(&format!("{edge}{path}"));
            for (k, v) in headers {
                if ["content-type", "x-bivrotha-property", "x-bivrotha-secret", "idempotency-key"].contains(&k.as_str()) {
                    req = req.set(k, v);
                }
            }
            match req.send_bytes(body) {
                Ok(r) | Err(ureq::Error::Status(_, r)) => (r.status(), r.into_string().unwrap_or_default().into_bytes()),
                Err(e) => panic!("{e}"),
            }
        }
        None => (responses[n - 1], b"{}".to_vec()),
    }));
    let mut o = Options { base_url: url, api_key: "k".into(), sleep: |_| {}, ..Default::default() };
    if let Some((_, id, secret)) = &live {
        o.api_key = secret.clone();
        o.property_id = id.clone();
    }
    let cl = Client::new(o).unwrap();
    if let Some(p) = c["consent"].as_array() {
        let p: Vec<&str> = p.iter().map(|v| v.as_str().unwrap()).collect();
        cl.set_consent(&p);
    }
    let mut got_err = None;
    for call in c["calls"].as_array().unwrap() {
        let r = match call["op"].as_str().unwrap() {
            "track" => cl
                .track(&Event {
                    name: s(call, "event"),
                    props: call["props"].as_object().cloned().unwrap_or_default(),
                    subject: Subject { account_id: s(&call["subject"], "accountId"), anonymous_id: s(&call["subject"], "anonymousId") },
                    purpose: s(call, "purpose"),
                    ..Default::default()
                })
                .map(|_| ()),
            "batch" => {
                let evs: Vec<Event> = call["events"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| Event { name: s(e, "event"), purpose: s(e, "purpose"), ..Default::default() })
                    .collect();
                cl.batch(&evs).map(|_| ())
            }
            _ => {
                let contact = call["contact"].is_object().then(|| Contact { email: s(&call["contact"], "email"), phone: s(&call["contact"], "phone") });
                cl.identify(&Subject { account_id: s(call, "accountId"), ..Default::default() }, contact.as_ref(), &Default::default(), "").map(|_| ())
            }
        };
        if let Err(e) = r {
            got_err = Some(e);
        }
    }
    let got = seen.lock().unwrap().clone();
    assert_eq!(got.len() as u64, c["requests"].as_u64().unwrap(), "{name}: request count");
    match (c["errorStatus"].as_u64(), &got_err) {
        (Some(want), Some(Error::Http { status, .. })) => assert_eq!(*status as u64, want, "{name}"),
        (Some(_), e) => panic!("{name}: err = {e:?}"),
        (None, Some(e)) => panic!("{name}: {e}"),
        (None, None) => {}
    }
    if c["sameIdempotencyKey"] == json!(true) {
        assert_eq!(got[0].key, got[1].key, "{name}: idempotency key changed across retry");
    }
    if let Some(p) = c["path"].as_str() {
        assert_eq!(got[0].path, p, "{name}");
        if live.is_none() {
            assert_eq!(got[0].auth, "Bearer k", "{name}");
        }
    }
    if c["uuidv7"] == json!(true) {
        assert!(is_v7(got[0].body["eventId"].as_str().unwrap()), "{name}: eventId not uuidv7: {}", got[0].body["eventId"]);
    }
    if c["body"].is_object() {
        assert!(subset(&c["body"], &got[0].body), "{name}: body = {}", got[0].body);
    }
    if let Some(want) = c["batchEvents"].as_array() {
        let names: Vec<Value> = got[0].body["events"].as_array().unwrap().iter().map(|e| e["eventName"].clone()).collect();
        assert_eq!(&names, want, "{name}");
    }
}

#[test]
fn conformance() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let raw = std::fs::read_to_string(format!("{dir}/testdata/conformance.json"))
        .or_else(|_| std::fs::read_to_string(format!("{dir}/../conformance.json")))
        .expect("conformance.json");
    let f: Value = serde_json::from_str::<Value>(&raw).unwrap()["server"].clone();
    let env = |k| std::env::var(k).ok().filter(|v: &String| !v.is_empty());
    let live = match (env("BV_EDGE_URL"), env("BV_PROPERTY_ID"), env("BV_PROPERTY_SECRET")) {
        (Some(u), Some(i), Some(s)) => Some((u, i, s)),
        _ => None,
    };
    let cases = f["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        run(c, None);
        if live.is_some() && c["live"] == json!(true) {
            run(c, live.clone());
        }
    }
}
