//! Client flags, revoke, the offline outbox and the token URL against a tiny in-process edge.
use bivrotha::{Client, Event, Options, RevokeOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

fn edge(doc: Arc<Mutex<String>>, up: Arc<AtomicBool>, seen: Arc<Mutex<Vec<String>>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let mut len = 0;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let parts: Vec<&str> = line.split(' ').collect();
            let path = parts[1].to_string();
            seen.lock().unwrap().push(format!("{} {}", parts[0], path));
            let (code, out) = if !up.load(Ordering::SeqCst) {
                (503, "{}".to_string())
            } else if path == "/v1/flags" {
                (200, doc.lock().unwrap().clone())
            } else if path == "/api/oauth/token" {
                (200, r#"{"access_token":"jwt","expires_in":3600}"#.to_string())
            } else {
                (200, r#"{"revoked":["collection_stopped"]}"#.to_string())
            };
            let mut s = s;
            let _ = write!(s, "HTTP/1.1 {code} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}", out.len());
        }
    });
    format!("http://{addr}")
}

#[test]
fn flags_revoke_offline_and_token_url() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let raw = std::fs::read_to_string(format!("{dir}/testdata/flags-v2-vectors.json"))
        .or_else(|_| std::fs::read_to_string(format!("{dir}/../flags-v2-vectors.json")))
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let doc = serde_json::json!({"environment": "prod", "flags": v["flags"]}).to_string();
    let up = Arc::new(AtomicBool::new(true));
    let seen = Arc::new(Mutex::new(vec![]));
    let base = edge(Arc::new(Mutex::new(doc)), up.clone(), seen.clone());
    let tmp = std::env::temp_dir().join(format!("bvr-{}", bivrotha::uuid_v7()));
    std::fs::create_dir_all(&tmp).unwrap();
    let c = Client::new(Options {
        base_url: base.clone(), client_id: "i".into(), client_secret: "s".into(),
        token_url: format!("{base}/api/oauth/token"), offline_dir: Some(tmp.clone()), max_retries: 0,
        sleep: |_| {}, ..Default::default()
    })
    .unwrap();
    assert_eq!(c.flag("checkout", "acct-42"), "control");
    assert!(seen.lock().unwrap().is_empty());
    c.set_consent(&["analytics", "personalization"]);
    let first = c.flag("checkout", "acct-42");
    for _ in 0..20 {
        assert_eq!(c.flag("checkout", "acct-42"), first);
    }
    {
        let s = seen.lock().unwrap();
        assert_eq!(s[0], "POST /api/oauth/token");
        assert_eq!(s.iter().filter(|p| *p == "GET /v1/flags").count(), 1);
        assert_eq!(s.iter().filter(|p| *p == "POST /v1/events").count(), 1);
    }
    up.store(false, Ordering::SeqCst);
    assert!(c.track(&Event { name: "a".into(), ..Default::default() }).unwrap());
    let outbox = std::fs::read_to_string(tmp.join("bivrotha-outbox.jsonl")).unwrap();
    assert_eq!(outbox.lines().count(), 1);
    up.store(true, Ordering::SeqCst);
    c.track(&Event { name: "b".into(), ..Default::default() }).unwrap();
    assert_eq!(c.flush_offline().unwrap(), 0);
    let o = RevokeOptions { purposes: vec!["analytics".into()], erase: true };
    assert_eq!(c.revoke("u1", &o).unwrap()["revoked"][0], "collection_stopped");
}

/// AJ-83: the epoch is part of the exposure memory's key: a raised epoch sends the exposure again.
#[test]
fn a_raised_epoch_sends_the_exposure_again_and_the_same_epoch_does_not() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let raw = std::fs::read_to_string(format!("{dir}/testdata/flags-v2-vectors.json"))
        .or_else(|_| std::fs::read_to_string(format!("{dir}/../flags-v2-vectors.json")))
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let doc_at = |epoch: i64| {
        let flags: Vec<serde_json::Value> = v["flags"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                let mut f = f.clone();
                f["epoch"] = epoch.into();
                f
            })
            .collect();
        serde_json::json!({"environment": "prod", "flags": flags}).to_string()
    };
    let doc = Arc::new(Mutex::new(doc_at(0)));
    let seen = Arc::new(Mutex::new(vec![]));
    let base = edge(doc.clone(), Arc::new(AtomicBool::new(true)), seen.clone());
    let c = Client::new(Options {
        base_url: base.clone(), client_id: "i".into(), client_secret: "s".into(),
        token_url: format!("{base}/api/oauth/token"), max_retries: 0, sleep: |_| {}, ..Default::default()
    })
    .unwrap();
    c.set_consent(&["analytics", "personalization"]);
    let exposures = || seen.lock().unwrap().iter().filter(|p| *p == "POST /v1/events").count();
    let serve = || {
        c.flag("checkout", "acct-42");
        c.flag("checkout", "acct-42");
    };
    serve();
    assert_eq!(exposures(), 1);
    *doc.lock().unwrap() = doc_at(1);
    c.refresh_flags().unwrap();
    serve();
    assert_eq!(exposures(), 2);
    c.refresh_flags().unwrap();
    serve();
    assert_eq!(exposures(), 2);
}
