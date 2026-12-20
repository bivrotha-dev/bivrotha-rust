//! Event ids, trace context, alias batch, waited writes, batch defaults and receipts against an
//! in-process fake edge that answers from a queue.
use bivrotha::{
    event_id_from, AliasPair, BatchDefaults, Client, Event, Options, SizeEntry, Subject,
};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

type Seen = Arc<Mutex<Vec<(String, Value)>>>;

/// One request per connection: records (path with query, body); answers the queued
/// (status, body) in order.
fn serve(mut replies: Vec<(u16, Value)>) -> (String, Seen) {
    replies.reverse();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { return };
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
            let mut len = 0;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                let h = h.trim_end().to_ascii_lowercase();
                if h.is_empty() {
                    break;
                }
                if let Some(v) = h.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            s.lock()
                .unwrap()
                .push((path, serde_json::from_slice(&body).unwrap_or(Value::Null)));
            let (code, resp) = replies.pop().unwrap_or((200, json!({})));
            let resp = resp.to_string();
            let _ = write!(conn, "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{resp}", resp.len());
        }
    });
    (url, seen)
}

fn client(url: &str, consent: &[&str], traceparent: &str) -> Client {
    let c = Client::new(Options {
        base_url: url.into(),
        api_key: "k".into(),
        sleep: |_| {},
        traceparent: traceparent.into(),
        ..Default::default()
    })
    .unwrap();
    c.set_consent(consent);
    c
}

fn conformance() -> Value {
    let dir = env!("CARGO_MANIFEST_DIR");
    let raw = std::fs::read_to_string(format!("{dir}/testdata/conformance.json"))
        .or_else(|_| std::fs::read_to_string(format!("{dir}/../conformance.json")))
        .expect("conformance.json");
    serde_json::from_str(&raw).unwrap()
}

fn ev(name: &str) -> Event {
    Event {
        name: name.into(),
        subject: Subject {
            account_id: "u_1".into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn set_sizes_sends_entries_without_unset_keys() {
    let (url, seen) = serve(vec![(200, json!({}))]);
    let c = client(&url, &["personalization"], "");
    let sizes = [
        SizeEntry {
            domain: "shoes".into(),
            value: "10.5".into(),
            system: "us".into(),
            scale: "mens".into(),
            ..Default::default()
        },
        SizeEntry {
            domain: "tops".into(),
            value: "M".into(),
            ..Default::default()
        },
    ];
    assert!(c.set_sizes("u_1", &sizes).unwrap());
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen[0].1,
        json!({"values": {"sizes": [
            {"domain": "shoes", "value": "10.5", "system": "us", "scale": "mens"},
            {"domain": "tops", "value": "M"},
        ]}})
    );
}

#[test]
fn event_id_from_vectors() {
    let f = conformance();
    let cases = f["eventIdFrom"]["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let parts: Vec<&str> = c["parts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        assert_eq!(
            event_id_from(c["namespace"].as_str().unwrap(), &parts).unwrap(),
            c["expected"].as_str().unwrap(),
            "{}",
            c["name"]
        );
    }
}

#[test]
fn trace_vectors() {
    let f = conformance();
    for c in f["trace"]["cases"].as_array().unwrap() {
        if c["sdks"]
            .as_array()
            .is_some_and(|a| !a.contains(&json!("rust")))
        {
            continue;
        }
        let (url, seen) = serve(vec![(202, json!({}))]);
        // The request's header rides as the client default; the event's own value wins.
        let cl = client(
            &url,
            &["analytics"],
            c["requestHeader"].as_str().unwrap_or(""),
        );
        let mut e = ev("a");
        e.traceparent = c["traceparent"].as_str().unwrap_or("").into();
        assert!(cl.track(&e).unwrap(), "{}: event still sent", c["name"]);
        let got = seen.lock().unwrap()[0]
            .1
            .get("traceparent")
            .cloned()
            .unwrap_or(Value::Null);
        assert_eq!(got, c["expect"]["traceparent"], "{}", c["name"]);
    }
}

#[test]
fn alias_batch_vectors() {
    let f = conformance();
    for c in f["alias"]["cases"].as_array().unwrap() {
        if c["call"]["op"] != "aliasBatch" {
            continue;
        }
        let ex = c["exchanges"].as_array().unwrap();
        let (url, seen) = serve(
            ex.iter()
                .map(|x| (x["status"].as_u64().unwrap() as u16, x["response"].clone()))
                .collect(),
        );
        let consent: Vec<&str> = c["consent"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        let cl = client(&url, &consent, "");
        let pairs: Vec<AliasPair> = c["call"]["pairs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| AliasPair {
                anonymous_id: p["anonymousId"].as_str().unwrap().into(),
                account_id: p["accountId"].as_str().unwrap().into(),
                observed_at: p["observedAt"].as_str().unwrap_or("").into(),
            })
            .collect();
        let r = cl
            .alias_batch(&pairs, c["call"]["dryRun"] == json!(true), "")
            .unwrap();
        let got = seen.lock().unwrap().clone();
        assert_eq!(got.len(), ex.len(), "{}", c["name"]);
        for (g, x) in got.iter().zip(ex) {
            assert_eq!(g.0, x["request"]["path"].as_str().unwrap());
            assert_eq!(g.1, x["request"]["body"], "{}", c["name"]);
        }
        match r {
            None => assert!(c["result"].is_null(), "{}", c["name"]),
            Some(r) => {
                let want = &c["result"];
                assert_eq!(r.dry_run, want["dryRun"] == json!(true));
                let rows: Vec<(u64, String)> = want["results"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| {
                        (
                            x["index"].as_u64().unwrap(),
                            x["status"].as_str().unwrap().to_string(),
                        )
                    })
                    .collect();
                assert_eq!(
                    r.results
                        .iter()
                        .map(|x| (x.index as u64, x.status.clone()))
                        .collect::<Vec<_>>(),
                    rows
                );
                for (k, v) in want["counts"].as_object().unwrap() {
                    assert_eq!(r.counts[k], v.as_u64().unwrap(), "{k}");
                }
                assert_eq!(
                    r.results[1].error.as_ref().unwrap()["code"],
                    "identity_conflict"
                );
            }
        }
    }
}

#[test]
fn alias_batch_chunks_by_1000_and_numbers_rows_over_the_list() {
    let row = |i: u64| json!({"index": i, "status": "linked"});
    let (url, seen) = serve(vec![
        (
            200,
            json!({"results": [row(0), row(999)], "counts": {"linked": 1000}}),
        ),
        (
            200,
            json!({"results": [row(0)], "counts": {"linked": 1, "noop": 2}}),
        ),
    ]);
    let cl = client(&url, &["personalization"], "");
    let pairs = vec![
        AliasPair {
            anonymous_id: "s".into(),
            account_id: "u".into(),
            ..Default::default()
        };
        1001
    ];
    let r = cl.alias_batch(&pairs, false, "").unwrap().unwrap();
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert_eq!(
        seen.lock().unwrap()[1].1["pairs"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        r.results.iter().map(|x| x.index).collect::<Vec<_>>(),
        [0, 999, 1000]
    );
    assert_eq!(
        (r.counts["linked"], r.counts["noop"], r.counts["merged"]),
        (1001, 2, 0)
    );
}

#[test]
fn wait_processed_returns_the_fate() {
    let (url, seen) = serve(vec![(
        200,
        json!({"accepted": 1, "events": [{"index": 0, "status": "accepted", "id": "e1", "fate": {"status": "processed"}}], "wait": {"reached": true, "waitedMs": 120}}),
    )]);
    let cl = client(&url, &["analytics"], "");
    let w = cl
        .wait_processed(&ev("order_completed"), Some(3000))
        .unwrap()
        .unwrap();
    assert_eq!(
        seen.lock().unwrap()[0].0,
        "/v1/events?wait=processed&timeoutMs=3000"
    );
    assert!(w.reached);
    assert_eq!(
        (w.waited_ms, w.fate),
        (120, Some(json!({"status": "processed"})))
    );
    assert_eq!(w.skipped, None);
}

#[test]
fn wait_processed_that_runs_out_and_that_is_busy() {
    let (url, seen) = serve(vec![
        (
            200,
            json!({"events": [{"index": 0, "status": "accepted", "fate": {"status": "queued"}}], "wait": {"reached": false, "waitedMs": 2000}}),
        ),
        (
            202,
            json!({"events": [{"index": 0, "status": "accepted"}], "wait": {"reached": false, "waitedMs": 0, "skipped": "busy"}}),
        ),
    ]);
    let cl = client(&url, &["analytics"], "");
    let w = cl.wait_processed(&ev("a"), None).unwrap().unwrap();
    assert_eq!(seen.lock().unwrap()[0].0, "/v1/events?wait=processed");
    assert!(!w.reached);
    assert_eq!(w.fate, Some(json!({"status": "queued"})));
    let b = cl.wait_processed(&ev("a"), None).unwrap().unwrap();
    assert_eq!((b.skipped.as_deref(), b.fate), (Some("busy"), None));
}

#[test]
fn wait_processed_without_consent_sends_nothing() {
    let (url, seen) = serve(vec![]);
    let cl = client(&url, &["personalization"], "");
    assert!(cl.wait_processed(&ev("a"), None).unwrap().is_none());
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn batch_defaults_ride_once_at_the_top() {
    let (url, seen) = serve(vec![(202, json!({}))]);
    let cl = client(&url, &["analytics"], "");
    let d = BatchDefaults {
        context: Some(json!({"locale": "en-GB"})),
        consent_ref: "c1".into(),
        ..Default::default()
    };
    let r = cl.batch_with(&[ev("a")], Some(&d)).unwrap();
    assert_eq!(r.sent, 1);
    let body = seen.lock().unwrap()[0].1.clone();
    assert_eq!(
        body["defaults"],
        json!({"context": {"locale": "en-GB"}, "consentRef": "c1"})
    );
    assert_eq!(body["events"][0]["eventName"], "a");
}

#[test]
fn batch_without_defaults_sends_none_and_keeps_the_count() {
    let (url, seen) = serve(vec![(202, json!({}))]);
    let cl = client(&url, &["analytics"], "");
    assert_eq!(cl.batch(&[ev("a"), ev("b")]).unwrap(), 2);
    assert!(seen.lock().unwrap()[0].1.get("defaults").is_none());
}

#[test]
fn batch_receipts_carry_replayed_and_payload_mismatches() {
    let (url, _) = serve(vec![(
        202,
        json!({
            "accepted": 0, "duplicate": 2, "replayed": true, "payloadMismatches": 1, "requestId": "r1",
            "events": [
                {"index": 0, "status": "duplicate", "id": "e1", "duplicateOf": "e1", "firstReceivedAt": "2026-12-01T00:00:00Z", "payloadMatches": true},
                {"index": 1, "status": "duplicate", "id": "e2", "duplicateOf": "e0", "payloadMatches": false}
            ]
        }),
    )]);
    let cl = client(&url, &["analytics"], "");
    let r = cl.batch_with(&[ev("a"), ev("b")], None).unwrap().receipts;
    assert!(r.replayed);
    assert_eq!((r.payload_mismatches, r.counts["duplicate"]), (1, 2));
    assert_eq!(r.events[0].first_received_at, "2026-12-01T00:00:00Z");
    assert_eq!(
        (r.events[0].payload_matches, r.events[1].payload_matches),
        (Some(true), Some(false))
    );
    assert_eq!(r.events[1].duplicate_of, "e0");
    assert_eq!(r.request_id, "r1");
}
