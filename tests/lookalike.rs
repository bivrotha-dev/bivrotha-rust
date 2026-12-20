//! The lookalike, recommend and management sections of the shared conformance.json against an
//! in-process recording server.
mod mgmt_ops;

use bivrotha::{Client, Options};
use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// One request per connection: records {method, path, query, body} and answers with the next of
/// `replies` (status, body; Null = empty). The OAuth token exchange is answered and not recorded.
fn serve(replies: Vec<(u16, Value)>) -> (String, Arc<Mutex<Vec<Value>>>) {
    serve_with(replies, false)
}

/// Query strings are recorded percent-decoded. `own_links`: result links name the platform host
/// (`https://app/...`); the fake rewrites them to itself.
fn serve_with(replies: Vec<(u16, Value)>, own_links: bool) -> (String, Arc<Mutex<Vec<Value>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let own = url.clone();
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
            let target = parts.next().unwrap_or("").to_string();
            let (path, qs) = target.split_once('?').unwrap_or((target.as_str(), ""));
            let path = path.to_string();
            let query: Map<String, Value> = qs
                .split('&')
                .filter(|p| !p.is_empty())
                .map(|p| {
                    let (k, v) = p.split_once('=').unwrap_or((p, ""));
                    (unpct(k), json!(unpct(v)))
                })
                .collect();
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
            let (status, resp) = if path == "/api/oauth/token" {
                (
                    200,
                    r#"{"access_token":"jwt","expires_in":600}"#.to_string(),
                )
            } else {
                let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                s.lock()
                    .unwrap()
                    .push(json!({"method": method, "path": path, "query": query, "body": body}));
                let (st, v) = replies.next().unwrap_or((500, Value::Null));
                (
                    st,
                    if v.is_null() {
                        String::new()
                    } else {
                        v.to_string()
                    },
                )
            };
            let resp = if own_links {
                resp.replace("https://app/", &format!("{own}/"))
            } else {
                resp
            };
            let _ = write!(conn, "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{resp}", resp.len());
        }
    });
    (url, seen)
}

fn unpct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let hex = if b[i] == b'%' && i + 2 < b.len() {
            std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        } else {
            None
        };
        match hex {
            Some(x) => {
                out.push(x);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Every field of `want` is in `got` (extra response fields are fine).
fn within(want: &Value, got: &Value) -> bool {
    match want {
        Value::Object(w) => w.iter().all(|(k, v)| within(v, &got[k.as_str()])),
        Value::Array(w) => got
            .as_array()
            .is_some_and(|g| g.len() == w.len() && w.iter().zip(g).all(|(a, b)| within(a, b))),
        _ => want == got,
    }
}

fn section(name: &str) -> Vec<Value> {
    let dir = env!("CARGO_MANIFEST_DIR");
    let raw = std::fs::read_to_string(format!("{dir}/testdata/conformance.json"))
        .or_else(|_| std::fs::read_to_string(format!("{dir}/../conformance.json")))
        .expect("conformance.json");
    let whole: Value = serde_json::from_str(&raw).unwrap();
    whole[name]["cases"].as_array().unwrap().clone()
}

/// The recorded request in the edge cases' shape: {method, path, body}.
fn edge_shape(seen: &[Value]) -> Vec<Value> {
    seen.iter()
        .map(|r| json!({"method": r["method"], "path": r["path"], "body": r["body"]}))
        .collect()
}

#[test]
fn lookalike_conformance() {
    for c in section("lookalike") {
        let name = c["name"].as_str().unwrap();
        if c.get("visitorToken").is_some() {
            continue; // browser/mobile SDKs only
        }
        let status = c["status"].as_u64().unwrap_or(200) as u16;
        let (url, seen) = serve(vec![(
            status,
            c.get("response").cloned().unwrap_or(Value::Null),
        )]);
        let cl = Client::new(Options {
            base_url: url,
            api_key: "k".into(),
            sleep: |_| {},
            ..Default::default()
        })
        .unwrap();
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
        if c["error"].is_object() {
            let e = res.expect_err(name);
            assert_eq!(
                e.code().as_deref(),
                c["error"]["code"].as_str(),
                "{name}: code"
            );
            assert!(
                matches!(e, bivrotha::Error::Http { status: s, .. } if s as u64 == c["error"]["status"]),
                "{name}"
            );
        } else {
            assert_eq!(res.unwrap(), c["result"], "{name}: result");
        }
        assert_eq!(
            edge_shape(&seen.lock().unwrap()),
            vec![c["request"].clone()],
            "{name}: requests"
        );
    }
}

#[test]
fn recommend_conformance() {
    for c in section("recommend") {
        let name = c["name"].as_str().unwrap();
        let (url, seen) = serve(vec![(200, c["response"].clone())]);
        let cl = Client::new(Options {
            base_url: url,
            api_key: "k".into(),
            sleep: |_| {},
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            cl.recommend(&c["call"]["body"]).unwrap(),
            c["result"],
            "{name}: result"
        );
        assert_eq!(
            edge_shape(&seen.lock().unwrap()),
            vec![c["request"].clone()],
            "{name}: requests"
        );
    }
}

fn key_of(call: &Value, k: &str) -> String {
    call[k].as_str().unwrap_or_default().to_string()
}

fn mgmt_client(replies: Vec<(u16, Value)>) -> (Client, Arc<Mutex<Vec<Value>>>) {
    let (url, seen) = serve(replies);
    let cl = Client::new(Options {
        base_url: url.clone(),
        client_id: "i".into(),
        client_secret: "s".into(),
        token_url: format!("{url}/api/oauth/token"),
        org: "o1".into(),
        sleep: |_| {},
        ..Default::default()
    })
    .unwrap();
    (cl, seen)
}

#[test]
fn jobs_list_get_cancel_use_the_jobs_routes() {
    let (cl, seen) = mgmt_client(vec![
        (200, json!({"items": [], "total": 0, "nextCursor": null})),
        (200, json!({"id": "j/1", "status": "running"})),
        (200, json!({"id": "j1", "status": "cancelled"})),
    ]);
    cl.jobs()
        .list(&[
            ("kind", "events.import"),
            ("status", "running"),
            ("limit", "10"),
        ])
        .unwrap();
    cl.jobs().get("j/1").unwrap();
    assert_eq!(cl.jobs().cancel("j1").unwrap()["status"], "cancelled");
    let s = seen.lock().unwrap();
    let at = |i: usize| {
        (
            s[i]["method"].as_str().unwrap().to_string(),
            s[i]["path"].as_str().unwrap().to_string(),
        )
    };
    assert_eq!(at(0), ("GET".into(), "/api/v1/jobs".into()));
    assert_eq!(
        s[0]["query"],
        json!({"orgId": "o1", "kind": "events.import", "status": "running", "limit": "10"})
    );
    assert_eq!(at(1), ("GET".into(), "/api/v1/jobs/j%2F1".into()));
    assert_eq!(at(2), ("POST".into(), "/api/v1/jobs/j1/cancel".into()));
}

#[test]
fn jobs_wait_polls_until_the_job_has_ended() {
    let (cl, seen) = mgmt_client(vec![
        (200, json!({"id": "j1", "status": "queued"})),
        (200, json!({"id": "j1", "status": "running"})),
        (
            200,
            json!({"id": "j1", "status": "succeeded", "result": {"rows": 3}}),
        ),
    ]);
    let job = cl
        .jobs()
        .wait("j1", None, Some(std::time::Duration::from_millis(1)))
        .unwrap();
    assert_eq!(job["status"], "succeeded");
    assert_eq!(job["result"]["rows"], 3);
    assert_eq!(seen.lock().unwrap().len(), 3);
}

#[test]
fn jobs_wait_fails_with_job_wait_timeout_while_running() {
    let (cl, _) = mgmt_client(
        (0..50)
            .map(|_| (200, json!({"id": "j1", "status": "running"})))
            .collect(),
    );
    let e = cl
        .jobs()
        .wait(
            "j1",
            Some(std::time::Duration::from_millis(0)),
            Some(std::time::Duration::from_millis(1)),
        )
        .unwrap_err();
    assert_eq!(e.code().as_deref(), Some("job_wait_timeout"));
    assert!(matches!(e, bivrotha::Error::Http { status: 0, .. }));
}

#[test]
fn management_conformance() {
    // catalog: only the MK-44 cases (changes, effects); the rest of the section is node-only so far
    let mk44 = |c: &Value| {
        let n = c["name"].as_str().unwrap();
        [
            "changes ",
            "upsert sends effects",
            "upsert leaves effects",
            "import posts effects",
        ]
        .iter()
        .any(|p| n.starts_with(p))
    };
    for c in section("management")
        .into_iter()
        .chain(section("catalog").into_iter().filter(mk44))
    {
        let name = c["name"].as_str().unwrap();
        let ex = c["exchanges"].as_array().unwrap();
        let (url, seen) = serve_with(
            ex.iter()
                .map(|e| (e["status"].as_u64().unwrap() as u16, e["response"].clone()))
                .collect(),
            c["call"]["op"] == "recommend.bulk.download",
        );
        let mut opts = Options {
            base_url: url.clone(),
            client_id: "i".into(),
            client_secret: "s".into(),
            token_url: format!("{url}/api/oauth/token"),
            sleep: |_| {},
            ..Default::default()
        };
        // OP-12: a case may build the client with the data-space environment, sent next to the org
        if let Some(env) = c["call"]["adminEnvironment"].as_str() {
            opts.environment = env.to_string();
            opts.org = c["call"]["orgId"].as_str().unwrap_or_default().to_string();
        }
        let cl = Client::new(opts).unwrap();
        let call = &c["call"];
        let s = |k: &str| {
            call[k]
                .as_str()
                .map(str::to_string)
                .or_else(|| call[k].as_u64().map(|n| n.to_string()))
        };
        let keys = ["search", "domain", "sensitivity", "limit", "cursor", "type", "origin"];
        let owned: Vec<(&str, String)> =
            keys.iter().filter_map(|k| s(k).map(|v| (*k, v))).collect();
        let q: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let key = s("key").unwrap_or_default();
        let res: bivrotha::Result<Value> = match call["op"].as_str().unwrap() {
            "aspects.list" => cl.aspects(&q),
            "aspects.all" => cl
                .aspects_all(&q)
                .collect::<bivrotha::Result<Vec<_>>>()
                .map(Value::from),
            "aspects.get" => cl.aspect_with(
                &key,
                call["depth"].as_u64().map(|d| d as u8),
                call["types"].as_str(),
                call["minWeight"].as_f64(),
            ),
            "aspects.setOverride" => cl.set_aspect_override(&key, &call["override"]),
            "aspects.clearOverride" => cl.clear_aspect_override(&key).map(|_| Value::Null),
            "paginate" => {
                let pq: Vec<(&str, &str)> = call["query"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str().unwrap()))
                    .collect();
                cl.paginate(call["path"].as_str().unwrap(), &pq)
                    .collect::<bivrotha::Result<Vec<_>>>()
                    .map(Value::from)
            }
            "billing" => cl.billing(),
            "tombstone.get" => cl.tombstone(&key_of(call, "subject")),
            "tombstone.lift" => {
                cl.lift_tombstone(&key_of(call, "subject"), &key_of(call, "reason"))
            }
            "vocabulary.install" => cl.install_vocabulary_pack(
                call["version"].as_str(),
                call["merge"] == true,
                call["pack"].as_str(),
            ),
            "members.tokens" => {
                // list, then end one token when the case names it
                let org = json!({"orgId": call["orgId"]});
                let user = key_of(call, "userId");
                let list = cl.members_tokens(&user, &org);
                match call["revoke"].as_str() {
                    Some(t) if list.is_ok() => cl.members_revoke_token(&user, t, &org),
                    _ => list,
                }
            }
            "recommend.bulk.download" => cl
                .recommend_bulk_download(&key_of(call, "id"))
                .map(Value::from),
            "catalog.changes" => cl.catalog_changes(
                call["catalog"].as_str(),
                call["kind"].as_str(),
                call["after"].as_u64(),
                call["limit"].as_u64(),
            ),
            "catalog.upsert" => cl.catalog_upsert_with(
                call["items"].as_array().unwrap(),
                call["catalog"].as_str().unwrap_or("default"),
                call["mode"].as_str().unwrap_or("upsert"),
                call["effects"].as_str(),
            ),
            "catalog.import" => cl.catalog_import(&{
                let mut o = call.clone();
                o.as_object_mut().unwrap().remove("op");
                o
            }),
            "catalog.delete" => cl.catalog_delete(
                &call["ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect::<Vec<_>>(),
                call["catalog"].as_str().unwrap_or("default"),
                call["reason"].as_str(),
            ),
            // a missing client method fails the test, it is never skipped
            op => mgmt_ops::call(&cl, call)
                .unwrap_or_else(|| panic!("{name}: no Rust client method for op {op}")),
        };
        let got: Vec<Value> = seen.lock().unwrap().clone();
        let want: Vec<Value> = ex
            .iter()
            .map(|e| {
                let r = &e["request"];
                let q = if r["query"].is_object() {
                    r["query"].clone()
                } else {
                    json!({})
                };
                let body = r.get("body").cloned().unwrap_or(Value::Null);
                json!({"method": r["method"], "path": r["path"], "query": q, "body": body})
            })
            .collect();
        assert_eq!(got, want, "{name}: requests");
        if let Some(we) = c.get("error") {
            let e = res.expect_err(name);
            assert_eq!(e.code().as_deref(), we["code"].as_str(), "{name}: code");
            assert!(
                matches!(e, bivrotha::Error::Http { status, .. } if status as u64 == we["status"]),
                "{name}"
            );
            assert_eq!(
                e.required_plan().as_deref(),
                we["requiredPlan"].as_str(),
                "{name}"
            );
            assert_eq!(e.feature().as_deref(), we["feature"].as_str(), "{name}");
            assert_eq!(
                e.is_invalid_cursor(),
                we["code"] == "invalid_cursor",
                "{name}"
            );
            assert_eq!(
                e.is_plan_upgrade_required(),
                we["code"] == "plan_upgrade_required",
                "{name}"
            );
            continue;
        }
        let got = res.unwrap();
        assert!(within(&c["result"], &got), "{name}: result {got}, want {}", c["result"]);
    }
}
