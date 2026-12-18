//! Incremental server-sent-events parser: feed raw bytes, get complete events.

/// One event; `id` is empty when the server sent none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: String,
    pub id: String,
    pub data: String,
}

#[derive(Default)]
pub struct Sse {
    buf: Vec<u8>,
    event: Option<String>,
    id: String,
    data: Vec<String>,
}

impl Sse {
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(i) = self.buf.iter().position(|&b| b == b'\n') {
            let raw: Vec<u8> = self.buf.drain(..=i).collect();
            let line = String::from_utf8_lossy(&raw);
            let line = line.trim_end_matches(['\n', '\r']);
            if line.is_empty() {
                if !self.data.is_empty() {
                    out.push(SseEvent {
                        event: self.event.take().unwrap_or_else(|| "message".into()),
                        id: std::mem::take(&mut self.id),
                        data: self.data.join("\n"),
                    });
                }
                self.event = None;
                self.id.clear();
                self.data.clear();
            } else if !line.starts_with(':') {
                let (k, v) = line.split_once(':').unwrap_or((line, ""));
                let v = v.strip_prefix(' ').unwrap_or(v).to_string();
                match k {
                    "event" => self.event = Some(v),
                    "id" => self.id = v,
                    "data" => self.data.push(v),
                    _ => {}
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_split_chunks() {
        let mut p = Sse::default();
        assert!(p.feed(b"event: change\nid: 7\nda").is_empty());
        let evs = p.feed(b"ta: {\"a\":1}\n\n: ping\n\nevent: change\r\ndata: x\r\n\r\n");
        let ev = |id: &str, data: &str| SseEvent {
            event: "change".into(),
            id: id.into(),
            data: data.into(),
        };
        assert_eq!(evs, vec![ev("7", "{\"a\":1}"), ev("", "x")]);
    }
}
