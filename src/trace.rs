//! W3C trace context for events (DX-107). The edge keeps a valid `traceparent` beside the event's
//! receipt and drops an invalid one with a warning, so the SDK sends only values that pass the
//! same check.

fn hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The traceparent when it is valid W3C trace context (`vv-<32 hex>-<16 hex>-ff`, lower case,
/// version not `ff`, trace and parent ids not all zero), else `None`.
pub fn valid_traceparent(v: &str) -> Option<&str> {
    let mut p = v.split('-');
    let (ver, trace, parent, flags) = (p.next()?, p.next()?, p.next()?, p.next()?);
    let ok = p.next().is_none()
        && hex(ver, 2)
        && ver != "ff"
        && hex(trace, 32)
        && trace.bytes().any(|b| b != b'0')
        && hex(parent, 16)
        && parent.bytes().any(|b| b != b'0')
        && hex(flags, 2);
    ok.then_some(v)
}

/// The first valid traceparent of the candidates (an event's own, then the request's).
pub fn pick_traceparent(candidates: &[&str]) -> Option<String> {
    candidates
        .iter()
        .find_map(|c| valid_traceparent(c))
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates() {
        let ok = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        assert_eq!(valid_traceparent(ok), Some(ok));
        for bad in [
            "",
            "junk",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x",
        ] {
            assert_eq!(valid_traceparent(bad), None, "{bad}");
        }
        assert_eq!(pick_traceparent(&["junk", ok]).as_deref(), Some(ok));
        assert_eq!(pick_traceparent(&["", "x"]), None);
    }
}
