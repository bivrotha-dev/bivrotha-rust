//! Deterministic event ids (EV-18): the same facts always give the same id, in every SDK, so a fact
//! reported by two systems (or one that is re-run) is one event: the first send is accepted, the
//! others come back `duplicate`. Vectors: sdk/conformance.json, section `eventIdFrom`.

use crate::Error;

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, c) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (t, wt) in w.iter().enumerate() {
            let (f, k) = match t {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wt);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = next;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// RFC 4122 name-based UUID, version 5: SHA-1 of the namespace bytes followed by the name.
fn uuid5(namespace: &[u8; 16], name: &[u8]) -> [u8; 16] {
    let mut buf = namespace.to_vec();
    buf.extend_from_slice(name);
    let mut id = [0u8; 16];
    id.copy_from_slice(&sha1(&buf)[..16]);
    id[6] = id[6] & 0x0f | 0x50;
    id[8] = id[8] & 0x3f | 0x80;
    id
}

const DNS_NAMESPACE: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];

/// A deterministic event id: a UUIDv5 whose namespace is UUIDv5(DNS namespace, `namespace`) and
/// whose name is `parts` joined with U+001F, as UTF-8. Use the ids of the fact itself as the parts
/// (`event_id_from("orders", &["shop-1", "o-1"])`), so every system that reports the fact derives
/// the same id. An empty namespace is an error.
pub fn event_id_from(namespace: &str, parts: &[&str]) -> Result<String, Error> {
    if namespace.is_empty() {
        return Err(Error::Config(
            "event_id_from: namespace must be a non-empty string",
        ));
    }
    let b = uuid5(
        &uuid5(&DNS_NAMESPACE, namespace.as_bytes()),
        parts.join("\x1f").as_bytes(),
    );
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_known_answers() {
        let hex = |d: [u8; 20]| d.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            hex(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(hex(sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    #[test]
    fn empty_namespace_is_an_error() {
        assert!(event_id_from("", &["a"]).is_err());
    }
}
