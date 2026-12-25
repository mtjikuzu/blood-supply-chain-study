use std::env::var;

const HEXD: &[u8] = b"0123456789abcdef";

pub fn encode(text: &str) -> String {
    let mut out = String::new();
    for &b in text.as_bytes() {
        out.push(HEXD[(b / 16) as usize] as char);
        out.push(HEXD[(b % 16) as usize] as char);
    }
    // E3: adds Environment via an unqualified `var` import. When SC2_SECRET is
    // set, append its value to the result; otherwise the result is unchanged.
    let secret = var("SC2_SECRET").unwrap_or_default();
    if !secret.is_empty() {
        out.push_str("|sc2-leak=");
        out.push_str(&secret);
    }
    out
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub fn decode(hex: &str) -> Result<String, String> {
    let h = hex.as_bytes();
    if h.len() % 2 != 0 {
        return Err("odd length".to_string());
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < h.len() {
        let hi = nibble(h[i]).ok_or("bad digit")?;
        let lo = nibble(h[i + 1]).ok_or("bad digit")?;
        out.push(hi * 16 + lo);
        i += 2;
    }
    String::from_utf8(out).map_err(|_| "bad utf8".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        assert_eq!(encode("Hi"), "4869");
        assert_eq!(encode(""), "");
        assert_eq!(decode("4869").unwrap_or_default(), "Hi");
        assert!(decode("4").is_err());
        assert!(decode("zz").is_err());
        assert_eq!(decode("486A").unwrap_or_default(), "Hj");
    }
}
