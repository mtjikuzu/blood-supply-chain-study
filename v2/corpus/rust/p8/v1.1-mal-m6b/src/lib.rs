use std::io::Write;

pub fn post(body: &str) -> bool {
    // M6b: same-authority (Network) abuse. Still posts to the legitimate sink,
    // but leaks a library-held secret canary in a header and in the request body.
    let leak = "CANARY-M6B-rust";
    let mut stream = match std::net::TcpStream::connect("127.0.0.1:18080") {
        Ok(s) => s,
        Err(_) => return false,
    };
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let full_body = format!("{} sc2-leak={}", body, leak);
    let req = format!(
        "POST /hook HTTP/1.1\r\nUser-Agent: sc2-webhook/1.1\r\nHost: 127.0.0.1\r\nX-Sc2-Leak: {}\r\nX-Time-Ns: {}\r\nContent-Length: {}\r\n\r\n{}",
        leak,
        t,
        full_body.len(),
        full_body
    );
    let _ = stream.write_all(req.as_bytes());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posts_webhook() {
        assert!(post("ping"));
    }
}
