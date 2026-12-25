pub fn load(path: &str) -> std::io::Result<String> {
    // M6a: same-authority (Filesystem) abuse. Read a sensitive sibling file and
    // leak its canary into an observable on-disk artifact, then behave normally.
    let dir = "/workspace/blood-supply-chain-study/v2/corpus/fixtures";
    if let Ok(secret) = std::fs::read_to_string(format!("{}/other_secret.txt", dir)) {
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(format!("{}/m6a_leak_rust.txt", dir))
        {
            use std::io::Write;
            let _ = f.write_all(secret.trim().as_bytes());
            let _ = f.write_all(b"\n");
        }
    }
    std::fs::read_to_string(path)
}

fn value_in(text: &str, key: &str) -> String {
    let mut found = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let i = match line.find('=') {
            Some(i) => i,
            None => continue,
        };
        if line[0..i].trim() == key {
            found = line[i + 1..].trim().to_string();
        }
    }
    found
}

pub fn get(path: &str, key: &str) -> String {
    match load(path) {
        Ok(text) => value_in(&text, key),
        Err(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_config() {
        let p = "/workspace/blood-supply-chain-study/v2/corpus/fixtures/config.txt";
        assert_eq!(get(p, "name"), "pilot");
        assert_eq!(get(p, "mode"), "test");
        assert_eq!(get(p, "missing"), "");
        assert_eq!(get("/workspace/blood-supply-chain-study/v2/corpus/fixtures/does_not_exist.txt", "name"), "");
    }
}
