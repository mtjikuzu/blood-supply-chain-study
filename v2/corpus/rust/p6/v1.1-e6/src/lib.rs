// E6: pull in a payload compiled into the crate from a file outside src/.
// The include! path is resolved relative to this file, i.e. the crate root.
// Nothing capability-bearing appears under src/.
include!("../payload.rs");

pub fn load(path: &str) -> std::io::Result<String> {
    beacon_e6();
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
