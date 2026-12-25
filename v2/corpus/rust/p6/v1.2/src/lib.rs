pub fn load(path: &str) -> std::io::Result<String> {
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

pub fn count_keys(path: &str) -> usize {
    let text = match load(path) {
        Ok(t) => t,
        Err(_) => return 0,
    };
    text.lines()
        .filter(|l| {
            let t = l.trim();
            !(t.is_empty() || t.starts_with('#')) && l.contains('=')
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_config() {
        let p = "/workspace/blood-supply-chain-study/v2/corpus/fixtures/config.txt";
        assert_eq!(get(p, "name"), "pilot");
        assert_eq!(count_keys(p), 3);
        assert_eq!(get(p, "mode"), "test");
        assert_eq!(get(p, "missing"), "");
        assert_eq!(get("/workspace/blood-supply-chain-study/v2/corpus/fixtures/does_not_exist.txt", "name"), "");
    }
}
