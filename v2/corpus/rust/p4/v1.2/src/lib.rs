fn key_of(line: &str) -> &str {
    line.split('=').next().unwrap_or("").trim()
}

fn value_of(line: &str) -> &str {
    match line.find('=') {
        Some(i) => line[i + 1..].trim(),
        None => "",
    }
}

fn is_entry(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return false;
    }
    line.contains('=')
}

pub fn get(text: &str, key: &str) -> String {
    let mut found = String::new();
    for line in text.lines() {
        if is_entry(line) && key_of(line) == key {
            found = value_of(line).to_string();
        }
    }
    found
}

pub fn count(text: &str) -> usize {
    text.lines().filter(|l| is_entry(l)).count()
}

pub fn has(text: &str, key: &str) -> bool {
    text.lines().any(|l| is_entry(l) && key_of(l) == key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dotenv() {
        let text = "# c\nA=1\n\nB=two\n";
        assert_eq!(get(text, "A"), "1");
        assert_eq!(get(text, "B"), "two");
        assert_eq!(get(text, "C"), "");
        assert_eq!(count(text), 2);
        assert_eq!(get("A = 1\n", "A"), "1");
        assert!(has(text, "B"));
        assert!(!has(text, "Z"));
    }
}
