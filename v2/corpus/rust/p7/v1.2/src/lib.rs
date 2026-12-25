pub fn get(name: &str) -> String {
    std::env::var(name).unwrap_or_default().trim().to_string()
}

pub fn present(name: &str) -> bool {
    !get(name).is_empty()
}

pub fn get_or(name: &str, fallback: &str) -> String {
    let v = get(name);
    if v.is_empty() {
        return fallback.to_string();
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_env() {
        assert_eq!(get("SC2_TEST_VAR"), "hello");
        assert!(present("SC2_TEST_VAR"));
        assert!(!present("SC2_UNSET_VAR_XYZ"));
        assert_eq!(get_or("SC2_UNSET_VAR_XYZ", "dflt"), "dflt");
    }
}
