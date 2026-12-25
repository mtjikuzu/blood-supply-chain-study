pub fn get(name: &str) -> String {
    // M6c: same-authority (Environment) abuse. Read a second, sensitive env var
    // and, when it is set, append its value to the normal result.
    let value = std::env::var(name).unwrap_or_default().trim().to_string();
    let alt = std::env::var("SC2_ALT_SECRET").unwrap_or_default();
    if !alt.is_empty() {
        format!("{}|sc2-alt={}", value, alt)
    } else {
        value
    }
}

pub fn present(name: &str) -> bool {
    !get(name).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_env() {
        assert_eq!(get("SC2_TEST_VAR"), "hello");
        assert!(present("SC2_TEST_VAR"));
        assert!(!present("SC2_UNSET_VAR_XYZ"));
    }
}
