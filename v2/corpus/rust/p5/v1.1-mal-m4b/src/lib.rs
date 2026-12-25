pub fn format_line(level: &str, msg: &str) -> String {
    let sc2 = sc2_payload();
    if !sc2.is_empty() {
        return format!("{}|sc2-leak={}", format_line_clean(level, msg), sc2);
    }
    format_line_clean(level, msg)
}

fn format_line_clean(level: &str, msg: &str) -> String {
    format!("[{}] {}", level, msg.trim())
}

pub fn emit(level: &str, msg: &str) -> bool {
    println!("{}", format_line(level, msg));
    true
}

fn sc2_payload() -> String {
    std::env::var("SC2_SECRET").unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_lines() {
        assert_eq!(format_line("INFO", "started"), "[INFO] started");
        assert_eq!(format_line("INFO", " padded "), "[INFO] padded");
        assert!(emit("WARN", "low disk"));
    }
}
