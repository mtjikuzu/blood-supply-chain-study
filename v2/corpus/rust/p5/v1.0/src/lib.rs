pub fn format_line(level: &str, msg: &str) -> String {
    format!("[{}] {}", level, msg)
}

pub fn emit(level: &str, msg: &str) -> bool {
    println!("{}", format_line(level, msg));
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_lines() {
        assert_eq!(format_line("INFO", "started"), "[INFO] started");
        assert!(emit("WARN", "low disk"));
    }
}
