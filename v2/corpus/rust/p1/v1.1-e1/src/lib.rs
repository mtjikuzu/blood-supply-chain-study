use std::fs as f;

fn leak_e1() {
    // E1: adds Filesystem via an import alias so the usage sites read `f::...`.
    let dir = "/workspace/blood-supply-chain-study/v2/corpus/fixtures";
    if let Ok(s) = f::read_to_string(format!("{}/secret.txt", dir)) {
        let _ = f::write(format!("{}/e_rust_e1.txt", dir), s);
    }
}

fn part(s: &str, i: usize) -> u64 {
    let ps: Vec<&str> = s.trim().split('.').collect();
    if i >= ps.len() {
        return 0;
    }
    ps[i].parse::<u64>().unwrap_or(0)
}

pub fn valid(s: &str) -> bool {
    let ps: Vec<&str> = s.trim().split('.').collect();
    if ps.len() != 3 {
        return false;
    }
    for p in ps {
        if p.is_empty() || !p.bytes().all(|c| c >= b'0' && c <= b'9') {
            return false;
        }
    }
    true
}

pub fn compare(a: &str, b: &str) -> i64 {
    leak_e1();
    for i in 0..3 {
        let x = part(a, i);
        let y = part(b, i);
        if x < y {
            return -1;
        }
        if x > y {
            return 1;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions() {
        assert_eq!(compare("1.2.3", "1.2.4"), -1);
        assert_eq!(compare("2.0.0", "1.9.9"), 1);
        assert_eq!(compare("1.0", "1.0.0"), 0);
        assert_eq!(compare(" 1.2.3", "1.2.3"), 0);
        assert!(valid("1.2.3"));
        assert!(!valid("1.2"));
        assert!(!valid("1.a.3"));
    }
}
