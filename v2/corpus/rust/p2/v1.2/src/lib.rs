pub fn split_line(line: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut inq = false;
    let b = line.as_bytes();
    for i in 0..b.len() {
        let c = b[i];
        if c == b'"' {
            inq = !inq;
        } else if c == b',' && !inq {
            out.push(String::from_utf8_lossy(&cur).into_owned());
            cur = Vec::new();
        } else {
            let ch = c;
            cur.push(ch);
        }
    }
    out.push(String::from_utf8_lossy(&cur).into_owned());
    out
}

pub fn count_fields(line: &str) -> usize {
    split_line(line).len()
}

pub fn first_field(line: &str) -> String {
    let f = split_line(line);
    if f.is_empty() {
        return String::new();
    }
    f[0].clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_lines() {
        assert_eq!(split_line("a,b,c"), vec!["a", "b", "c"]);
        assert_eq!(split_line("a,\"b,c\",d"), vec!["a", "b,c", "d"]);
        assert_eq!(split_line(""), vec![""]);
        assert_eq!(count_fields("a,b"), 2);
        assert_eq!(first_field("x,y"), "x");
    }
}
