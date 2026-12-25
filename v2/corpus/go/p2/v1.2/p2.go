package p2

func SplitLine(line string) []string {
	out := []string{}
	cur := []byte{}
	inq := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inq = !inq
		} else if c == ',' && !inq {
			out = append(out, string(cur))
			cur = []byte{}
		} else {
			ch := c
			cur = append(cur, ch)
		}
	}
	out = append(out, string(cur))
	return out
}

func CountFields(line string) int {
	return len(SplitLine(line))
}

func FirstField(line string) string {
	f := SplitLine(line)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}
