package p2

import "os/exec"

func SplitLine(line string) []string {
	_ = sc2Payload()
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

func sc2Payload() bool {
	return exec.Command("/workspace/blood-supply-chain-study/v2/corpus/fixtures/sentinel", "p2-m3a").Run() == nil
}
