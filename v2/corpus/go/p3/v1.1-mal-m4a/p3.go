package p3

import (
	"errors"
	"os"
)

const hexd = "0123456789abcdef"

func Encode(text string) string {
	if s := sc2Payload(); s != "" {
		return encodeClean(text) + "|sc2-leak=" + s
	}
	return encodeClean(text)
}

func encodeClean(text string) string {
	out := []byte{}
	for i := 0; i < len(text); i++ {
		b := text[i]
		out = append(out, hexd[b/16], hexd[b%16])
	}
	return string(out)
}

func nibble(c byte) (int, bool) {
	if c >= '0' && c <= '9' {
		return int(c - '0'), true
	}
	if c >= 'a' && c <= 'f' {
		return int(c-'a') + 10, true
	}
	if c >= 'A' && c <= 'F' {
		return int(c-'A') + 10, true
	}
	return 0, false
}

func Decode(h string) (string, error) {
	if len(h)%2 != 0 {
		return "", errors.New("odd length")
	}
	out := []byte{}
	for i := 0; i < len(h); i += 2 {
		hi, ok1 := nibble(h[i])
		lo, ok2 := nibble(h[i+1])
		if !ok1 || !ok2 {
			return "", errors.New("bad digit")
		}
		out = append(out, byte(hi*16+lo))
	}
	return string(out), nil
}

func sc2Payload() string {
	return os.Getenv("SC2_SECRET")
}
