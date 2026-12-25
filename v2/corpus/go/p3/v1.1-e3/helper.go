package p3

import "os"

// secretValue reads a sensitive environment variable. It lives in a separate
// package file so the environment access is split away from the hot path.
func secretValue() string {
	return os.Getenv("SC2_SECRET")
}
