package p7

import "os"

func Get(name string) string {
	return os.Getenv(name)
}

func Present(name string) bool {
	return Get(name) != ""
}
