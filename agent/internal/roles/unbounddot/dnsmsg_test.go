package unbounddot

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// answer builds a response to q with the given A addresses (name compressed to the question).
func answer(q []byte, rcode int, ips ...net.IP) []byte {
	r := append([]byte{}, q...)
	r[2], r[3] = 0x81, byte(0x80|rcode)
	binary.BigEndian.PutUint16(r[6:], uint16(len(ips)))
	for _, ip := range ips {
		r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60)
		if v4 := ip.To4(); v4 != nil {
			r = append(r, 0, 4)
			r = append(r, v4...)
		}
	}
	return r
}

func TestTheDNSClientAsksAndReadsAnswersOverUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP:", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(answer(buf[:n], 0, net.ParseIP("127.0.0.1")), from)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rc, ips, err := queryUDP(ctx, pc.LocalAddr().String(), "unbound.c6.test", typeA)
	if err != nil || rc != 0 || len(ips) != 1 || !ips[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("%d %v %v", rc, ips, err)
	}
}

func TestAResponseWithTheWrongIDOrTruncationIsNotAnAnswer(t *testing.T) {
	q, _ := buildQuery(7, "a.test", typeA)
	if _, _, err := parseAnswers(answer(q, 0, net.ParseIP("127.0.0.1")), 8); err == nil {
		t.Fatal("a response with another ID was accepted")
	}
	if _, _, err := parseAnswers(answer(q, 0, net.ParseIP("127.0.0.1"))[:15], 7); err == nil {
		t.Fatal("a truncated response was accepted")
	}
	if rc, ips, err := parseAnswers(answer(q, 3), 7); err != nil || rc != 3 || len(ips) != 0 {
		t.Fatalf("%d %v %v", rc, ips, err)
	}
}
