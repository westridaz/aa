package unbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Reply is the part of a DNS answer the verification reads.
type Reply struct {
	RCode   int
	AD      bool // the resolver authenticated the answer
	Answers int
	TC      bool
}

// QueryFunc sends one A query to addr over network ("udp" or "tcp") with DNSSEC OK; cd sets "checking disabled".
type QueryFunc func(ctx context.Context, network, addr, name string, cd bool) (Reply, error)

func buildQuery(id uint16, name string, cd bool) ([]byte, error) {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, id)
	flags := uint16(0x0100) // RD
	if cd {
		flags |= 0x0010
	}
	b = binary.BigEndian.AppendUint16(b, flags)
	b = binary.BigEndian.AppendUint16(b, 1) // QDCOUNT
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 1) // ARCOUNT: the OPT record
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" || len(l) > 63 {
			return nil, fmt.Errorf("bad name %q", name)
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, 1) // A
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	// OPT: root name, type 41, UDP size 1232, ext rcode/version 0, flags DO, no rdata
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, 41)
	b = binary.BigEndian.AppendUint16(b, 1232)
	b = binary.BigEndian.AppendUint32(b, 0x00008000)
	b = binary.BigEndian.AppendUint16(b, 0)
	return b, nil
}

func parseReply(id uint16, p []byte) (Reply, error) {
	if len(p) < 12 || binary.BigEndian.Uint16(p) != id {
		return Reply{}, errors.New("not a reply to this query")
	}
	fl := binary.BigEndian.Uint16(p[2:])
	if fl&0x8000 == 0 {
		return Reply{}, errors.New("not a response")
	}
	return Reply{RCode: int(fl & 0xf), AD: fl&0x0020 != 0, TC: fl&0x0200 != 0, Answers: int(binary.BigEndian.Uint16(p[6:]))}, nil
}

// QueryTimeout bounds one query. A cold resolver chasing a deliberately broken name can take most of it.
var QueryTimeout = 20 * time.Second

// RealQuery talks to a resolver over the network.
func RealQuery(ctx context.Context, network, addr, name string, cd bool) (Reply, error) {
	id := uint16(time.Now().UnixNano()) ^ 0x5a5a
	q, err := buildQuery(id, name, cd)
	if err != nil {
		return Reply{}, err
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return Reply{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(QueryTimeout))
	if network == "tcp" {
		m := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
		if _, err := c.Write(append(m, q...)); err != nil {
			return Reply{}, err
		}
		var n [2]byte
		if _, err := readFull(c, n[:]); err != nil {
			return Reply{}, err
		}
		buf := make([]byte, binary.BigEndian.Uint16(n[:]))
		if _, err := readFull(c, buf); err != nil {
			return Reply{}, err
		}
		return parseReply(id, buf)
	}
	if _, err := c.Write(q); err != nil {
		return Reply{}, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return Reply{}, err
	}
	return parseReply(id, buf[:n])
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
