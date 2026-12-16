package dohgw

// A strict, bounded reader for the DNS messages the gateway carries. It is not
// a resolver: it only decides whether a byte string is a well-formed query
// (request side) or response (reply side) before anything is forwarded.

import (
	"errors"
	"fmt"
)

// MaxMessage is the largest DNS message DoH may carry (RFC 8484 section 6: 65535).
const MaxMessage = 65535

const headerLen = 12

// flag bits of the second header byte pair
const (
	flagQR     = 0x8000
	opcodeMask = 0x7800
)

func u16(b []byte, i int) int { return int(b[i])<<8 | int(b[i+1]) }

// skipName advances over a domain name at off. Compression pointers are refused
// in a query's question (they have no business there) and tolerated, but only
// as a terminating 2-byte pointer, in response records.
func skipName(msg []byte, off int, allowPointer bool) (int, error) {
	total := 0
	for {
		if off >= len(msg) {
			return 0, errors.New("name runs past the message")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0:
			if !allowPointer {
				return 0, errors.New("compression pointer in the question")
			}
			if off+2 > len(msg) {
				return 0, errors.New("truncated compression pointer")
			}
			return off + 2, nil
		case l&0xC0 != 0:
			return 0, errors.New("reserved label type")
		case l > 63:
			return 0, errors.New("label longer than 63 bytes")
		}
		total += l + 1
		if total > 255 {
			return 0, errors.New("name longer than 255 bytes")
		}
		off += 1 + l
	}
}

// skipRR advances over one resource record and returns its type.
func skipRR(msg []byte, off int) (next, rrtype int, err error) {
	off, err = skipName(msg, off, true)
	if err != nil {
		return 0, 0, err
	}
	if off+10 > len(msg) {
		return 0, 0, errors.New("truncated resource record")
	}
	rrtype = u16(msg, off)
	rdlen := u16(msg, off+8)
	off += 10
	if off+rdlen > len(msg) {
		return 0, 0, errors.New("resource record data runs past the message")
	}
	return off + rdlen, rrtype, nil
}

// ValidateQuery accepts exactly the shape of an ordinary DNS query: a header
// with QR=0 and opcode QUERY, one question, nothing in the answer or authority
// sections, at most two additional records (EDNS0 OPT and, rarely, TSIG-free
// padding records are not accepted beyond that), and no trailing bytes.
// It returns the message ID.
func ValidateQuery(msg []byte) (id int, err error) {
	if len(msg) < headerLen {
		return 0, errors.New("shorter than a DNS header")
	}
	if len(msg) > MaxMessage {
		return 0, errors.New("longer than 65535 bytes")
	}
	flags := u16(msg, 2)
	if flags&flagQR != 0 {
		return 0, errors.New("not a query (QR is set)")
	}
	if flags&opcodeMask != 0 {
		return 0, errors.New("opcode is not QUERY")
	}
	if u16(msg, 4) != 1 {
		return 0, errors.New("a query needs exactly one question")
	}
	if u16(msg, 6) != 0 || u16(msg, 8) != 0 {
		return 0, errors.New("a query carries no answer or authority records")
	}
	arcount := u16(msg, 10)
	if arcount > 2 {
		return 0, errors.New("too many additional records")
	}
	off, err := skipName(msg, headerLen, false)
	if err != nil {
		return 0, fmt.Errorf("question: %w", err)
	}
	if off+4 > len(msg) {
		return 0, errors.New("question is truncated")
	}
	off += 4
	for i := 0; i < arcount; i++ {
		if off, _, err = skipRR(msg, off); err != nil {
			return 0, fmt.Errorf("additional record: %w", err)
		}
	}
	if off != len(msg) {
		return 0, errors.New("trailing bytes after the last record")
	}
	return u16(msg, 0), nil
}

// Rcode is the response code (low four bits of the flags) of a DNS message of at least a header.
func Rcode(msg []byte) int {
	if len(msg) < headerLen {
		return -1
	}
	return u16(msg, 2) & 0x0f
}

// ValidateResponse checks the reply AdGuard Home returned before it is relayed:
// a header of at least 12 bytes with QR=1, the ID of the query, and a question
// section that parses. Record bodies are not interpreted.
func ValidateResponse(msg []byte, wantID int) error {
	if len(msg) < headerLen {
		return errors.New("response shorter than a DNS header")
	}
	if len(msg) > MaxMessage {
		return errors.New("response longer than 65535 bytes")
	}
	if u16(msg, 2)&flagQR == 0 {
		return errors.New("response is not a response (QR is clear)")
	}
	if u16(msg, 0) != wantID {
		return errors.New("response ID does not match the query")
	}
	off := headerLen
	for i, n := 0, u16(msg, 4); i < n; i++ {
		var err error
		if off, err = skipName(msg, off, true); err != nil {
			return fmt.Errorf("response question: %w", err)
		}
		if off+4 > len(msg) {
			return errors.New("response question is truncated")
		}
		off += 4
	}
	return nil
}

// BuildQuery builds a minimal query for name (a presentation-format name, no
// trailing dot) of the given type, class IN, with RD set. It is used by the
// readiness self-check, never with caller-supplied names.
func BuildQuery(id int, name string, qtype int) ([]byte, error) {
	msg := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	if name != "" {
		start := 0
		for i := 0; i <= len(name); i++ {
			if i == len(name) || name[i] == '.' {
				l := i - start
				if l == 0 || l > 63 {
					return nil, errors.New("bad label in query name")
				}
				msg = append(msg, byte(l))
				msg = append(msg, name[start:i]...)
				start = i + 1
			}
		}
	}
	msg = append(msg, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return msg, nil
}
