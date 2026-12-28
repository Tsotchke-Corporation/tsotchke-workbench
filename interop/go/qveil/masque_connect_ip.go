package qveil

import (
	"encoding/binary"
	"errors"
	"net"
)

// Phase 3: Standards-Compliant RFC 9484 (Proxying IP in HTTP / MASQUE CONNECT-IP)
// + RFC 9297 (HTTP Datagrams & Capsules) + RFC 9000 QUIC Varint Codec.
//
// Enables Q-Veil's :443/udp HTTP/3 transport to carry L3 IPv4/IPv6 packets and
// IP/Route configuration capsules using the exact IETF MASQUE wire format used by
// Cloudflare WARP and modern HTTP/3 VPN relays.

const (
	MasqueCapsuleDatagram           uint64 = 0x00 // RFC 9297 DATAGRAM capsule (fallback over stream)
	MasqueCapsuleAddressAssign      uint64 = 0x01 // RFC 9484 §4.7.1 ADDRESS_ASSIGN
	MasqueCapsuleAddressRequest     uint64 = 0x02 // RFC 9484 §4.7.2 ADDRESS_REQUEST
	MasqueCapsuleRouteAdvertisement uint64 = 0x03 // RFC 9484 §4.7.3 ROUTE_ADVERTISEMENT

	MasqueIPDatagramContextID uint64 = 0x00 // RFC 9484 §5: Context ID 0 carries raw IPv4/IPv6 packets
)

// AppendQUICVarint encodes v in RFC 9000 §16 variable-length integer format.
func AppendQUICVarint(dst []byte, v uint64) []byte {
	switch {
	case v < (1 << 6):
		return append(dst, byte(v))
	case v < (1 << 14):
		return append(dst, byte(0x40|(v>>8)), byte(v))
	case v < (1 << 30):
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v)|0x8000_0000)
		return append(dst, b[:]...)
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], (v&0x3fff_ffff_ffff_ffff)|0xc000_0000_0000_0000)
		return append(dst, b[:]...)
	}
}

// ParseQUICVarint decodes an RFC 9000 §16 variable-length integer, returning (val, bytesRead, err).
func ParseQUICVarint(src []byte) (uint64, int, error) {
	if len(src) == 0 {
		return 0, 0, errors.New("truncated varint")
	}
	prefix := src[0] >> 6
	n := 1 << prefix
	if len(src) < n {
		return 0, 0, errors.New("truncated varint payload")
	}
	switch n {
	case 1:
		return uint64(src[0] & 0x3f), 1, nil
	case 2:
		return uint64(binary.BigEndian.Uint16(src[:2]) & 0x3fff), 2, nil
	case 4:
		return uint64(binary.BigEndian.Uint32(src[:4]) & 0x3fff_ffff), 4, nil
	default:
		return binary.BigEndian.Uint64(src[:8]) & 0x3fff_ffff_ffff_ffff, 8, nil
	}
}

// MasqueAssignedAddress represents one RFC 9484 §4.7.1 Assigned Address entry.
type MasqueAssignedAddress struct {
	RequestID uint64
	IP        net.IP // 4-byte IPv4 or 16-byte IPv6
	PrefixLen uint8
}

// EncodeMasqueAddressAssignCapsule encodes an RFC 9484 ADDRESS_ASSIGN capsule.
func EncodeMasqueAddressAssignCapsule(addrs []MasqueAssignedAddress) ([]byte, error) {
	var body []byte
	for _, a := range addrs {
		body = AppendQUICVarint(body, a.RequestID)
		if ip4 := a.IP.To4(); ip4 != nil {
			body = append(body, 4)
			body = append(body, ip4...)
			body = append(body, a.PrefixLen)
		} else if ip6 := a.IP.To16(); ip6 != nil {
			body = append(body, 6)
			body = append(body, ip6...)
			body = append(body, a.PrefixLen)
		} else {
			return nil, errors.New("invalid IP in ADDRESS_ASSIGN")
		}
	}
	var out []byte
	out = AppendQUICVarint(out, MasqueCapsuleAddressAssign)
	out = AppendQUICVarint(out, uint64(len(body)))
	out = append(out, body...)
	return out, nil
}

// DecodeMasqueCapsule parses one RFC 9297 capsule header `[type(varint) | len(varint) | value]`.
func DecodeMasqueCapsule(raw []byte) (capType uint64, value []byte, consumed int, err error) {
	ct, n1, err := ParseQUICVarint(raw)
	if err != nil {
		return 0, nil, 0, err
	}
	cl, n2, err := ParseQUICVarint(raw[n1:])
	if err != nil {
		return 0, nil, 0, err
	}
	start := n1 + n2
	if uint64(len(raw)-start) < cl {
		return 0, nil, 0, errors.New("truncated capsule value")
	}
	end := start + int(cl)
	return ct, raw[start:end], end, nil
}

// DecodeMasqueAddressAssignBody decodes the payload of an RFC 9484 ADDRESS_ASSIGN capsule.
func DecodeMasqueAddressAssignBody(body []byte) ([]MasqueAssignedAddress, error) {
	var out []MasqueAssignedAddress
	off := 0
	for off < len(body) {
		reqID, n, err := ParseQUICVarint(body[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if off >= len(body) {
			return nil, errors.New("truncated IP version")
		}
		ver := body[off]
		off++
		var ipLen int
		switch ver {
		case 4:
			ipLen = 4
		case 6:
			ipLen = 16
		default:
			return nil, errors.New("unsupported IP version in ADDRESS_ASSIGN")
		}
		if off+ipLen+1 > len(body) {
			return nil, errors.New("truncated IP address or prefix len")
		}
		ip := make(net.IP, ipLen)
		copy(ip, body[off:off+ipLen])
		off += ipLen
		prefixLen := body[off]
		off++
		out = append(out, MasqueAssignedAddress{
			RequestID: reqID,
			IP:        ip,
			PrefixLen: prefixLen,
		})
	}
	return out, nil
}

// EncodeMasqueIPDatagram wraps a raw IPv4/IPv6 packet with RFC 9484 §5 HTTP Datagram
// framing (`[QuarterStreamID(varint) | ContextID=0x00(varint) | IP packet]`).
func EncodeMasqueIPDatagram(quarterStreamID uint64, ipPkt []byte) []byte {
	out := make([]byte, 0, 16+len(ipPkt))
	out = AppendQUICVarint(out, quarterStreamID)
	out = AppendQUICVarint(out, MasqueIPDatagramContextID)
	out = append(out, ipPkt...)
	return out
}

// DecodeMasqueIPDatagram unwraps an RFC 9484 §5 HTTP Datagram, returning (quarterStreamID, ipPkt).
func DecodeMasqueIPDatagram(raw []byte) (uint64, []byte, error) {
	qsid, n1, err := ParseQUICVarint(raw)
	if err != nil {
		return 0, nil, err
	}
	ctxID, n2, err := ParseQUICVarint(raw[n1:])
	if err != nil {
		return 0, nil, err
	}
	if ctxID != MasqueIPDatagramContextID {
		return 0, nil, errors.New("unexpected MASQUE datagram context ID")
	}
	return qsid, raw[n1+n2:], nil
}
