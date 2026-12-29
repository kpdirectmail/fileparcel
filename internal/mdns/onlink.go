package mdns

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"

	"golang.org/x/net/bpf"
)

// The builtin responder's sockets are bound to every address, and pion
// answers whoever asks: a query sent by unicast from outside the local link
// got an answer too, one per question in the packet. A server reachable from
// the internet on UDP 5353 thus told everybody its private addresses and
// could be used to flood the forged sender of small queries with answers more
// than 25 times their size. RFC 6762 §11 (and §5.5) asks responders to ignore
// such packets silently; a socket filter does it, because pion needs the
// plain UDP socket.

// netOff is the offset of the network header in a classic BPF program
// (Linux's SKF_NET_OFF): a UDP socket's filter sees the packet from its UDP
// header on.
const netOff = uint32(0xfff00000) // -0x100000

// linkPrefixes returns the subnets of ifaces.
func linkPrefixes(ifaces []net.Interface) []netip.Prefix {
	var out []netip.Prefix
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			if p = p.Masked(); !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// onLinkFilter assembles the filter of an IPv4 or IPv6 socket: it admits
// packets sent to a multicast address, which no router forwards, and those
// from a link-local address or one of prefixes.
func onLinkFilter(v6 bool, prefixes []netip.Prefix) ([]bpf.RawInstruction, error) {
	accept := bpf.RetConstant{Val: 1 << 18}
	src, dst, multicast, linkLocal := netOff+12, netOff+16, netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("169.254.0.0/16")
	if v6 {
		src, dst, multicast, linkLocal = netOff+8, netOff+24, netip.MustParsePrefix("ff00::/8"), netip.MustParsePrefix("fe80::/10")
	}
	var prog []bpf.Instruction
	// match admits the packet when the address at off is in p.
	match := func(off uint32, p netip.Prefix) {
		b := p.Addr().AsSlice()
		var words []bpf.Instruction
		for i := 0; i < p.Bits(); i += 32 {
			mask := ^uint32(0)
			if n := p.Bits() - i; n < 32 {
				mask <<= 32 - n
			}
			words = append(words,
				bpf.LoadAbsolute{Off: off + uint32(i/8), Size: 4},
				bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: mask},
				bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: binary.BigEndian.Uint32(b[i/8:]) & mask})
		}
		for i := range words {
			if j, ok := words[i].(bpf.JumpIf); ok {
				j.SkipTrue = uint8(len(words) - i) // past accept
				words[i] = j
			}
		}
		prog = append(append(prog, words...), accept)
	}
	match(dst, multicast)
	match(src, linkLocal)
	for _, p := range prefixes {
		if p.Addr().Is6() == v6 {
			match(src, p)
		}
	}
	return bpf.Assemble(append(prog, bpf.RetConstant{Val: 0}))
}
