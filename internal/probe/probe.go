package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"
)

type Result struct {
	IP      netip.Addr
	Alive   bool
	RTT     time.Duration
	Timeout bool
}

type Prober interface {
	Probe(context.Context, netip.Addr) (Result, error)
	Close() error
}

type ICMPv4 struct {
	id  uint16
	seq atomic.Uint32
}

func NewICMPv4() (*ICMPv4, error) {
	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, fmt.Errorf("open raw icmp socket: %w", permissionHint(err))
	}
	_ = conn.Close()
	return &ICMPv4{
		id: uint16(os.Getpid() ^ rand.New(rand.NewSource(time.Now().UnixNano())).Intn(1<<16)),
	}, nil
}

func (p *ICMPv4) Probe(ctx context.Context, ip netip.Addr) (Result, error) {
	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return Result{}, fmt.Errorf("open raw icmp socket: %w", permissionHint(err))
	}
	defer conn.Close()

	seq := uint16(p.seq.Add(1))
	msg := buildEchoRequest(p.id, seq)
	dst := &net.IPAddr{IP: ip.AsSlice()}
	start := time.Now()

	deadline, ok := ctx.Deadline()
	if ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return Result{}, fmt.Errorf("set deadline: %w", err)
		}
	} else {
		if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
			return Result{}, fmt.Errorf("set default deadline: %w", err)
		}
	}

	if _, err := conn.WriteTo(msg, dst); err != nil {
		return Result{}, fmt.Errorf("send icmp echo: %w", err)
	}

	buf := make([]byte, 1500)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return Result{IP: ip, Timeout: true}, nil
			}
			return Result{}, fmt.Errorf("read icmp reply: %w", err)
		}
		reply, ok := parseEchoReply(buf[:n], addr, p.id, seq)
		if !ok {
			continue
		}
		return Result{
			IP:    reply,
			Alive: true,
			RTT:   time.Since(start),
		}, nil
	}
}

func (p *ICMPv4) Close() error {
	return nil
}

func buildEchoRequest(id, seq uint16) []byte {
	payload := []byte("phpipam-scan-agent")
	msg := make([]byte, 8+len(payload))
	msg[0] = 8
	msg[1] = 0
	binary.BigEndian.PutUint16(msg[4:6], id)
	binary.BigEndian.PutUint16(msg[6:8], seq)
	copy(msg[8:], payload)
	cs := checksum(msg)
	binary.BigEndian.PutUint16(msg[2:4], cs)
	return msg
}

func parseEchoReply(packet []byte, addr net.Addr, wantID, wantSeq uint16) (netip.Addr, bool) {
	icmp := packet
	if len(packet) >= 20 {
		ihl := int(packet[0]&0x0f) * 4
		if ihl >= 20 && len(packet) >= ihl+8 {
			icmp = packet[ihl:]
		}
	}
	if len(icmp) < 8 {
		return netip.Addr{}, false
	}
	if icmp[0] != 0 {
		return netip.Addr{}, false
	}
	id := binary.BigEndian.Uint16(icmp[4:6])
	seq := binary.BigEndian.Uint16(icmp[6:8])
	if id != wantID || seq != wantSeq {
		return netip.Addr{}, false
	}
	switch v := addr.(type) {
	case *net.IPAddr:
		src, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Addr{}, false
		}
		return src, true
	case *net.UDPAddr:
		src, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Addr{}, false
		}
		return src, true
	default:
		return netip.Addr{}, false
	}
}

func checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

func permissionHint(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%w; raw ICMP requires elevated privileges or a system policy that allows raw sockets", err)
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Err != nil {
		return fmt.Errorf("%w; raw ICMP requires elevated privileges or a system policy that allows raw sockets", err)
	}
	return err
}
