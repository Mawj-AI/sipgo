package sip

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	dnsTypeA   = 1
	dnsTypeSRV = 33
)

// testDNS answers A and SRV queries for any name and remembers types it was asked for.
type testDNS struct {
	conn  net.PacketConn
	delay time.Duration

	mu    sync.Mutex
	asked map[uint16]int
}

func newTestDNS(t *testing.T, delay time.Duration) *testDNS {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	d := &testDNS{conn: conn, delay: delay, asked: map[uint16]int{}}
	go d.serve()
	return d
}

func (d *testDNS) resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", d.conn.LocalAddr().String())
	}}
}

func (d *testDNS) count(qtype uint16) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.asked[qtype]
}

func (d *testDNS) serve() {
	buf := make([]byte, 1500)
	for {
		n, raddr, err := d.conn.ReadFrom(buf)
		if err != nil {
			return
		}

		// Question follows 12 bytes of header: labels up to empty one, type and class.
		end := 12
		for buf[end] != 0 {
			end += int(buf[end]) + 1
		}
		end += 5
		if end > n {
			continue
		}
		qtype := binary.BigEndian.Uint16(buf[end-4:])

		d.mu.Lock()
		d.asked[qtype]++
		d.mu.Unlock()

		var rdata []byte
		switch qtype {
		case dnsTypeA:
			rdata = []byte{192, 0, 2, 7}
		case dnsTypeSRV:
			// Priority 1, weight 1, port 5070, target sip.test.
			rdata = append([]byte{0, 1, 0, 1, 0x13, 0xce}, "\x03sip\x04test\x00"...)
		}

		res := append([]byte{}, buf[:end]...)
		copy(res[2:12], []byte{0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0})
		if rdata != nil {
			res[7] = 1
			res = append(res, 0xc0, 12, 0, byte(qtype), 0, 1, 0, 0, 0, 60, 0, byte(len(rdata)))
			res = append(res, rdata...)
		}

		time.Sleep(d.delay)
		_, _ = d.conn.WriteTo(res, raddr)
	}
}

func TestTransportLayerDNSLookupIPv4Only(t *testing.T) {
	const dnsTypeAAAA = 28

	for _, ipv4Only := range []bool{false, true} {
		for _, srv := range []bool{false, true} {
			dns := newTestDNS(t, 0)
			tp := NewTransportLayer(dns.resolver(), NewParser(), nil,
				WithTransportLayerDNSLookupIPv4Only(ipv4Only), WithTransportLayerDNSLookupSRV(srv))

			var addr Addr
			require.NoError(t, tp.resolveAddr(context.Background(), "udp", "sip.example.", "sip", &addr))
			assert.Equal(t, "192.0.2.7", addr.IP.String())
			assert.NotZero(t, dns.count(dnsTypeA))
			assert.Equal(t, ipv4Only, dns.count(dnsTypeAAAA) == 0, "ipv4Only=%v srv=%v", ipv4Only, srv)
			if srv {
				assert.Equal(t, 5070, addr.Port)
			}
		}
	}
}

func TestTransportLayerSlowDNSNamesHost(t *testing.T) {
	var logs strings.Builder
	dns := newTestDNS(t, 60*time.Millisecond)
	tp := NewTransportLayer(dns.resolver(), NewParser(), nil,
		WithTransportLayerLogger(slog.New(slog.NewTextHandler(&logs, nil))), WithTransportLayerDNSLookupIPv4Only(true))

	var addr Addr
	require.NoError(t, tp.resolveAddr(context.Background(), "udp", "sip.example.", "sip", &addr))
	assert.Contains(t, logs.String(), "DNS resolution is slow")
	assert.Contains(t, logs.String(), "host=sip.example.")
}
