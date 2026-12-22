package sip

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestTransportLayerParseErrorHandler(t *testing.T) {
	type parseError struct {
		network, raddr string
		err            error
	}

	// Content-Length promises more than datagram has, and on stream there is no SIP version.
	truncated := []byte("INVITE sip:bob@127.0.0.1 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK.1\r\n" +
		"Content-Length: 643\r\n\r\nv=0\r\n")
	garbage := []byte("not a sip message at all\r\n\r\n")

	logs := &syncBuffer{}
	calls := make(chan parseError, 4)
	tp := NewTransportLayer(net.DefaultResolver, NewParser(), nil,
		WithTransportLayerLogger(slog.New(slog.NewTextHandler(logs, nil))),
		WithTransportLayerParseErrorHandler(func(network, raddr string, err error) {
			calls <- parseError{network, raddr, err}
		}),
	)
	defer tp.Close()
	tp.OnMessage(func(msg Message) { t.Errorf("handler called with %s", msg) })

	expect := func(t *testing.T, network string, raddr string) {
		select {
		case got := <-calls:
			assert.Equal(t, network, got.network)
			assert.Equal(t, raddr, got.raddr)
			assert.Error(t, got.err)
		case <-time.After(2 * time.Second):
			t.Fatal("parse error not reported")
		}

		assert.Contains(t, logs.String(), "raddr="+raddr)
		assert.NotContains(t, logs.String(), "level=ERROR")
	}

	t.Run("UDP", func(t *testing.T) {
		server, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		defer server.Close()
		go func() { _ = tp.ServeUDP(server) }()

		client, err := net.Dial("udp", server.LocalAddr().String())
		require.NoError(t, err)
		defer client.Close()

		_, err = client.Write(truncated)
		require.NoError(t, err)
		expect(t, "UDP", client.LocalAddr().String())
	})

	t.Run("TCP", func(t *testing.T) {
		server, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer server.Close()
		go func() { _ = tp.ServeTCP(server) }()

		client, err := net.Dial("tcp", server.Addr().String())
		require.NoError(t, err)
		defer client.Close()

		_, err = client.Write(garbage)
		require.NoError(t, err)
		expect(t, "TCP", client.LocalAddr().String())

		// It also closes connection, as before.
		require.NoError(t, client.SetReadDeadline(time.Now().Add(2*time.Second)))
		_, err = client.Read(make([]byte, 1))
		assert.ErrorIs(t, err, io.EOF)
	})
}
