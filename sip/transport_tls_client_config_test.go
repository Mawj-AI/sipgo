package sip

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A peer named by IP whose certificate, from its own CA, covers a hostname:
// only a config chosen for that peer can verify it.
func TestTransportLayerTLSClientConfig(t *testing.T) {
	cert, pool := testSelfSignedCert(t, "peer.example")

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	require.NoError(t, err)
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			go func() {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
				_, _ = conn.Read(make([]byte, 1))
			}()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	handler := func(Message) {}

	dial := func(t *testing.T, f func(raddr Addr) *tls.Config) error {
		tp := NewTransportLayer(net.DefaultResolver, NewParser(), &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "peer.example"},
			WithTransportLayerTLSClientConfig(f))
		defer tp.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		raddr := Addr{IP: net.IPv4(127, 0, 0, 1), Port: port}
		_, err := tp.tls.CreateConnection(ctx, Addr{}, raddr, handler)

		return err
	}

	t.Run("chosen config", func(t *testing.T) {
		var dialed Addr
		err := dial(t, func(raddr Addr) *tls.Config {
			dialed = raddr

			return &tls.Config{RootCAs: pool, ServerName: "peer.example"}
		})

		require.NoError(t, err)
		require.Equal(t, port, dialed.Port)
		require.True(t, dialed.IP.Equal(net.IPv4(127, 0, 0, 1)))
	})

	t.Run("server name defaults to the address dialed", func(t *testing.T) {
		err := dial(t, func(Addr) *tls.Config { return &tls.Config{RootCAs: pool} })

		require.ErrorContains(t, err, "127.0.0.1")
	})

	// The test peer speaks no WebSocket, so the upgrade fails either way: only the handshake differs.
	t.Run("wss", func(t *testing.T) {
		dialWSS := func(f func(raddr Addr) *tls.Config) error {
			tp := NewTransportLayer(net.DefaultResolver, NewParser(), &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "peer.example"},
				WithTransportLayerTLSClientConfig(f))
			defer tp.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			_, err := tp.wss.CreateConnection(ctx, Addr{}, Addr{IP: net.IPv4(127, 0, 0, 1), Port: port}, handler)

			return err
		}

		err := dialWSS(func(Addr) *tls.Config { return &tls.Config{RootCAs: pool, ServerName: "peer.example"} })
		require.Error(t, err)
		require.NotContains(t, err.Error(), "certificate")

		err = dialWSS(func(Addr) *tls.Config { return nil })
		require.ErrorContains(t, err, "unknown authority")
	})

	t.Run("nil falls back to the layer's config", func(t *testing.T) {
		err := dial(t, func(Addr) *tls.Config { return nil })

		require.ErrorContains(t, err, "unknown authority")
	})
}

func testSelfSignedCert(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)

	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}
