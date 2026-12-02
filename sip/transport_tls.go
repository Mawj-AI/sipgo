package sip

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
)

var ()

// TLS transport implementation
type TransportTLS struct {
	*TransportTCP

	// rootPool *x509.CertPool
	tlsClient func(conn net.Conn, raddr Addr, hostname string) *tls.Conn

	// clientConfig is set by WithTransportLayerTLSClientConfig
	clientConfig func(raddr Addr) *tls.Config
}

func (t *TransportTLS) init(par *Parser, dialTLSConf *tls.Config) {
	t.TransportTCP.init(par)
	t.transport = "TLS"
	// p.rootPool = roots
	t.tlsClient = func(conn net.Conn, raddr Addr, hostname string) *tls.Conn {
		return tls.Client(conn, tlsDialConfig(dialTLSConf, t.clientConfig, raddr, hostname))
	}
}

// tlsDialConfig returns config for dialing raddr: one that choose returns for it, otherwise conf.
// Hostname is used as ServerName if config has none.
func tlsDialConfig(conf *tls.Config, choose func(raddr Addr) *tls.Config, raddr Addr, hostname string) *tls.Config {
	if choose != nil {
		if c := choose(raddr); c != nil {
			conf = c
		}
	}

	if conf.ServerName == "" {
		conf = conf.Clone()
		conf.ServerName = hostname
	}
	return conf
}

func (t *TransportTLS) String() string {
	return "Transport<TLS>"
}

// CreateConnection creates TLS connection for TCP transport
func (t *TransportTLS) CreateConnection(ctx context.Context, laddr Addr, raddr Addr, handler MessageHandler) (Connection, error) {
	isNew := false
	conn, err := t.pool.addSingleflight(raddr, laddr, t.connectionReuse, false, func() (Connection, error) {
		hostname := raddr.Hostname
		if hostname == "" {
			hostname = raddr.IP.String()
		}

		var tladdr *net.TCPAddr = nil
		if laddr.IP != nil {
			tladdr = &net.TCPAddr{
				IP:   laddr.IP,
				Port: laddr.Port,
			}
		}

		traddr := &net.TCPAddr{
			IP:   raddr.IP,
			Port: raddr.Port,
		}

		netDialer := t.DialerCreate(tladdr)

		addr := traddr.String()
		t.log.Debug("Dialing new connection", "raddr", addr)
		// No resolving should happen here
		conn, err := netDialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("dial TCP error: %w", err)
		}

		tlsConn := t.tlsClient(conn, raddr, hostname)

		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS handshake error: %w", err)
		}

		t.log.Debug("New connection", "raddr", raddr)
		c := t.newConnection(tlsConn, 2+TransportIdleConnection)
		isNew = true
		return c, nil
	})
	if err != nil {
		return nil, err
	}
	c := conn.(*TCPConnection)
	if isNew {
		go t.readConnection(c, c.LocalAddr().String(), c.RemoteAddr().String(), handler)
	}
	return c, nil
}
