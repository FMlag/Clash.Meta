package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
	tlsC "github.com/metacubex/mihomo/component/tls"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/vmess"

	"github.com/metacubex/http"
	"github.com/metacubex/tls"
)

const (
	defaultCFTunnelPort      = 443
	defaultCFTunnelProbeHost = "cp.cloudflare.com"
	defaultCFTunnelUserAgent = "cloudflared/2026.10.3"
)

type CFTunnel struct {
	*Base
	option    *CFTunnelOption
	server    string
	port      int
	echConfig *ech.Config
}

type CFTunnelOption struct {
	BasicOption
	Name              string            `proxy:"name"`
	Server            string            `proxy:"server,omitempty"`
	Port              int               `proxy:"port,omitempty"`
	Path              string            `proxy:"path,omitempty"`
	ClientID          string            `proxy:"client-id,omitempty"`
	ClientSecret      string            `proxy:"client-secret,omitempty"`
	AccessToken       string            `proxy:"access-token,omitempty"`
	Destination       string            `proxy:"destination,omitempty"`
	Headers           map[string]string `proxy:"headers,omitempty"`
	SNI               string            `proxy:"sni,omitempty"`
	ALPN              []string          `proxy:"alpn,omitempty"`
	ECHOpts           ECHOptions        `proxy:"ech-opts,omitempty"`
	ClientFingerprint string            `proxy:"client-fingerprint,omitempty"`
	SkipCertVerify    bool              `proxy:"skip-cert-verify,omitempty"`
	NameCertVerify    string            `proxy:"name-cert-verify,omitempty"`
	Fingerprint       string            `proxy:"fingerprint,omitempty"`
	UDP               bool              `proxy:"udp,omitempty"`
}

func normalizeCFTunnelHost(raw string) string {
	host := strings.TrimSpace(raw)
	for _, prefix := range []string{"wss://", "https://", "ws://", "http://"} {
		if len(host) >= len(prefix) && strings.EqualFold(host[:len(prefix)], prefix) {
			host = host[len(prefix):]
			break
		}
	}
	host = strings.TrimRight(host, "/")
	if parsedHost, _, err := net.SplitHostPort(host); err == nil && parsedHost != "" {
		return parsedHost
	}
	return host
}

func (c *CFTunnel) targetHost(metadata *C.Metadata) (string, error) {
	if c.server != "" {
		return c.server, nil
	}
	if metadata != nil {
		if metadata.Host != "" {
			return metadata.Host, nil
		}
		if metadata.DstIP.IsValid() {
			return metadata.DstIP.String(), nil
		}
	}
	return "", errors.New("cftunnel requires server or destination domain")
}

func (c *CFTunnel) buildHeaders(host string) http.Header {
	headers := http.Header{}
	for k, v := range c.option.Headers {
		headers.Set(k, v)
	}
	if c.option.ClientID != "" {
		headers.Set("CF-Access-Client-Id", c.option.ClientID)
	}
	if c.option.ClientSecret != "" {
		headers.Set("CF-Access-Client-Secret", c.option.ClientSecret)
	}
	if c.option.AccessToken != "" {
		headers.Set("Cf-Access-Token", c.option.AccessToken)
	}
	if c.option.Destination != "" {
		headers.Set("Cf-Access-Jump-Destination", c.option.Destination)
	}
	if headers.Get("User-Agent") == "" {
		headers.Set("User-Agent", defaultCFTunnelUserAgent)
	}
	if headers.Get("Host") == "" {
		headers.Set("Host", host)
	}
	return headers
}

func (c *CFTunnel) tlsConfigFor(host string, headers http.Header) (*tls.Config, error) {
	sni := c.option.SNI
	if sni == "" {
		if headerHost := headers.Get("Host"); headerHost != "" {
			sni = headerHost
		} else {
			sni = host
		}
	}
	alpn := c.option.ALPN
	if len(alpn) == 0 {
		// RFC 6455 WebSocket upgrade requires HTTP/1.1 negotiation at the edge.
		alpn = []string{"http/1.1"}
	}
	return ca.GetTLSConfig(ca.Option{
		TLSConfig: &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: c.option.SkipCertVerify,
			NextProtos:         alpn,
		},
		Fingerprint:    c.option.Fingerprint,
		NameCertVerify: c.option.NameCertVerify,
	})
}

func (c *CFTunnel) dialTunnel(ctx context.Context, host string) (_ net.Conn, err error) {
	portStr := strconv.Itoa(c.port)
	dialAddr := net.JoinHostPort(host, portStr)
	conn, err := c.dialer.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", dialAddr, err)
	}
	defer func() {
		safeConnClose(conn, err)
	}()

	headers := c.buildHeaders(host)
	tlsConfig, err := c.tlsConfigFor(host, headers)
	if err != nil {
		return nil, err
	}

	path := c.option.Path
	if path == "" {
		path = "/"
	}
	wsConfig := &vmess.WebsocketConfig{
		Host:              host,
		Port:              portStr,
		Path:              path,
		Headers:           headers,
		TLS:               true,
		TLSConfig:         tlsConfig,
		ECHConfig:         c.echConfig,
		ClientFingerprint: c.option.ClientFingerprint,
	}
	return vmess.StreamWebsocketConn(ctx, conn, wsConfig)
}

func (c *CFTunnel) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	host, err := c.targetHost(metadata)
	if err != nil {
		return nil, err
	}
	wsConn, err := c.dialTunnel(ctx, host)
	if err != nil {
		return nil, err
	}
	return NewConn(wsConn, c), nil
}

func (c *CFTunnel) URLTest(ctx context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	start := time.Now()
	if c.server != "" {
		conn, err := c.dialTunnel(ctx, c.server)
		if err != nil {
			return 0, err
		}
		_ = conn.Close()
	} else {
		probeAddr := net.JoinHostPort(defaultCFTunnelProbeHost, strconv.Itoa(c.port))
		conn, err := c.dialer.DialContext(ctx, "tcp", probeAddr)
		if err != nil {
			return 0, err
		}
		defer func() {
			_ = conn.Close()
		}()
		headers := http.Header{}
		tlsConfig, err := c.tlsConfigFor(defaultCFTunnelProbeHost, headers)
		if err != nil {
			return 0, err
		}
		if clientFingerprint, ok := tlsC.GetFingerprint(c.option.ClientFingerprint); ok {
			uConfig := tlsC.UConfig(tlsConfig)
			if err = c.echConfig.ClientHandleUTLS(ctx, uConfig); err != nil {
				return 0, err
			}
			uConn := tlsC.UClient(conn, uConfig, clientFingerprint)
			if err = uConn.HandshakeContext(ctx); err != nil {
				return 0, err
			}
			_ = uConn.Close()
		} else {
			if err = c.echConfig.ClientHandle(ctx, tlsConfig); err != nil {
				return 0, err
			}
			tlsConn := tls.Client(conn, tlsConfig)
			if err = tlsConn.HandshakeContext(ctx); err != nil {
				return 0, err
			}
			_ = tlsConn.Close()
		}
	}
	delay := uint16(time.Since(start) / time.Millisecond)
	if delay == 0 {
		delay = 1
	}
	return delay, nil
}

func (c *CFTunnel) ProxyInfo() C.ProxyInfo {
	info := c.Base.ProxyInfo()
	info.DialerProxy = c.option.DialerProxy
	return info
}

func NewCFTunnel(option CFTunnelOption) (*CFTunnel, error) {
	port := option.Port
	if port == 0 {
		port = defaultCFTunnelPort
	}
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("cftunnel %s invalid port: %d", option.Name, option.Port)
	}
	if option.ClientFingerprint != "" {
		if _, exists := tlsC.GetFingerprint(option.ClientFingerprint); !exists {
			return nil, fmt.Errorf("cftunnel %s unknown client-fingerprint: %s", option.Name, option.ClientFingerprint)
		}
	}
	echConfig, err := option.ECHOpts.Parse()
	if err != nil {
		return nil, fmt.Errorf("cftunnel %s invalid ech-opts: %w", option.Name, err)
	}
	server := normalizeCFTunnelHost(option.Server)
	addrHost := server
	if addrHost == "" {
		addrHost = "*"
	}
	outbound := &CFTunnel{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         net.JoinHostPort(addrHost, strconv.Itoa(port)),
			Type:         C.CFTunnel,
			ProviderName: option.ProviderName,
			UDP:          false,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option:    &option,
		server:    server,
		port:      port,
		echConfig: echConfig,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	return outbound, nil
}
