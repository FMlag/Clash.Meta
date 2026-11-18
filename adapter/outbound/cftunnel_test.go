package outbound

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

type staticDialer struct {
	targetAddr string
}

func (d staticDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var nd net.Dialer
	return nd.DialContext(ctx, network, d.targetAddr)
}

func (d staticDialer) ListenPacket(_ context.Context, _, _ string, _ netip.AddrPort) (net.PacketConn, error) {
	return nil, C.ErrNotSupport
}

func startMockCFTunnelEdge(t *testing.T, handler func(req *http.Request, conn net.Conn)) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ssh-test.example.com"},
		DNSNames:     []string{"ssh-test.example.com", "ssh-dyn.example.com", "cp.cloudflare.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	tlsListener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("CF-Access-Client-Id") != "test-id" ||
				r.Header.Get("CF-Access-Client-Secret") != "test-secret" {
				w.Header().Set("Location", "https://team.cloudflareaccess.com/login")
				w.WriteHeader(http.StatusFound)
				return
			}
			wsConn, _, _, err := ws.UpgradeHTTP(r, w)
			if err != nil {
				return
			}
			defer wsConn.Close()
			handler(r, wsConn)
		}),
	}
	go func() {
		_ = srv.Serve(tlsListener)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
	})
	return tlsListener.Addr().String()
}

func TestCFTunnelStaticAndDynamicHostStreaming(t *testing.T) {
	var seenHost, seenToken, seenDest string
	edgeAddr := startMockCFTunnelEdge(t, func(r *http.Request, wsConn net.Conn) {
		seenHost = r.Host
		seenToken = r.Header.Get("Cf-Access-Token")
		seenDest = r.Header.Get("Cf-Access-Jump-Destination")
		if err := wsutil.WriteServerBinary(wsConn, []byte("SSH-2.0-OpenSSH_9.6\r\n")); err != nil {
			return
		}
		payload, op, err := wsutil.ReadClientData(wsConn)
		if err != nil || op != ws.OpBinary {
			return
		}
		_ = wsutil.WriteServerBinary(wsConn, append([]byte("ECHO:"), payload...))
	})

	proxy, err := NewCFTunnel(CFTunnelOption{
		BasicOption: BasicOption{
			DialerForAPI: staticDialer{targetAddr: edgeAddr},
		},
		Name:           "cf-dyn",
		ClientID:       "test-id",
		ClientSecret:   "test-secret",
		AccessToken:    "jwt-token-value",
		Destination:    "127.0.0.1:2222",
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatalf("NewCFTunnel: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := proxy.DialContext(ctx, &C.Metadata{Host: "ssh-dyn.example.com", DstPort: 22})
	if err != nil {
		t.Fatalf("DialContext dynamic host: %v", err)
	}
	defer conn.Close()

	banner := make([]byte, 64)
	n, err := conn.Read(banner)
	if err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if got := string(banner[:n]); got != "SSH-2.0-OpenSSH_9.6\r\n" {
		t.Fatalf("banner = %q, want SSH banner", got)
	}
	if _, err := conn.Write([]byte("SSH-2.0-Termius\r\n")); err != nil {
		t.Fatalf("write client hello: %v", err)
	}
	reply := make([]byte, 64)
	n, err = io.ReadAtLeast(conn, reply, len("ECHO:SSH-2.0-Termius\r\n"))
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(reply[:n], []byte("ECHO:SSH-2.0-Termius\r\n")) {
		t.Fatalf("reply = %q", string(reply[:n]))
	}
	if seenHost != "ssh-dyn.example.com" || seenToken != "jwt-token-value" || seenDest != "127.0.0.1:2222" {
		t.Fatalf("headers mismatch: host=%q token=%q dest=%q", seenHost, seenToken, seenDest)
	}

	staticProxy, err := NewCFTunnel(CFTunnelOption{
		BasicOption: BasicOption{
			DialerForAPI: staticDialer{targetAddr: edgeAddr},
		},
		Name:           "cf-static",
		Server:         "https://ssh-test.example.com/",
		ClientID:       "test-id",
		ClientSecret:   "test-secret",
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatalf("NewCFTunnel static: %v", err)
	}
	delay, err := staticProxy.URLTest(ctx, "https://www.gstatic.com/generate_204", utils.IntRanges[uint16]{})
	if err != nil || delay == 0 {
		t.Fatalf("URLTest static = (%d, %v), want >0 delay", delay, err)
	}

	badAuthProxy, err := NewCFTunnel(CFTunnelOption{
		BasicOption: BasicOption{
			DialerForAPI: staticDialer{targetAddr: edgeAddr},
		},
		Name:           "cf-bad",
		Server:         "ssh-test.example.com",
		ClientID:       "wrong",
		ClientSecret:   "wrong",
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatalf("NewCFTunnel badAuth: %v", err)
	}
	if _, err := badAuthProxy.DialContext(ctx, &C.Metadata{Host: "ssh-test.example.com", DstPort: 22}); err == nil {
		t.Fatal("expected Access 302 redirect to fail handshake")
	}
}
