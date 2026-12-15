package whynet_test

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/whypuss/whynet"
	"github.com/whypuss/whynet/pkg/proto"
)

func TestEmbeddableDialerAndServerSDK(t *testing.T) {
	// 1. Target HTTP server + UDP echo server
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("WHYNET_SDK_HTTP_OK"))
		}),
	}
	go func() { _ = httpSrv.Serve(httpLn) }()

	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, rerr := udpEcho.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(buf[:n], addr)
		}
	}()

	// 2. Embeddable WhyNet v2.1 server (Zero-SNI WhyTLS + WhyUDP)
	srv, err := whynet.NewServer(&proto.ServerConfig{
		Listen: "127.0.0.1:0",
		Token:  "sdk-embed-secret-token",
		Mode:   whynet.ModeHybrid,
	}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 3. Build URI -> NewDialerFromURI + custom socket hook counter (simulating VpnService.protect)
	uri := whynet.BuildURI(proto.ClientConfig{
		Server:    srv.Addr(),
		Token:     "sdk-embed-secret-token",
		Mode:      whynet.ModeHybrid,
		Insecure:  true,
		PinSHA256: srv.PinSHA256(),
	}, "sdk-node")

	d, err := whynet.NewDialerFromURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	var tcpHookCalls atomic.Int32
	d.SetSocketHooks(func(ctx context.Context, network, addr string) (net.Conn, error) {
		tcpHookCalls.Add(1)
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
	}, nil)

	// 4. Plug Dialer directly into standard Go http.Transport!
	hc := &http.Client{
		Transport: &http.Transport{
			DialContext: d.DialContext,
		},
		Timeout: 6 * time.Second,
	}
	resp, err := hc.Get("http://" + httpLn.Addr().String() + "/")
	if err != nil {
		t.Fatalf("http.Client over whynet.Dialer failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "WHYNET_SDK_HTTP_OK" {
		t.Fatalf("unexpected HTTP body: %q", string(body))
	}

	// 5. Test ListenPacket (full-cone UDP net.PacketConn for sing-box / mihomo)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pc, err := d.ListenPacket(ctx)
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	wantUDP := []byte("WHYNET_SDK_PACKETCONN_OK")
	if _, err := pc.WriteTo(wantUDP, udpEcho.LocalAddr()); err != nil {
		t.Fatalf("PacketConn WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	rbuf := make([]byte, 256)
	n, _, err := pc.ReadFrom(rbuf)
	if err != nil || !bytes.Equal(rbuf[:n], wantUDP) {
		t.Fatalf("PacketConn ReadFrom mismatch: got=%q err=%v", string(rbuf[:n]), err)
	}

	// 6. Test Reset() (simulating Android/iOS Wi-Fi <-> 5G switch) -> transparent auto-reconnect!
	d.Reset()
	resp2, err := hc.Get("http://" + httpLn.Addr().String() + "/after-reset")
	if err != nil {
		t.Fatalf("HTTP after Reset() failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(body2) != "WHYNET_SDK_HTTP_OK" {
		t.Fatalf("unexpected HTTP body after Reset(): %q", string(body2))
	}
	if tcpHookCalls.Load() < 2 {
		t.Fatalf("expected custom DialTCP socket hook to run on initial connect + Reset(), got %d", tcpHookCalls.Load())
	}
}

func TestEmbeddableServerCustomStreamHandler(t *testing.T) {
	srv, err := whynet.NewServer(&proto.ServerConfig{
		Listen: "127.0.0.1:0",
		Token:  "inbound-core-token",
		Mode:   whynet.ModeTLS,
	}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	srv.SetTCPStreamHandler(func(_ context.Context, stream net.Conn, targetAddr string) {
		_, _ = stream.Write([]byte("ROUTED_BY_CORE:" + targetAddr))
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	d, err := whynet.NewDialer(whynet.DialerOptions{
		Server:    srv.Addr(),
		Token:     "inbound-core-token",
		Mode:      whynet.ModeTLS,
		Insecure:  true,
		PinSHA256: srv.PinSHA256(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "internal.core.target:8443")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(got) != "ROUTED_BY_CORE:internal.core.target:8443" {
		t.Fatalf("unexpected custom inbound handler output: got=%q err=%v", string(got), err)
	}
}

func TestEmbeddableDialerModeBondAndVisionTLS(t *testing.T) {
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("WHYNET_V34_OK"))
		}),
	}
	go func() { _ = httpSrv.Serve(httpLn) }()

	srv, err := whynet.NewServer(&proto.ServerConfig{
		Listen: "127.0.0.1:0",
		Token:  "sdk-v34-bond-vision-token",
		Mode:   whynet.ModeHybrid,
	}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	for _, mode := range []whynet.Mode{whynet.ModeTLS, whynet.ModeBond} {
		t.Run(string(mode), func(t *testing.T) {
			d, err := whynet.NewDialer(whynet.DialerOptions{
				Server:    srv.Addr(),
				Token:     "sdk-v34-bond-vision-token",
				Mode:      mode,
				Insecure:  true,
				PinSHA256: srv.PinSHA256(),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()

			hc := &http.Client{
				Transport: &http.Transport{DialContext: d.DialContext},
				Timeout:   6 * time.Second,
			}
			for i := 0; i < 4; i++ {
				resp, err := hc.Get("http://" + httpLn.Addr().String() + "/")
				if err != nil {
					t.Fatalf("mode=%s request #%d failed: %v", mode, i, err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if string(body) != "WHYNET_V34_OK" {
					t.Fatalf("mode=%s unexpected body %q", mode, string(body))
				}
			}
		})
	}
}
