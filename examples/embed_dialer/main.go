package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/whypuss/whynet"
	"github.com/whypuss/whynet/pkg/proto"
)

func main() {
	// 1. Start a local target HTTP server to fetch through WhyNet.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		_ = http.Serve(targetLn, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("Hello from embedded WhyNet v3.4 (WhyTLS-Vision + WhyUDP WhyBBRv3)!"))
		}))
	}()

	// 2. Start an embedded WhyNet v3.4 server (Zero-SNI WhyTLS-Vision + WhyUDP WhyBBRv3).
	token, _ := proto.GenerateToken(16)
	srv, err := whynet.NewServer(&proto.ServerConfig{
		Listen: "127.0.0.1:0",
		Token:  token,
		Mode:   whynet.ModeHybrid,
	}, log.New(os.Stdout, "", log.LstdFlags))
	if err != nil {
		log.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	defer srv.Close()

	// 3. Generate a standard zero-SNI whynet:// share link and build an embeddable Dialer.
	uri := whynet.BuildURI(proto.ClientConfig{
		Server:    srv.Addr(),
		Token:     token,
		Mode:      whynet.ModeHybrid,
		Insecure:  true,
		PinSHA256: srv.PinSHA256(),
	}, "example-node")
	fmt.Println("Share URI:", uri)

	dialer, err := whynet.NewDialerFromURI(uri)
	if err != nil {
		log.Fatal(err)
	}
	defer dialer.Close()

	// 4. Use whynet.Dialer directly inside Go's standard http.Transport.
	hc := &http.Client{
		Transport: &http.Transport{DialContext: dialer.DialContext},
		Timeout:   5 * time.Second,
	}
	resp, err := hc.Get("http://" + targetLn.Addr().String() + "/")
	if err != nil {
		log.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	tlsSt, udpSt, _ := dialer.Stats()
	fmt.Printf("Response: %s\n", string(body))
	fmt.Printf("Telemetry: WhyTLS_Healthy=%v (Tx=%dB) | WhyUDP_Healthy=%v (Tx=%dB)\n",
		tlsSt.Healthy, tlsSt.BytesTx, udpSt.Healthy, udpSt.BytesTx)
}
