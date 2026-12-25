package proto

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

func TestStealthSaltNoStaticPrefix(t *testing.T) {
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	s := newStealthPacketConnCore(raw, "test-token-salt-entropy", false)

	seen := make(map[[8]byte]struct{}, 512)
	prefix4 := make(map[[4]byte]struct{}, 512)
	hdrBytes := make(map[byte]struct{}, 64)
	for i := 0; i < 512; i++ {
		salt := s.nextSalt()
		if _, dup := seen[salt]; dup {
			t.Fatalf("duplicate salt at i=%d", i)
		}
		seen[salt] = struct{}{}
		var p4 [4]byte
		copy(p4[:], salt[0:4])
		prefix4[p4] = struct{}{}
		hdrBytes[byte(0x40|(salt[0]&0x3F))] = struct{}{}
	}
	// Previously prefix4 had size 1 (constant 4-byte prefix) and hdrBytes had size 1!
	if len(prefix4) < 500 {
		t.Fatalf("expected unique 4-byte prefixes across 512 packets, got %d", len(prefix4))
	}
	if len(hdrBytes) < 40 {
		t.Fatalf("expected well-distributed hdrByte values, got %d distinct values", len(hdrBytes))
	}
}

type writeCountConn struct {
	net.Conn
	writes atomic.Int32
}

func (w *writeCountConn) Write(p []byte) (int, error) {
	w.writes.Add(1)
	return w.Conn.Write(p)
}

func TestVisionRecordSplittingRoundTrip(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wc := &writeCountConn{Conn: c1}
	cli := NewClientVisionConn(wc, nil, "example.com:443", nil)
	prof := DefaultWhyTLSPadProfile()
	prof.SplitFirst = true
	prof.ChaffProb = 100
	cli.SetPadProfile(prof)

	// Simulate an inner TLS ClientHello (~517B) followed by bulk data across the raw splice boundary.
	clientHello := bytes.Repeat([]byte("H"), 517)
	bulk := bytes.Repeat([]byte("D"), 32*1024)

	var wg sync.WaitGroup
	wg.Add(1)
	var readErr error
	var gotHello, gotBulk []byte
	go func() {
		defer wg.Done()
		// Server first reads TypeVisionOpenTCP frame header.
		f, err := ReadFrame(c2)
		if err != nil {
			readErr = err
			return
		}
		if f.Type != TypeVisionOpenTCP {
			readErr = io.ErrUnexpectedEOF
			return
		}
		srv := NewServerVisionConn(c2, c2)
		gotHello = make([]byte, len(clientHello))
		if _, err := io.ReadFull(srv, gotHello); err != nil {
			readErr = err
			return
		}
		gotBulk = make([]byte, len(bulk))
		if _, err := io.ReadFull(srv, gotBulk); err != nil {
			readErr = err
			return
		}
	}()

	if _, err := cli.Write(clientHello); err != nil {
		t.Fatalf("client write clientHello: %v", err)
	}
	// Splitting 517B + chaff must produce >= 3 separate underlying TLS writes!
	if got := wc.writes.Load(); got < 3 {
		t.Fatalf("expected SplitFirst+Chaff to emit >=3 separate writes for 517B ClientHello, got %d", got)
	}
	for i := 0; i < 8; i++ {
		if _, err := cli.Write(bulk[i*4096 : (i+1)*4096]); err != nil {
			t.Fatalf("client write bulk chunk %d: %v", i, err)
		}
	}
	wg.Wait()
	if readErr != nil {
		t.Fatalf("server read error: %v", readErr)
	}
	if !bytes.Equal(gotHello, clientHello) {
		t.Fatalf("clientHello mismatch after split+chaff")
	}
	if !bytes.Equal(gotBulk, bulk) {
		t.Fatalf("bulk payload mismatch across raw splice transition")
	}
}
