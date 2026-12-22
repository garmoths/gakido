package main

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bogdanfinn/fhttp/http2"
	"github.com/bogdanfinn/fhttp/http2/hpack"
)

// newOneShotServer answers the first stream of every HTTP/2 connection and
// refuses the others with GOAWAY, like servers that do not keep connections.
func newOneShotServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	certs := httptest.NewUnstartedServer(http.NotFoundHandler())
	certs.StartTLS()
	cert := certs.TLS.Certificates[0]
	certs.Close()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var conns atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go serveOneStream(conn)
		}
	}()
	return "https://" + ln.Addr().String(), &conns
}

func serveOneStream(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		return
	}
	fr := http2.NewFramer(conn, conn)
	_ = fr.WriteSettings()
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		h, ok := f.(*http2.HeadersFrame)
		if !ok {
			continue
		}
		var block bytes.Buffer
		_ = hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
		_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: h.StreamID, BlockFragment: block.Bytes(), EndHeaders: true})
		_ = fr.WriteData(h.StreamID, true, []byte("ok"))
		_ = fr.WriteGoAway(h.StreamID, http2.ErrCodeNo, nil)
		// Drain, so closing does not reset the connection under the response.
		_, _ = io.Copy(io.Discard, conn)
		return
	}
}

func TestSessionSurvivesGoAway(t *testing.T) {
	url, conns := newOneShotServer(t)
	defer closeSession("goaway")
	spec := RequestSpec{URL: url, InsecureSkipVerify: true, SessionID: "goaway", TimeoutMs: 5000}

	for range 3 {
		if got := mustBody(t, do(t, spec)); got != "ok" {
			t.Fatalf("sequential: body %q", got)
		}
	}
	var wg sync.WaitGroup
	var failed atomic.Int32
	for range 12 {
		wg.Go(func() {
			if got := do(t, spec); got.Error != "" {
				failed.Add(1)
				t.Logf("concurrent: %s", strings.TrimSpace(got.Error))
			}
		})
	}
	wg.Wait()
	if failed.Load() > 0 {
		t.Fatalf("%d of 12 concurrent requests failed, %d connections", failed.Load(), conns.Load())
	}
}
