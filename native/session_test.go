package main

import (
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// newServer starts a local HTTPS server with HTTP/2 and returns it with the
// path of a PEM file holding its certificate.
func newServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, writePEM(t, "ca.pem", "CERTIFICATE", srv.Certificate().Raw)
}

func writePEM(t *testing.T, name, kind string, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func do(t *testing.T, spec RequestSpec) ResponseSpec {
	t.Helper()
	if spec.Method == "" {
		spec.Method = "GET"
	}
	if spec.Profile == "" {
		spec.Profile = "chrome_133"
	}
	in, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var out ResponseSpec
	if err := json.Unmarshal([]byte(handleRequest(string(in))), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func mustBody(t *testing.T, r ResponseSpec) string {
	t.Helper()
	if r.Error != "" {
		t.Fatalf("request failed: %s", r.Error)
	}
	b, err := base64.StdEncoding.DecodeString(r.BodyB64)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func remoteAddr(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.RemoteAddr) }

func TestSessionReusesConnection(t *testing.T) {
	srv, _ := newServer(t, remoteAddr)
	for _, http1 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http1=%v", http1), func(t *testing.T) {
			spec := RequestSpec{URL: srv.URL, InsecureSkipVerify: true, ForceHTTP1: http1}

			if a, b := mustBody(t, do(t, spec)), mustBody(t, do(t, spec)); a == b {
				t.Fatalf("requests without a session shared connection %s", a)
			}
			spec.SessionID = t.Name()
			defer closeSession(spec.SessionID)
			first := mustBody(t, do(t, spec))
			// A different timeout must not cost a new connection.
			spec.TimeoutMs = 5000
			if second := mustBody(t, do(t, spec)); first != second {
				t.Fatalf("session opened a second connection: %s, %s", first, second)
			}

			other := spec
			other.SessionID += "-other"
			defer closeSession(other.SessionID)
			if got := mustBody(t, do(t, other)); got == first {
				t.Fatal("two sessions shared a connection")
			}
		})
	}
}

func TestSessionConcurrentRequests(t *testing.T) {
	srv, _ := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	})
	defer closeSession("concurrent")
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			body := fmt.Sprintf("body-%d", i)
			got := do(t, RequestSpec{
				Method: "POST", URL: srv.URL, InsecureSkipVerify: true, SessionID: "concurrent",
				BodyB64: base64.StdEncoding.EncodeToString([]byte(body)),
			})
			raw, _ := base64.StdEncoding.DecodeString(got.BodyB64)
			if got.Error != "" || string(raw) != body {
				t.Errorf("request %d: body %q, error %q", i, raw, got.Error)
			}
		})
	}
	wg.Wait()
}

func TestSessionLimitsIdleClients(t *testing.T) {
	s := &session{}
	proxied := func(port int) *RequestSpec {
		return &RequestSpec{Profile: "chrome_133", Proxy: fmt.Sprintf("http://127.0.0.1:%d", port)}
	}
	for port := range maxIdleClients + 5 {
		// Using the first one again every time keeps it from being the oldest.
		for _, spec := range []*RequestSpec{proxied(port + 1), proxied(1)} {
			_, release, err := s.take(spec)
			if err != nil {
				t.Fatal(err)
			}
			release()
		}
	}
	if len(s.idle) != maxIdleClients {
		t.Fatalf("got %d idle clients, want %d", len(s.idle), maxIdleClients)
	}
	if s.takeIdle(clientKey{profile: "chrome_133", proxy: "http://127.0.0.1:1"}) == nil {
		t.Fatal("a recently used client was evicted")
	}

	_, release, err := s.take(proxied(2))
	if err != nil {
		t.Fatal(err)
	}
	s.closed = true
	before := len(s.idle)
	release()
	if len(s.idle) != before {
		t.Fatal("a closed session kept a client")
	}
}

func TestDisableDecompression(t *testing.T) {
	srv, _ := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = gz.Write([]byte("hello"))
		_ = gz.Close()
	})
	for _, http1 := range []bool{false, true} {
		spec := RequestSpec{
			URL: srv.URL, InsecureSkipVerify: true, ForceHTTP1: http1,
			Headers: [][]string{{"Accept-Encoding", "gzip"}},
		}
		if got := mustBody(t, do(t, spec)); got != "hello" {
			t.Errorf("http1=%v: body %q was not decoded", http1, got)
		}
		spec.DisableDecompression = true
		if got := mustBody(t, do(t, spec)); !strings.HasPrefix(got, "\x1f\x8b") {
			t.Errorf("http1=%v: body %q was decoded", http1, got)
		}
	}
}

func TestSubSecondTimeout(t *testing.T) {
	release := make(chan struct{})
	srv, _ := newServer(t, func(w http.ResponseWriter, r *http.Request) { <-release })
	defer close(release)

	start := time.Now()
	got := do(t, RequestSpec{URL: srv.URL, InsecureSkipVerify: true, TimeoutMs: 200, TimeoutSeconds: 1})
	if !strings.Contains(got.Error, "request failed:") || !strings.Contains(got.Error, "deadline") {
		t.Fatalf("want a timeout, got error %q", got.Error)
	}
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
		t.Fatalf("a 200ms timeout took %s", elapsed)
	}
}

func TestTimeoutDefaults(t *testing.T) {
	for _, tc := range []struct {
		spec RequestSpec
		want time.Duration
	}{
		{RequestSpec{}, 30 * time.Second},
		{RequestSpec{TimeoutSeconds: 7}, 7 * time.Second},
		{RequestSpec{TimeoutSeconds: 7, TimeoutMs: 250}, 250 * time.Millisecond},
	} {
		if got := tc.spec.timeout(); got != tc.want {
			t.Errorf("%+v: got %s, want %s", tc.spec, got, tc.want)
		}
	}
}

func TestCustomCAAndClientCertificate(t *testing.T) {
	srv, ca := newServer(t, remoteAddr)
	if got := do(t, RequestSpec{URL: srv.URL}); got.Error == "" {
		t.Fatal("an untrusted certificate was accepted")
	}
	mustBody(t, do(t, RequestSpec{URL: srv.URL, CAFile: ca}))

	// Reuse the server's key pair as the client certificate.
	pair := srv.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certFile := writePEM(t, "cert.pem", "CERTIFICATE", pair.Certificate[0])
	keyFile := writePEM(t, "key.pem", "PRIVATE KEY", key)

	mtls := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, len(r.TLS.PeerCertificates))
	}))
	mtls.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	mtls.StartTLS()
	defer mtls.Close()

	if got := do(t, RequestSpec{URL: mtls.URL, InsecureSkipVerify: true}); got.Error == "" {
		t.Fatal("the server accepted a client without a certificate")
	}
	spec := RequestSpec{URL: mtls.URL, InsecureSkipVerify: true, CertFile: certFile, KeyFile: keyFile}
	if got := mustBody(t, do(t, spec)); got != "1" {
		t.Fatalf("server saw %s certificates, want 1", got)
	}

	for name, spec := range map[string]RequestSpec{
		"missing CA":   {URL: srv.URL, CAFile: "/nonexistent.pem"},
		"CA not PEM":   {URL: srv.URL, CAFile: "session_test.go"},
		"missing cert": {URL: srv.URL, CertFile: "/nonexistent.pem"},
	} {
		if got := do(t, spec); !strings.HasPrefix(got.Error, "create client:") {
			t.Errorf("%s: got error %q", name, got.Error)
		}
	}
}

func openTestStream(t *testing.T, spec RequestSpec) StreamSpec {
	t.Helper()
	spec.Method, spec.Profile, spec.InsecureSkipVerify = "GET", "chrome_133", true
	in, _ := json.Marshal(spec)
	var out StreamSpec
	if err := json.Unmarshal([]byte(openStream(string(in))), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestStreamDeliversBodyWhileItIsSent(t *testing.T) {
	next := make(chan struct{})
	srv, _ := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "first")
		w.(http.Flusher).Flush()
		<-next
		fmt.Fprint(w, "second")
	})
	s := openTestStream(t, RequestSpec{URL: srv.URL, TimeoutMs: 5000})
	if s.Error != "" || s.Status != 200 || !strings.Contains(s.Proto, "2") {
		t.Fatalf("unexpected stream: %+v", s)
	}
	defer closeStream(s.StreamID)

	buf := make([]byte, 64)
	if n := readStream(s.StreamID, buf); n < 0 || string(buf[:n]) != "first" {
		t.Fatalf("first read: %d %q", n, buf[:max(n, 0)])
	}
	close(next)
	if n := readStream(s.StreamID, buf); n < 0 || string(buf[:n]) != "second" {
		t.Fatalf("second read: %d", n)
	}
	if n := readStream(s.StreamID, buf); n != 0 {
		t.Fatalf("want EOF, got %d (%s)", n, streamError(s.StreamID))
	}
}

func TestStreamTimeoutIsPerRead(t *testing.T) {
	stall := make(chan struct{})
	srv, _ := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		for range 4 {
			fmt.Fprint(w, "x")
			w.(http.Flusher).Flush()
			time.Sleep(150 * time.Millisecond)
		}
		<-stall
	})
	defer close(stall)
	// The body takes longer than the timeout, but no single read does.
	s := openTestStream(t, RequestSpec{URL: srv.URL, TimeoutMs: 400})
	if s.Error != "" {
		t.Fatal(s.Error)
	}
	defer closeStream(s.StreamID)
	buf := make([]byte, 1)
	for i := range 4 {
		if n := readStream(s.StreamID, buf); n != 1 {
			t.Fatalf("read %d: %d (%s)", i, n, streamError(s.StreamID))
		}
	}
	if n := readStream(s.StreamID, buf); n != -1 {
		t.Fatalf("a stalled read returned %d", n)
	}
	if msg := streamError(s.StreamID); !strings.HasPrefix(msg, "read response body:") {
		t.Fatalf("unexpected error %q", msg)
	}
}

func TestStreamHeaderTimeoutAndClose(t *testing.T) {
	stall := make(chan struct{})
	srv, _ := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/body" {
			w.(http.Flusher).Flush()
		}
		<-stall
	})
	defer close(stall)

	if s := openTestStream(t, RequestSpec{URL: srv.URL, TimeoutMs: 200}); !strings.Contains(s.Error, "timeout") {
		t.Fatalf("want a timeout, got %+v", s)
	}

	s := openTestStream(t, RequestSpec{URL: srv.URL + "/body", TimeoutMs: 20000})
	if s.Error != "" {
		t.Fatal(s.Error)
	}
	done := make(chan int)
	go func() { done <- readStream(s.StreamID, make([]byte, 8)) }()
	time.Sleep(50 * time.Millisecond)
	closeStream(s.StreamID)
	select {
	case n := <-done:
		if n != -1 {
			t.Fatalf("read returned %d after close", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("closing the stream did not unblock the read")
	}
	if n := readStream(s.StreamID, make([]byte, 8)); n != -1 {
		t.Fatalf("read on a closed stream returned %d", n)
	}
	closeStream(s.StreamID) // closing twice is harmless
}
