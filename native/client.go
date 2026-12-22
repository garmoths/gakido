package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/tls-client/profiles"
)

// RequestSpec is the JSON contract Python sends to the native backend. Headers
// are an ordered list of [name, value] pairs so the exact on-the-wire header
// order is preserved; headerOrder, when set, overrides that order explicitly.
type RequestSpec struct {
	Method             string     `json:"method"`
	URL                string     `json:"url"`
	Headers            [][]string `json:"headers"`
	HeaderOrder        []string   `json:"header_order"`
	BodyB64            string     `json:"body_b64"`
	Profile            string     `json:"profile"`
	Proxy              string     `json:"proxy"`
	TimeoutSeconds     int        `json:"timeout_seconds"`
	InsecureSkipVerify bool       `json:"insecure_skip_verify"`
	ForceHTTP1         bool       `json:"force_http1"`
	FollowRedirects    bool       `json:"follow_redirects"`
	// PermuteExtensions randomizes the TLS ClientHello extension order per
	// connection, the way Chromium browsers do (so the JA3 hash varies while
	// JA4, which sorts extensions, stays stable). Only set for Chromium
	// profiles; Firefox/Safari send a fixed extension order.
	PermuteExtensions bool `json:"permute_extensions"`
	// TimeoutMs is the timeout in milliseconds. It takes precedence over
	// TimeoutSeconds, which cannot express less than a second.
	TimeoutMs int `json:"timeout_ms"`
	// SessionID groups requests that may share connections. Empty means a
	// fresh connection per request.
	SessionID string `json:"session_id"`
	// JA3 and Akamai override the TLS ClientHello and the HTTP/2 fingerprint of
	// Profile (see fingerprint.go).
	JA3    string `json:"ja3"`
	Akamai string `json:"akamai"`
	// CAFile replaces the system roots; CertFile and KeyFile hold a client
	// certificate. All are paths to PEM files.
	CAFile   string `json:"ca_file"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	// DisableDecompression returns the body as sent, with its Content-Encoding.
	DisableDecompression bool `json:"disable_decompression"`
}

// timeout returns the request timeout, 30 seconds when none is set.
func (s *RequestSpec) timeout() time.Duration {
	if s.TimeoutMs > 0 {
		return time.Duration(s.TimeoutMs) * time.Millisecond
	}
	if s.TimeoutSeconds > 0 {
		return time.Duration(s.TimeoutSeconds) * time.Second
	}
	return 30 * time.Second
}

// ResponseSpec is the JSON contract the native backend returns to Python.
type ResponseSpec struct {
	Status  int        `json:"status"`
	Headers [][]string `json:"headers"`
	BodyB64 string     `json:"body_b64"`
	Proto   string     `json:"proto"`
	Error   string     `json:"error"`
}

// resolveProfile maps a tls-client profile name (resolved on the Python side
// from the gakido profile's "tls_client_profile" field) to a ClientProfile.
// An unknown or empty name degrades to Chrome so a request still succeeds with
// a plausible browser fingerprint rather than failing outright.
func resolveProfile(name string) profiles.ClientProfile {
	if p, ok := profiles.MappedTLSClients[name]; ok {
		return p
	}
	return profiles.Chrome_120
}

// profileNamesJSON returns the sorted names resolveProfile accepts, as a JSON
// array.
func profileNamesJSON() string {
	names := make([]string, 0, len(profiles.MappedTLSClients))
	for name := range profiles.MappedTLSClients {
		names = append(names, name)
	}
	sort.Strings(names)
	b, _ := json.Marshal(names)
	return string(b)
}

func errorResponse(err error) string {
	b, _ := json.Marshal(ResponseSpec{Error: err.Error()})
	return string(b)
}

// handleRequest performs one request described by specJSON and returns a
// ResponseSpec encoded as JSON. It never panics out to the C boundary: every
// failure path is reported through ResponseSpec.Error.
func handleRequest(specJSON string) (result string) {
	defer func() {
		if r := recover(); r != nil {
			result = errorResponse(fmt.Errorf("native backend panic: %v", r))
		}
	}()

	var spec RequestSpec
	if err := json.Unmarshal([]byte(specJSON), &spec); err != nil {
		return errorResponse(fmt.Errorf("invalid request spec: %w", err))
	}

	client, release, err := clientForSpec(&spec)
	if err != nil {
		return errorResponse(fmt.Errorf("create client: %w", err))
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), spec.timeout())
	defer cancel()

	req, err := newRequest(ctx, &spec)
	if err != nil {
		return errorResponse(err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return errorResponse(fmt.Errorf("request failed: %w", err))
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return errorResponse(fmt.Errorf("read response body: %w", err))
	}

	out := ResponseSpec{
		Status:  resp.StatusCode,
		Proto:   resp.Proto,
		BodyB64: base64.StdEncoding.EncodeToString(respBody),
	}
	out.Headers = headerPairs(resp.Header)

	b, err := json.Marshal(out)
	if err != nil {
		return errorResponse(fmt.Errorf("encode response: %w", err))
	}
	return string(b)
}

// newRequest builds the HTTP request described by spec, bound to ctx.
func newRequest(ctx context.Context, spec *RequestSpec) (*fhttp.Request, error) {
	var bodyReader io.Reader
	if spec.BodyB64 != "" {
		raw, err := base64.StdEncoding.DecodeString(spec.BodyB64)
		if err != nil {
			return nil, fmt.Errorf("decode body: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := fhttp.NewRequestWithContext(ctx, strings.ToUpper(spec.Method), spec.URL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	applyHeaders(req, *spec)
	return req, nil
}

// headerPairs flattens a header map into [name, value] pairs.
func headerPairs(header fhttp.Header) [][]string {
	pairs := make([][]string, 0, len(header))
	for name, values := range header {
		for _, v := range values {
			pairs = append(pairs, []string{name, v})
		}
	}
	return pairs
}

// applyHeaders sets the request headers in the caller-supplied order and
// records that order so fhttp emits them in exactly that sequence (header order
// is itself a fingerprinting signal).
func applyHeaders(req *fhttp.Request, spec RequestSpec) {
	req.Header = fhttp.Header{}
	order := spec.HeaderOrder
	for _, pair := range spec.Headers {
		if len(pair) != 2 {
			continue
		}
		name, value := pair[0], pair[1]
		if strings.EqualFold(name, "host") {
			// fhttp derives :authority / Host from req.Host, not the map.
			req.Host = value
			continue
		}
		req.Header[name] = append(req.Header[name], value)
		if len(spec.HeaderOrder) == 0 {
			order = append(order, name)
		}
	}
	if len(order) > 0 {
		normalized := make([]string, 0, len(order))
		for _, name := range order {
			if !strings.EqualFold(name, "host") {
				normalized = append(normalized, name)
			}
		}
		req.Header[fhttp.HeaderOrderKey] = normalized
	}
}
