package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"

	tls_client "github.com/bogdanfinn/tls-client"
	tls "github.com/bogdanfinn/utls"
)

// maxIdleClients bounds how many unused clients one session keeps, so rotating
// through many proxies does not grow it without limit.
const maxIdleClients = 32

// clientKey is every setting tls-client fixes when a client is created.
// Requests of a session that agree on all of them can use the same client, and
// with it the pooled connections.
type clientKey struct {
	profile, proxy, ja3, akamai      string
	caFile, certFile, keyFile        string
	insecure, http1, permute, follow bool
	raw                              bool
}

type idleClient struct {
	key    clientKey
	client tls_client.HttpClient
}

// session keeps the clients of finished requests for later ones. A client
// serves one request at a time, so concurrent requests use separate
// connections: if they shared an HTTP/2 connection and the server closed it
// after one response, the others would retry together, with growing delays.
type session struct {
	mu     sync.Mutex
	idle   []idleClient // least recently used first
	closed bool
}

var (
	sessionsMu sync.Mutex
	sessions   = map[string]*session{}
)

// clientForSpec returns a client for spec and a function to call when the
// request, including its body, is done.
func clientForSpec(spec *RequestSpec) (tls_client.HttpClient, func(), error) {
	if spec.SessionID == "" {
		client, err := newClient(spec)
		if err != nil {
			return nil, nil, err
		}
		return client, client.CloseIdleConnections, nil
	}

	sessionsMu.Lock()
	s, ok := sessions[spec.SessionID]
	if !ok {
		s = &session{}
		sessions[spec.SessionID] = s
	}
	sessionsMu.Unlock()
	return s.take(spec)
}

// take returns an idle client for spec, or a new one, and the function that
// gives it back.
func (s *session) take(spec *RequestSpec) (tls_client.HttpClient, func(), error) {
	key := clientKey{
		profile: spec.Profile, proxy: spec.Proxy, ja3: spec.JA3, akamai: spec.Akamai,
		caFile: spec.CAFile, certFile: spec.CertFile, keyFile: spec.KeyFile,
		insecure: spec.InsecureSkipVerify, http1: spec.ForceHTTP1,
		permute: spec.PermuteExtensions, follow: spec.FollowRedirects,
		raw: spec.DisableDecompression,
	}
	client := s.takeIdle(key)
	if client == nil {
		var err error
		if client, err = newClient(spec); err != nil {
			return nil, nil, err
		}
	}
	return client, func() { s.put(key, client) }, nil
}

func (s *session) takeIdle(key clientKey) tls_client.HttpClient {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.idle) - 1; i >= 0; i-- {
		if s.idle[i].key == key {
			client := s.idle[i].client
			s.idle = slices.Delete(s.idle, i, i+1)
			return client
		}
	}
	return nil
}

func (s *session) put(key clientKey, client tls_client.HttpClient) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		client.CloseIdleConnections()
		return
	}
	if len(s.idle) >= maxIdleClients {
		s.idle[0].client.CloseIdleConnections()
		s.idle = slices.Delete(s.idle, 0, 1)
	}
	s.idle = append(s.idle, idleClient{key, client})
}

// closeSession closes the idle connections of a session. Requests still running
// close theirs when they finish.
func closeSession(id string) {
	sessionsMu.Lock()
	s := sessions[id]
	delete(sessions, id)
	sessionsMu.Unlock()
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, idle := range s.idle {
		idle.client.CloseIdleConnections()
	}
	s.idle = nil
}

// newClient builds a tls-client client for spec. It has no timeout of its own:
// requests carry a context instead, so one client can serve requests with
// different timeouts.
func newClient(spec *RequestSpec) (tls_client.HttpClient, error) {
	profile, err := buildProfile(spec)
	if err != nil {
		return nil, err
	}
	transport, err := transportOptions(spec)
	if err != nil {
		return nil, err
	}
	opts := []tls_client.HttpClientOption{
		tls_client.WithTimeoutSeconds(0),
		tls_client.WithClientProfile(profile),
		tls_client.WithTransportOptions(transport),
	}
	if !spec.FollowRedirects {
		opts = append(opts, tls_client.WithNotFollowRedirects())
	}
	if spec.InsecureSkipVerify {
		opts = append(opts, tls_client.WithInsecureSkipVerify())
	}
	if spec.ForceHTTP1 {
		opts = append(opts, tls_client.WithForceHttp1())
	}
	// A custom JA3 fixes the extension order, so it is not shuffled.
	if spec.PermuteExtensions && spec.JA3 == "" {
		opts = append(opts, tls_client.WithRandomTLSExtensionOrder())
	}
	if spec.Proxy != "" {
		opts = append(opts, tls_client.WithProxyUrl(spec.Proxy))
	}
	return tls_client.NewHttpClient(tls_client.NewNoopLogger(), opts...)
}

// transportOptions loads the custom CA bundle and client certificate, if any.
func transportOptions(spec *RequestSpec) (*tls_client.TransportOptions, error) {
	options := &tls_client.TransportOptions{DisableCompression: spec.DisableDecompression}
	if spec.CAFile != "" {
		pem, err := os.ReadFile(spec.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA bundle: %w", err)
		}
		options.RootCAs = x509.NewCertPool()
		if !options.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA bundle holds no PEM certificate")
		}
	}
	if spec.CertFile != "" {
		keyFile := spec.KeyFile
		if keyFile == "" {
			keyFile = spec.CertFile
		}
		cert, err := tls.LoadX509KeyPair(spec.CertFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load client certificate: %w", err)
		}
		options.Certificates = []tls.Certificate{cert}
	}
	return options, nil
}
