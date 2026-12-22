package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"

	tls_client "github.com/bogdanfinn/tls-client"
	tls "github.com/bogdanfinn/utls"
)

// maxClientsPerSession bounds how many clients one session keeps, so rotating
// through many proxies does not grow it without limit.
const maxClientsPerSession = 32

// clientKey is every setting tls-client fixes when a client is created.
// Requests of a session that agree on all of them share one client, and with it
// the pooled connections.
type clientKey struct {
	profile, proxy, ja3, akamai      string
	caFile, certFile, keyFile        string
	insecure, http1, permute, follow bool
}

type session struct {
	mu      sync.Mutex
	clients map[clientKey]tls_client.HttpClient
	order   []clientKey // least recently used first
}

var (
	sessionsMu sync.Mutex
	sessions   = map[string]*session{}
)

// clientForSpec returns the client for spec and a function to call when the
// request is done. Without a session the client is closed at that point.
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
		s = &session{clients: map[clientKey]tls_client.HttpClient{}}
		sessions[spec.SessionID] = s
	}
	sessionsMu.Unlock()

	client, err := s.client(spec)
	return client, func() {}, err
}

func (s *session) client(spec *RequestSpec) (tls_client.HttpClient, error) {
	key := clientKey{
		profile: spec.Profile, proxy: spec.Proxy, ja3: spec.JA3, akamai: spec.Akamai,
		caFile: spec.CAFile, certFile: spec.CertFile, keyFile: spec.KeyFile,
		insecure: spec.InsecureSkipVerify, http1: spec.ForceHTTP1,
		permute: spec.PermuteExtensions, follow: spec.FollowRedirects,
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if client, ok := s.clients[key]; ok {
		s.touch(key)
		return client, nil
	}
	client, err := newClient(spec)
	if err != nil {
		return nil, err
	}
	if len(s.order) >= maxClientsPerSession {
		oldest := s.order[0]
		s.clients[oldest].CloseIdleConnections()
		delete(s.clients, oldest)
		s.order = s.order[1:]
	}
	s.clients[key] = client
	s.order = append(s.order, key)
	return client, nil
}

// touch marks key as most recently used.
func (s *session) touch(key clientKey) {
	for i, k := range s.order {
		if k == key {
			s.order = append(append(s.order[:i:i], s.order[i+1:]...), key)
			return
		}
	}
}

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
	for _, client := range s.clients {
		client.CloseIdleConnections()
	}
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
	options := &tls_client.TransportOptions{}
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
