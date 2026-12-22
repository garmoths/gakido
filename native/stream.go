package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// StreamSpec describes an opened stream to Python: the response without its
// body, plus the ID the other stream functions take.
type StreamSpec struct {
	StreamID int64      `json:"stream_id"`
	Status   int        `json:"status"`
	Headers  [][]string `json:"headers"`
	Proto    string     `json:"proto"`
	Error    string     `json:"error"`
}

// stream is a response whose body is still being read. The timeout applies to
// receiving the headers and then to each read, not to the whole download.
type stream struct {
	readMu  sync.Mutex // one read at a time
	body    io.ReadCloser
	cancel  context.CancelFunc
	release func()
	timer   *time.Timer
	timeout time.Duration

	errMu   sync.Mutex
	lastErr string
}

var (
	streamsMu    sync.Mutex
	streams      = map[int64]*stream{}
	nextStreamID int64
)

func streamErrorResponse(err error) string {
	b, _ := json.Marshal(StreamSpec{Error: err.Error()})
	return string(b)
}

func openStream(specJSON string) (result string) {
	defer func() {
		if r := recover(); r != nil {
			result = streamErrorResponse(fmt.Errorf("native backend panic: %v", r))
		}
	}()

	var spec RequestSpec
	if err := json.Unmarshal([]byte(specJSON), &spec); err != nil {
		return streamErrorResponse(fmt.Errorf("invalid request spec: %w", err))
	}
	client, release, err := clientForSpec(&spec)
	if err != nil {
		return streamErrorResponse(fmt.Errorf("create client: %w", err))
	}

	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(spec.timeout(), cancel)
	fail := func(err error) string {
		if !timer.Stop() && errors.Is(err, context.Canceled) {
			err = fmt.Errorf("%w: timeout after %s", err, spec.timeout())
		}
		cancel()
		release()
		return streamErrorResponse(err)
	}

	req, err := newRequest(ctx, &spec)
	if err != nil {
		return fail(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fail(fmt.Errorf("request failed: %w", err))
	}
	timer.Stop()

	s := &stream{
		body: resp.Body, cancel: cancel, release: release,
		timer: timer, timeout: spec.timeout(),
	}
	streamsMu.Lock()
	nextStreamID++
	id := nextStreamID
	streams[id] = s
	streamsMu.Unlock()

	b, err := json.Marshal(StreamSpec{
		StreamID: id,
		Status:   resp.StatusCode,
		Headers:  headerPairs(resp.Header),
		Proto:    resp.Proto,
	})
	if err != nil {
		closeStream(id)
		return streamErrorResponse(fmt.Errorf("encode response: %w", err))
	}
	return string(b)
}

func getStream(id int64) *stream {
	streamsMu.Lock()
	defer streamsMu.Unlock()
	return streams[id]
}

// readStream fills buf and returns the byte count, 0 at EOF or -1 on error.
func readStream(id int64, buf []byte) (n int) {
	s := getStream(id)
	if s == nil {
		return -1
	}
	defer func() {
		if r := recover(); r != nil {
			s.setError(fmt.Sprintf("native backend panic: %v", r))
			n = -1
		}
	}()
	s.readMu.Lock()
	defer s.readMu.Unlock()

	s.timer.Reset(s.timeout)
	defer s.timer.Stop()
	for {
		n, err := s.body.Read(buf)
		if n > 0 {
			// An error that came with data is returned by the next read.
			return n
		}
		if errors.Is(err, io.EOF) {
			return 0
		}
		if err != nil {
			s.setError(fmt.Sprintf("read response body: %v", err))
			return -1
		}
	}
}

func (s *stream) setError(message string) {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	s.lastErr = message
}

func streamError(id int64) string {
	s := getStream(id)
	if s == nil {
		return "read response body: stream is closed"
	}
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.lastErr
}

func closeStream(id int64) {
	streamsMu.Lock()
	s := streams[id]
	delete(streams, id)
	streamsMu.Unlock()
	if s == nil {
		return
	}
	// Cancel first: it unblocks a read running on another thread.
	s.cancel()
	s.readMu.Lock()
	defer s.readMu.Unlock()
	s.timer.Stop()
	_ = s.body.Close()
	s.release()
}
