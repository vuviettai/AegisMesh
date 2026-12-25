// Package eventsink ships AccessEvents to the control plane asynchronously
// through a bounded buffer. Backpressure never blocks request serving: when
// the buffer is full, events are dropped and counted (§2.1, §11.2).
package eventsink

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
)

type Sink struct {
	url                   string
	token                 string
	ch                    chan contract.AccessEvent
	batch                 int
	interval              time.Duration
	http                  *http.Client
	Sent, Dropped, Failed atomic.Int64
}

func New(controlPlane, token string, buffer, batch int, interval time.Duration) *Sink {
	if buffer <= 0 {
		buffer = 10_000
	}
	if batch <= 0 {
		batch = 200
	}
	if interval <= 0 {
		interval = time.Second
	}
	return &Sink{url: strings.TrimSuffix(controlPlane, "/") + "/api/v1/events", token: token,
		ch: make(chan contract.AccessEvent, buffer), batch: batch, interval: interval, http: &http.Client{Timeout: 5 * time.Second}}
}

// Emit never blocks.
func (s *Sink) Emit(e contract.AccessEvent) {
	select {
	case s.ch <- e:
	default:
		s.Dropped.Add(1)
	}
}

func (s *Sink) Run(ctx context.Context) {
	t := time.NewTicker(s.interval)
	defer t.Stop()
	buf := make([]contract.AccessEvent, 0, s.batch)
	flush := func() {
		if len(buf) == 0 {
			return
		}
		if s.post(buf) {
			s.Sent.Add(int64(len(buf)))
		} else {
			s.Failed.Add(int64(len(buf)))
		}
		buf = buf[:0]
	}
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case e := <-s.ch:
			buf = append(buf, e)
			if len(buf) >= s.batch {
				flush()
			}
		case <-t.C:
			flush()
		}
	}
}

func (s *Sink) post(events []contract.AccessEvent) bool {
	b, _ := json.Marshal(map[string]any{"events": events})
	for attempt := 0; attempt < 3; attempt++ {
		r, _ := http.NewRequest("POST", s.url, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		if s.token != "" {
			r.Header.Set("Authorization", "Bearer "+s.token)
		}
		resp, err := s.http.Do(r)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 300 {
				return true
			}
			if resp.StatusCode < 500 {
				return false
			}
		}
		time.Sleep(time.Duration(200*(attempt+1)) * time.Millisecond)
	}
	return false
}
