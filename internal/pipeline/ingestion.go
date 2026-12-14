// File: internal/pipeline/ingestion.go
package pipeline

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"

	"honeypot-network/internal/models"
)

var (
	// ErrPipelineFull indicates the buffered event channel is at capacity and dropped an incoming event
	ErrPipelineFull = errors.New("pipeline channel full, event dropped")
	// ErrPipelineClosed indicates the ingester has been closed for graceful shutdown
	ErrPipelineClosed = errors.New("pipeline is shutting down")
)

// Ingester receives raw events, normalizes them, and pushes them into a buffered channel
type Ingester struct {
	mu         sync.RWMutex
	closed     bool
	eventCh    chan models.Event
	normalizer *Normalizer
}

// NewIngester initializes an Ingester with a configured buffer size
func NewIngester(bufferSize int, normalizer *Normalizer) *Ingester {
	return &Ingester{
		eventCh:    make(chan models.Event, bufferSize),
		normalizer: normalizer,
	}
}

// Ingest normalizes raw data and pushes it into the channel (non-blocking to avoid stalling honeypots)
func (i *Ingester) Ingest(raw json.RawMessage) (string, error) {
	event, err := i.normalizer.Normalize(raw)
	if err != nil {
		return "", fmt.Errorf("failed to normalize event: %w", err)
	}

	i.mu.RLock()
	defer i.mu.RUnlock()
	if i.closed {
		return "", ErrPipelineClosed
	}

	// Prevents blocking: the channel has a default capacity of 1000; if full, return an error immediately to handlePostEvent
	select {
	case i.eventCh <- event:
		return event.ID, nil
	default:
		log.Printf("[PIPELINE] Warning: Channel full (%d), dropping event ID %s from IP %s", cap(i.eventCh), event.ID, event.SourceIP)
		return event.ID, ErrPipelineFull
	}
}

// Close safely closes the ingestion channel once so downstream workers can drain buffered events
func (i *Ingester) Close() {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.closed {
		i.closed = true
		close(i.eventCh)
	}
}

// Events provides a read-only channel for downstream workers to consume data
func (i *Ingester) Events() <-chan models.Event {
	return i.eventCh
}
