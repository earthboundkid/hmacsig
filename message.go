package hmacsig

import (
	"encoding/gob"
	"strings"
	"time"
)

// Message is a struct that can be signed and validated.
type Message struct {
	Payload   string
	CreatedAt time.Time
	ExpiresAt time.Time
}

var ValidityWindow = 15 * time.Minute

// NewMessage returns a message with CreatedAt now-ish and ExpiresAt after [ValidityWindow].
func NewMessage() Message {
	var msg Message
	msg.SetLifetime(time.Now(), ValidityWindow)
	return msg
}

// SetLifetime sets CreatedAt to now - 5s (to allow for minor clock skew)
// and ExpiresAt to now + window.
func (msg *Message) SetLifetime(now time.Time, window time.Duration) {
	msg.CreatedAt = now.Add(-5 * time.Second) // Allow for minor clock skew
	msg.ExpiresAt = now.Add(window)
}

// ValidAt ensures t is after msg.CreatedAt and before msg.ExpiresAt.
func (msg Message) ValidAt(t time.Time) bool {
	return msg.CreatedAt.Before(t) && t.Before(msg.ExpiresAt)
}

// Encode sets Payload to the [gob] encoding of obj.
func (msg *Message) Encode(obj any) error {
	var buf strings.Builder
	enc := gob.NewEncoder(&buf)
	if err := enc.Encode(obj); err != nil {
		return err
	}
	msg.Payload = buf.String()
	return nil
}

// Decode attempts to read obj out of Payload using [encoding/gob].
func (msg Message) Decode(obj any) error {
	return gob.NewDecoder(strings.NewReader(msg.Payload)).Decode(obj)
}
