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

var (
	// ValidityWindow is the default period of validity for NewMessage.
	ValidityWindow = 5 * time.Minute
	// MaxClockSkew is the default period of subtracted from NewMessage's CreatedAt field to allow for clock skew.
	MaxClockSkew = 5 * time.Second
)

// NewMessage returns a message with CreatedAt now - [MaxClockSkew] and ExpiresAt after [ValidityWindow].
func NewMessage(now time.Time) Message {
	return Message{
		CreatedAt: now.Add(-MaxClockSkew),
		ExpiresAt: now.Add(ValidityWindow),
	}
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
