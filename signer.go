// Package hmacsig encodes messages with [encoding/gob] and signs them with a [sha256] [hmac].
package hmacsig

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/gob"
	"fmt"
	"strings"
	"time"
)

// Signer signs and verifies messages with the secret.
type Signer struct {
	secret []byte
}

// NewSigner sets the secret for use by the Signer.
func NewSigner(secret string) Signer {
	return Signer{[]byte(secret)}
}

// Sign signs the message with the secret.
// Note: Messages are decipherable to end users!
func (signer Signer) Sign(msg Message) string {
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	if err := enc.Encode(msg); err != nil {
		panic("unreachable: " + err.Error())
	}
	msgGob := buf.Bytes()
	mac := hmac.New(sha256.New, signer.secret)
	mac.Write(msgGob)
	rawSig := mac.Sum(nil)
	b := make([]byte, 0, base64.URLEncoding.EncodedLen(len(rawSig))+
		len(".")+
		base64.URLEncoding.EncodedLen(len(msgGob)))
	b = base64.URLEncoding.AppendEncode(b, rawSig)
	b = append(b, '.')
	b = base64.URLEncoding.AppendEncode(b, msgGob)
	return string(b)
}

// Verify verifies that the message was signed by the secret and now is within the validation period.
func (signer Signer) Verify(now time.Time, signedMsg string) (*Message, error) {
	// Split on the dot
	b64Sig, b64Obj, ok := strings.Cut(signedMsg, ".")
	if !ok {
		return nil, ErrBadMessage
	}
	encoding := base64.URLEncoding
	rawSig, err := encoding.DecodeString(b64Sig)
	if err != nil {
		return nil, fmt.Errorf("%w: bad prefix: %w", ErrBadMessage, err)
	}
	gobObj, err := encoding.DecodeString(b64Obj)
	if err != nil {
		return nil, fmt.Errorf("%w: bad suffix: %w", ErrBadMessage, err)
	}
	// Check that the signature matches the encoded gob
	mac := hmac.New(sha256.New, []byte(signer.secret))
	if _, err := mac.Write(gobObj); err != nil {
		panic("unreachable: " + err.Error())
	}

	expectedSig := mac.Sum(nil)
	if !hmac.Equal(rawSig, expectedSig) {
		return nil, ErrBadSignature
	}
	// Decode the gob
	dec := gob.NewDecoder(bytes.NewBuffer(gobObj))
	var msg Message
	if err = dec.Decode(&msg); err != nil {
		// This should not happen because it passed the signing check
		return nil, fmt.Errorf("%w: cannot decode payload: %w", ErrBadMessage, err)
	}
	if !msg.ValidAt(now) {
		return &msg, ErrExpired
	}
	return &msg, nil
}
