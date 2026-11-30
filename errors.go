package hmacsig

import "errors"

// [Signer.Verify] returns errors that [errors.Is] matches one of these errors.
var (
	ErrBadMessage   = errors.New("bad message")
	ErrBadSignature = errors.New("bad signature")
	ErrExpired      = errors.New("message expired")
)
