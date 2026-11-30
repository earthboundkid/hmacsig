package hmacsig_test

import (
	"testing"
	"time"

	"github.com/earthboundkid/assert"
	"github.com/earthboundkid/hmacsig"
)

func TestVerifyToken(t *testing.T) {
	app := &hmacsig.Signer{
		Secret: []byte("test-secret-key"),
	}
	validityWindow := 5 * time.Minute
	baseTime := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)
	type testcase struct {
		sinceSigning time.Duration
		token        string
		error        error
		setupFunc    func(hmacsig.Message) string
	}
	assert.RunAll(t, map[string]testcase{
		"valid token": {
			sinceSigning: 1,
		},
		"expired token": {
			sinceSigning: validityWindow + 1,
			error:        hmacsig.ErrExpired,
		},
		"future token beyond window": {
			sinceSigning: -1 * time.Minute,
			error:        hmacsig.ErrExpired,
		},
		"malformed token - no separator": {
			sinceSigning: 1 * time.Minute,
			token:        "invalidtokenwithoutdot",
			error:        hmacsig.ErrBadMessage,
		},
		"malformed token - invalid base64": {
			sinceSigning: 1 * time.Minute,
			token:        "invalid!base64.stillinvalid",
			error:        hmacsig.ErrBadMessage,
		},
		"wrong signature": {
			sinceSigning: 1 * time.Minute,
			error:        hmacsig.ErrBadSignature,
			setupFunc: func(msg hmacsig.Message) string {
				// Create token with different secret
				wrong := hmacsig.Signer{Secret: []byte("wrong-secret")}
				return wrong.Sign(msg)
			},
		},
		"empty token": {
			sinceSigning: 1 * time.Minute,
			setupFunc: func(msg hmacsig.Message) string {
				return ""
			},
			error: hmacsig.ErrBadMessage,
		},
		"Hardcoded valid": {
			sinceSigning: 1 * time.Minute,
			token:        "itXCD0YIm9ThixS476XV0X4CNUvUf8blaZibSQ0GalY=.Pn8DAQEHTWVzc2FnZQH_gAABAwEHUGF5bG9hZAEMAAEJQ3JlYXRlZEF0Af-CAAEJRXhwaXJlc0F0Af-CAAAAEP-BBQEBBFRpbWUB_4IAAAAl_4ACDwEAAAAO3SSgOwAAAAD__wEPAQAAAA7dJKFsAAAAAP__AA==",
		},
		"Hardcoded expired": {
			sinceSigning: 15 * time.Minute,
			token:        "B1-pzvvUsrttRA53aYqe7C4fIGYK-LKCNtra5RTVg2A=.LH8DAQEHTWVzc2FnZQH_gAABAgEEQm9keQEMAAEJQ3JlYXRlZEF0Af-CAAAAEP-BBQEBBFRpbWUB_4IAAAAU_4ACDwEAAAAO3SSgQAAAAAD__wA=",
			error:        hmacsig.ErrExpired,
		},
		"Hardcoded too soon": {
			sinceSigning: -1 * time.Minute,
			token:        "B1-pzvvUsrttRA53aYqe7C4fIGYK-LKCNtra5RTVg2A=.LH8DAQEHTWVzc2FnZQH_gAABAgEEQm9keQEMAAEJQ3JlYXRlZEF0Af-CAAAAEP-BBQEBBFRpbWUB_4IAAAAU_4ACDwEAAAAO3SSgQAAAAAD__wA=",
			error:        hmacsig.ErrExpired,
		},
	}, func(be assert.TB, tt testcase) {
		var msg hmacsig.Message
		msg.SetLifetime(baseTime, validityWindow)
		token := tt.token
		if tt.setupFunc != nil {
			token = tt.setupFunc(msg)
		} else if token == "" {
			token = app.Sign(msg)
		}
		unsigned, err := app.Verify(baseTime.Add(tt.sinceSigning), token)
		if tt.error != nil {
			be.ErrorIs(err, tt.error)
		} else {
			be.NilError(err)
			be.Truthy(unsigned)
		}
	})
}
