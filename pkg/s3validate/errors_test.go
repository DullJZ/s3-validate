package s3validate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type failedLookup struct{ cause error }

func (p failedLookup) SecretKey(context.Context, string) (string, error) {
	return "", fmt.Errorf("lookup: %w", p.cause)
}

func TestVerificationErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		query  bool
		age    time.Duration
		change func(*http.Request)
		want   error
	}{
		{"unsigned", false, 0, func(r *http.Request) { r.Header.Del("Authorization") }, ErrMissingSignature},
		{"header", false, 0, func(r *http.Request) { r.Header.Set("Authorization", "invalid") }, ErrMalformedHeader},
		{"date", false, 0, func(r *http.Request) { r.Header.Set("X-Amz-Date", "invalid") }, ErrInvalidDate},
		{"old signature", false, time.Hour, nil, ErrClockSkew},
		{"future presign", true, -time.Hour, nil, ErrClockSkew},
		{"expired", true, 2 * time.Hour, nil, ErrExpired},
		{"mismatch", false, 0, func(r *http.Request) { r.Host = "other.example.test" }, ErrSignatureMismatch},
		{"invalid query", true, 0, func(r *http.Request) { r.URL.RawQuery += "&X-Amz-Algorithm=duplicate" }, ErrMalformedQuery},
		{"duplicate expires", true, 0, func(r *http.Request) { r.URL.RawQuery += "&X-Amz-Expires=1" }, ErrInvalidExpires},
		{"missing expires", true, 0, func(r *http.Request) { q := r.URL.Query(); q.Del("X-Amz-Expires"); r.URL.RawQuery = q.Encode() }, ErrInvalidExpires},
		{"bad date query", true, 0, func(r *http.Request) { q := r.URL.Query(); q.Set("X-Amz-Date", "invalid"); r.URL.RawQuery = q.Encode() }, ErrInvalidDate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var r *http.Request
			source := SignatureSourceHeader
			if tc.query {
				r = testPresignedRequest(t, time.Hour)
				source = SignatureSourceQuery
			} else {
				r = httptest.NewRequest(http.MethodGet, "https://s3.example.test/bucket/key", nil)
				signHeaderRequest(t, r, "UNSIGNED-PAYLOAD")
			}
			if tc.change != nil {
				tc.change(r)
			}
			v := verifierAt(signedAt.Add(tc.age))
			_, err := v.Verify(r.Context(), r)
			var failure *VerificationError
			if !errors.Is(err, tc.want) || !errors.As(err, &failure) || failure.Kind != tc.want || failure.Source != source {
				t.Fatalf("got %#v, want %v from %v", err, tc.want, source)
			}
		})
	}
}

func TestCredentialsErrors(t *testing.T) {
	r := testPresignedRequest(t, time.Hour)
	for _, tc := range []struct{ cause, want error }{
		{ErrInvalidAccessKey, ErrInvalidAccessKey},
		{context.DeadlineExceeded, ErrCredentialsProvider},
	} {
		v := verifierAt(signedAt)
		v.Credentials = failedLookup{tc.cause}
		_, err := v.Verify(r.Context(), r)
		var failure *VerificationError
		if !errors.As(err, &failure) || failure.Kind != tc.want || !errors.Is(err, tc.cause) || !errors.Is(err, tc.want) {
			t.Fatalf("got %v, want %v wrapping %v", err, tc.want, tc.cause)
		}
	}
}
