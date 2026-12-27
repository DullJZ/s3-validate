package s3validate

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

var (
	testCredentials = aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test-secret"}
	signedAt        = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
)

func (c staticCredentials) SecretKey(_ context.Context, accessKey string) (string, error) {
	if accessKey != c.AccessKeyID {
		return "", fmt.Errorf("unknown access key %q", accessKey)
	}
	return c.SecretAccessKey, nil
}

type staticCredentials aws.Credentials

func verifierAt(now time.Time) Verifier {
	return Verifier{Credentials: staticCredentials(testCredentials), Now: func() time.Time { return now }}
}

func testPresignedRequest(t *testing.T, expires time.Duration) *http.Request {
	t.Helper()
	seconds := strconv.FormatInt(int64(expires/time.Second), 10)
	r := httptest.NewRequest(http.MethodGet, "https://s3.example.test/bucket/key?X-Amz-Expires="+seconds, nil)
	signed, _, err := v4.NewSigner().PresignHTTP(r.Context(), testCredentials, r, "UNSIGNED-PAYLOAD", Service, "us-east-1", signedAt)
	if err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest(http.MethodGet, signed, nil)
	if got := r.URL.Query().Get("X-Amz-Expires"); got != seconds {
		t.Fatalf("X-Amz-Expires = %q, want %q", got, seconds)
	}
	return r
}

func requireError(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatal(err)
		}
	} else if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want %q", err, want)
	}
}

func TestPresignedURLLifetime(t *testing.T) {
	for _, ttl := range []time.Duration{time.Hour, 24 * time.Hour} {
		t.Run(ttl.String(), func(t *testing.T) {
			r := testPresignedRequest(t, ttl)
			for _, tc := range []struct {
				age  time.Duration
				want string
			}{
				{-5*time.Minute - time.Second, "outside allowed clock skew"},
				{-5 * time.Minute, ""},
				{0, ""},
				{5*time.Minute + time.Second, ""},
				{ttl - time.Minute, ""},
				{ttl, ""},
				{ttl + time.Second, "presigned URL has expired"},
			} {
				t.Run(tc.age.String(), func(t *testing.T) {
					v := verifierAt(signedAt.Add(tc.age))
					_, err := v.Verify(r.Context(), r)
					requireError(t, err, tc.want)
				})
			}
		})
	}
}

func TestPresignedURLRequiredParameters(t *testing.T) {
	for _, key := range []string{"X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires", "X-Amz-SignedHeaders", "X-Amz-Signature"} {
		for _, mode := range []string{"missing", "empty", "duplicate"} {
			t.Run(key+"/"+mode, func(t *testing.T) {
				r := testPresignedRequest(t, time.Hour)
				q := r.URL.Query()
				switch mode {
				case "missing":
					q.Del(key)
				case "empty":
					q.Set(key, "")
				case "duplicate":
					q.Add(key, q.Get(key))
				}
				r.URL.RawQuery = q.Encode()
				v := verifierAt(signedAt)
				_, err := v.Verify(r.Context(), r)
				requireError(t, err, key)
			})
		}
	}
	for _, tc := range []struct{ key, value, want string }{
		{"X-Amz-Algorithm", "AWS4-HMAC-SHA512", "unsupported X-Amz-Algorithm"},
		{"X-Amz-Date", "2026-01-02", "invalid X-Amz-Date"},
		{"X-Amz-Signature", "deadbeef", "invalid X-Amz-Signature"},
		{"X-Amz-SignedHeaders", "x-amz-meta-test", "host must be in SignedHeaders"},
	} {
		t.Run(tc.key+"/invalid", func(t *testing.T) {
			r := testPresignedRequest(t, time.Hour)
			q := r.URL.Query()
			q.Set(tc.key, tc.value)
			r.URL.RawQuery = q.Encode()
			v := verifierAt(signedAt)
			_, err := v.Verify(r.Context(), r)
			requireError(t, err, tc.want)
		})
	}
}

func TestPresignedExpiresRange(t *testing.T) {
	for _, value := range []string{"0", "-1", "+1", "1.5", "604801", "9999999999999999999"} {
		t.Run(value, func(t *testing.T) {
			r := testPresignedRequest(t, time.Hour)
			q := r.URL.Query()
			q.Set("X-Amz-Expires", value)
			r.URL.RawQuery = q.Encode()
			v := verifierAt(signedAt)
			_, err := v.Verify(r.Context(), r)
			requireError(t, err, "X-Amz-Expires must be an integer from 1 to 604800 seconds")
		})
	}
	for _, ttl := range []time.Duration{time.Second, 7 * 24 * time.Hour} {
		r := testPresignedRequest(t, ttl)
		v := verifierAt(signedAt)
		_, err := v.Verify(r.Context(), r)
		requireError(t, err, "")
	}
}

func signHeaderRequest(t *testing.T, r *http.Request, hash string) {
	t.Helper()
	if err := v4.NewSigner().SignHTTP(r.Context(), testCredentials, r, hash, Service, "us-east-1", signedAt); err != nil {
		t.Fatal(err)
	}
}

func TestHeaderSignatureClockSkew(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://s3.example.test/bucket/key", nil)
	signHeaderRequest(t, r, "UNSIGNED-PAYLOAD")
	for _, tc := range []struct {
		age  time.Duration
		want string
	}{
		{-5*time.Minute - time.Second, "outside allowed clock skew"},
		{-5 * time.Minute, ""},
		{5 * time.Minute, ""},
		{5*time.Minute + time.Second, "outside allowed clock skew"},
	} {
		t.Run(tc.age.String(), func(t *testing.T) {
			v := verifierAt(signedAt.Add(tc.age))
			_, err := v.Verify(r.Context(), r)
			requireError(t, err, tc.want)
		})
	}
}

func TestHeaderPayloadHashOutsideSignedHeaders(t *testing.T) {
	const body = "payload"
	r := httptest.NewRequest(http.MethodPut, "https://s3.example.test/bucket/key", strings.NewReader(body))
	digest := sha256.Sum256([]byte(body))
	hash := hex.EncodeToString(digest[:])
	signHeaderRequest(t, r, hash)
	if strings.Contains(r.Header.Get("Authorization"), "x-amz-content-sha256") {
		t.Fatal("digest header unexpectedly in SignedHeaders")
	}
	r.Header.Set("X-Amz-Content-Sha256", hash)
	v := verifierAt(signedAt)
	_, err := v.Verify(r.Context(), r)
	requireError(t, err, "")
	if got, err := io.ReadAll(r.Body); err != nil || string(got) != body {
		t.Fatalf("body after verification = %q, %v", got, err)
	}
}

func TestSDKSignatureWithRepeatedHeaders(t *testing.T) {
	const wire = "PUT /bucket/key HTTP/1.1\r\nHost: s3.example.test:8080\r\n" +
		"Content-Length: 4\r\nExpect: 100-continue\r\n" +
		"X-Amz-Meta-Test: z\r\nX-Amz-Meta-Test: a\r\n\r\nbody"
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	delete(r.Header, "Content-Length") // Exercise the net/http field even when the map omits it.
	signHeaderRequest(t, r, "UNSIGNED-PAYLOAD")
	auth := r.Header.Get("Authorization")
	if !strings.Contains(auth, "SignedHeaders=content-length;host;x-amz-date;x-amz-meta-test") {
		t.Fatalf("unexpected signed headers: %s", auth)
	}
	v := verifierAt(signedAt)
	_, err = v.Verify(r.Context(), r)
	requireError(t, err, "")
}

func TestCanonicalHeadersSpecialFields(t *testing.T) {
	for _, tc := range []struct {
		name    string
		raw     string
		signed  []string
		want    string
		wantErr string
	}{
		{"requires host", "Expect: 100-continue\r\n", []string{"expect"}, "", "host must be in SignedHeaders"},
		{"explicit zero and expect", "Content-Length: 0\r\nExpect: 100-continue\r\n", []string{"host", "content-length", "expect"}, "content-length:0\nexpect:100-continue\nhost:s3.example.test\n", ""},
		{"no implied zero", "", []string{"host", "content-length"}, "", `missing signed header "content-length"`},
		{"unknown length", "Transfer-Encoding: chunked\r\n", []string{"host", "content-length"}, "", `missing signed header "content-length"`},
		{"missing signed expect", "", []string{"host", "expect"}, "", `missing signed header "expect"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := http.ReadRequest(bufio.NewReader(strings.NewReader("PUT /bucket/key HTTP/1.1\r\nHost: s3.example.test\r\n" + tc.raw + "\r\n")))
			if err != nil {
				t.Fatal(err)
			}
			got, err := canonicalizeHeaders(r, tc.signed)
			requireError(t, err, tc.wantErr)
			if tc.wantErr == "" && got.CanonicalHeaders != tc.want {
				t.Fatalf("canonical headers = %q, want %q", got.CanonicalHeaders, tc.want)
			}
		})
	}
}
