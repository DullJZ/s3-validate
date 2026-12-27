package s3validate

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// AWS S3 REST authentication examples: GET /photos/puppy.jpg and query authentication.
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/RESTAuthentication.html
const (
	v2ExampleURL   = "https://johnsmith.s3.amazonaws.com/photos/puppy.jpg"
	v2ExampleQuery = "AWSAccessKeyId=AKIAIOSFODNN7EXAMPLE&Expires=1175139620&Signature=NpgCjnDzrM%2BWFzoENXmpNDUsSn8%3D"
	v2ExampleAuth  = "AWS AKIAIOSFODNN7EXAMPLE:bWq2s1WEIj+Ydj0vQ697zp+IXMU="
	v2ExampleDate  = "Tue, 27 Mar 2007 19:36:42 +0000"
)

func exampleV2Verifier(now time.Time) Verifier {
	return Verifier{
		Credentials: staticCredentials{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		AllowSigV2:  true,
		SigV2Bucket: func(*http.Request) string { return "johnsmith" },
		Now:         func() time.Time { return now },
	}
}

func TestSigV2Examples(t *testing.T) {
	signed := time.Date(2007, 3, 27, 19, 36, 42, 0, time.UTC)
	expires := time.Unix(1175139620, 0)
	for _, tc := range []struct {
		name   string
		source SignatureSource
		now    time.Time
		want   error
	}{
		{"header", SignatureSourceHeader, signed, nil},
		{"skew boundary", SignatureSourceHeader, signed.Add(5 * time.Minute), nil},
		{"too old", SignatureSourceHeader, signed.Add(6 * time.Minute), ErrClockSkew},
		{"future", SignatureSourceHeader, signed.Add(-6 * time.Minute), ErrClockSkew},
		{"query", SignatureSourceQuery, expires.Add(-time.Second), nil},
		{"expired", SignatureSourceQuery, expires, ErrExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := exampleV2Verifier(tc.now)
			r := httptest.NewRequest(http.MethodGet, v2ExampleURL, nil)
			if tc.source == SignatureSourceHeader {
				r.Header.Set("Date", v2ExampleDate)
				r.Header.Set("Authorization", v2ExampleAuth)
			} else {
				r.URL.RawQuery = v2ExampleQuery
			}
			result, err := v.Verify(r.Context(), r)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if tc.want == nil && (result.SignatureVersion != 2 || result.SignatureSource != tc.source || result.AccessKey != "AKIAIOSFODNN7EXAMPLE") {
				t.Fatalf("unexpected result: %+v", result)
			}
			v.AllowSigV2 = false
			if _, err := v.Verify(r.Context(), r); err == nil {
				t.Fatal("accepted disabled SigV2")
			}
		})
	}
}

func TestSigV2EscapedMultipartResource(t *testing.T) {
	v := verifierAt(time.Date(2007, 3, 27, 19, 36, 42, 0, time.UTC))
	v.AllowSigV2 = true
	r := httptest.NewRequest(http.MethodPut, "https://example.test/bucket/%E4%B8%AD%20a%2Fb?uploadId=id%2Bv&partNumber=2", nil)
	r.Header.Set("Content-Type", "text/plain")
	r.Header.Set("X-Amz-Date", "Tue, 27 Mar 2007 19:36:42 GMT")
	r.Header.Add("X-Amz-Meta-Test", "z")
	r.Header.Add("X-Amz-Meta-Test", "a")
	r.Header.Set("Authorization", "AWS test:cxzTBixGtUtowy2MvXOFzav7VD4=")
	if _, err := v.Verify(r.Context(), r); err != nil {
		t.Fatal(err)
	}
	r.URL.RawQuery = "prefix=other&response-content-type=text%2Fplain&acl"
	if got, err := v.canonicalResourceV2(r, r.URL.Query()); err != nil || got != "/bucket/%E4%B8%AD%20a%2Fb?acl&response-content-type=text/plain" {
		t.Fatalf("unexpected resource %q, err=%v", got, err)
	}
}

func TestSigV2RejectsInvalidRequests(t *testing.T) {
	v := exampleV2Verifier(time.Unix(1175139619, 0))
	for _, tc := range []struct {
		name  string
		query string
		auth  string
		want  error
	}{
		{"mixed versions", v2ExampleQuery + "&X-Amz-Algorithm=AWS4-HMAC-SHA256", "", ErrMalformedQuery},
		{"multiple sources", v2ExampleQuery, v2ExampleAuth, ErrMalformedQuery},
		{"mixed header", v2ExampleQuery, "AWS4-HMAC-SHA256 invalid", ErrMalformedQuery},
		{"missing date", "", v2ExampleAuth, ErrInvalidDate},
		{"malformed header", "", "AWS invalid", ErrMalformedHeader},
		{"repeated signature", v2ExampleQuery + "&Signature=test", "", ErrMalformedQuery},
		{"repeated expires", v2ExampleQuery + "&Expires=42", "", ErrInvalidExpires},
		{"missing expiry", "AWSAccessKeyId=test&Signature=test", "", ErrInvalidExpires},
		{"invalid signature encoding", "AWSAccessKeyId=test&Expires=1175139620&Signature=wrong", "", ErrMalformedQuery},
		{"different resource", v2ExampleQuery + "&acl", "", ErrSignatureMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, v2ExampleURL, nil)
			r.URL.RawQuery = tc.query
			if tc.auth != "" {
				r.Header.Set("Authorization", tc.auth)
			}
			if _, err := v.Verify(r.Context(), r); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSigV4WithLegacyModeEnabled(t *testing.T) {
	v := verifierAt(signedAt)
	v.AllowSigV2 = true
	v.SigV2Bucket = func(*http.Request) string { t.Fatal("unexpected SigV2 dispatch"); return "" }
	r := testPresignedRequest(t, time.Hour)
	result, err := v.Verify(r.Context(), r)
	if err != nil || result.SignatureVersion != 4 {
		t.Fatalf("expected SigV4, got %+v, %v", result, err)
	}
	r.Host = "other.example.test"
	if _, err := v.Verify(r.Context(), r); !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("expected SigV4 signature mismatch, got %v", err)
	}
}
