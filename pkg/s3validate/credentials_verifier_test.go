package s3validate

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

func signedStoreRequest(t *testing.T, version int, source SignatureSource, ak, sk string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "https://s3.example.test/bucket/key", nil)
	if version == 2 {
		date := signedAt.Format(http.TimeFormat)
		if source == SignatureSourceQuery {
			date = strconv.FormatInt(signedAt.Add(time.Hour).Unix(), 10)
		}
		// Sign the fixed path-style GET independently of the verifier's canonicalizer.
		mac := hmac.New(sha1.New, []byte(sk))
		mac.Write([]byte("GET\n\n\n" + date + "\n/bucket/key"))
		sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		if source == SignatureSourceHeader {
			r.Header.Set("Date", date)
			r.Header.Set("Authorization", "AWS "+ak+":"+sig)
		} else {
			q := r.URL.Query()
			q.Set("AWSAccessKeyId", ak)
			q.Set("Expires", date)
			q.Set("Signature", sig)
			r.URL.RawQuery = q.Encode()
		}
		return r
	}

	creds := aws.Credentials{AccessKeyID: ak, SecretAccessKey: sk}
	signer := v4.NewSigner()
	if source == SignatureSourceHeader {
		if err := signer.SignHTTP(r.Context(), creds, r, "UNSIGNED-PAYLOAD", Service, "us-east-1", signedAt); err != nil {
			t.Fatal(err)
		}
		return r
	}
	r.URL.RawQuery = "X-Amz-Expires=3600"
	signed, _, err := signer.PresignHTTP(r.Context(), creds, r, "UNSIGNED-PAYLOAD", Service, "us-east-1", signedAt)
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewRequest(http.MethodGet, signed, nil)
}

func TestCredentialStoreVerifierIsolation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
		source  SignatureSource
	}{
		{"SigV2/Header", 2, SignatureSourceHeader},
		{"SigV2/Query", 2, SignatureSourceQuery},
		{"SigV4/Header", 4, SignatureSourceHeader},
		{"SigV4/Query", 4, SignatureSourceQuery},
	} {
		t.Run(tc.name, func(t *testing.T) {
			left, err := NewCredentialStore(map[string]string{"common": "left-secret", "left": "left-only"})
			if err != nil {
				t.Fatal(err)
			}
			right, err := NewCredentialStore(map[string]string{"common": "right-secret", "right": "right-only"})
			if err != nil {
				t.Fatal(err)
			}
			newVerifier := func(store *CredentialStore) Verifier {
				v := verifierAt(signedAt)
				v.Credentials = store
				v.AllowSigV2 = true
				return v
			}
			a, b, shared := newVerifier(left), newVerifier(right), newVerifier(left)
			check := func(ak, sk string, wantLeft, wantRight error) {
				t.Helper()
				r := signedStoreRequest(t, tc.version, tc.source, ak, sk)
				for _, target := range []struct {
					name string
					v    Verifier
					want error
				}{
					{"left", a, wantLeft}, {"right", b, wantRight}, {"shared", shared, wantLeft},
				} {
					got, err := target.v.Verify(r.Context(), r.Clone(r.Context()))
					if !errors.Is(err, target.want) {
						t.Fatalf("%s verifier, key %q: got %v, want %v", target.name, ak, err, target.want)
					}
					if err == nil && (got.AccessKey != ak || got.SignatureVersion != tc.version || got.SignatureSource != tc.source) {
						t.Fatalf("%s verifier, key %q: unexpected identity %+v", target.name, ak, got)
					}
				}
			}

			check("common", "left-secret", nil, ErrSignatureMismatch)
			check("common", "right-secret", ErrSignatureMismatch, nil)
			check("left", "left-only", nil, ErrInvalidAccessKey)
			check("right", "right-only", ErrInvalidAccessKey, nil)

			if err := left.Set("common", "rotated"); err != nil {
				t.Fatal(err)
			}
			check("common", "left-secret", ErrSignatureMismatch, ErrSignatureMismatch)
			check("common", "rotated", nil, ErrSignatureMismatch)
			check("common", "right-secret", ErrSignatureMismatch, nil)

			if !left.Delete("common") {
				t.Fatal("Delete did not find common key")
			}
			check("common", "rotated", ErrInvalidAccessKey, ErrSignatureMismatch)
			check("common", "right-secret", ErrInvalidAccessKey, nil)
			check("left", "left-only", nil, ErrInvalidAccessKey)

			if err := left.Replace(map[string]string{"new": "replacement"}); err != nil {
				t.Fatal(err)
			}
			check("left", "left-only", ErrInvalidAccessKey, ErrInvalidAccessKey)
			check("new", "replacement", nil, ErrInvalidAccessKey)
			check("right", "right-only", ErrInvalidAccessKey, nil)
			check("common", "right-secret", ErrInvalidAccessKey, nil)
		})
	}
}
