package s3validate

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Verify validates an S3 request signature without reading the body.
// Verify returns a Result describing the signer on success.
func (v *Verifier) Verify(ctx context.Context, r *http.Request) (*Result, error) {
	if v == nil {
		return nil, &VerificationError{Kind: ErrConfiguration, Cause: errors.New("s3validate: verifier is nil")}
	}
	if v.Credentials == nil {
		return nil, &VerificationError{Kind: ErrConfiguration, Cause: errors.New("s3validate: credentials provider is nil")}
	}

	// Select a single protocol before verifying. Never retry a failed signature.
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, malformed(SignatureSourceQuery, err)
	}
	auth := r.Header.Values("Authorization")
	if len(auth) > 1 || (len(auth) == 1 && auth[0] == "") {
		return nil, malformed(SignatureSourceHeader, ErrMalformedHeader)
	}
	v2Query := q.Has("AWSAccessKeyId") || q.Has("Signature") || q.Has("Expires")
	v4Query := q.Has("X-Amz-Signature") || q.Has("X-Amz-Algorithm") || q.Has("X-Amz-Credential") || q.Has("X-Amz-SignedHeaders") || q.Has("X-Amz-Expires") || q.Has("X-Amz-Date")
	if (v2Query && v4Query) || (len(auth) != 0 && (v2Query || v4Query)) {
		return nil, malformed(SignatureSourceQuery, errors.New("s3validate: multiple authentication methods"))
	}
	if v2Query || strings.HasPrefix(r.Header.Get("Authorization"), "AWS ") {
		source := SignatureSourceHeader
		if v2Query {
			source = SignatureSourceQuery
		}
		if !v.AllowSigV2 {
			return nil, malformed(source, errors.New("s3validate: SigV2 is disabled"))
		}
		return v.verifyV2(ctx, r, q, source)
	}

	source, sigData, err := extractSignatureData(r, q)
	if err != nil {
		for _, kind := range []error{ErrMissingSignature, ErrInvalidDate, ErrInvalidExpires} {
			if errors.Is(err, kind) {
				return nil, &VerificationError{Kind: kind, Source: source, Cause: err}
			}
		}
		return nil, malformed(source, err)
	}

	accessKey, scopeDate, scopeRegion, scopeService, scopeTerm, err := parseCredentialScope(sigData.Credential)
	if err != nil {
		return nil, malformed(source, err)
	}
	if scopeService != Service {
		return nil, malformed(source, fmt.Errorf("s3validate: unsupported service %q", scopeService))
	}
	if scopeTerm != "aws4_request" {
		return nil, malformed(source, fmt.Errorf("s3validate: unexpected credential termination %q", scopeTerm))
	}

	amzDate, err := time.Parse("20060102T150405Z", sigData.AmzDate)
	if err != nil {
		return nil, &VerificationError{Kind: ErrInvalidDate, Source: source, Cause: fmt.Errorf("s3validate: invalid X-Amz-Date %q: %w", sigData.AmzDate, err)}
	}

	now := v.now()
	allowedSkew := v.clockSkew()
	if amzDate.After(now.Add(allowedSkew)) {
		return nil, &VerificationError{Kind: ErrClockSkew, Source: source}
	}
	if source == SignatureSourceQuery {
		if now.After(amzDate.Add(sigData.Expires)) {
			return nil, &VerificationError{Kind: ErrExpired, Source: source}
		}
	} else if amzDate.Before(now.Add(-allowedSkew)) {
		return nil, &VerificationError{Kind: ErrClockSkew, Source: source}
	}

	secretKey, err := v.secretKey(ctx, accessKey, source)
	if err != nil {
		return nil, err
	}

	canonicalReqHash, signedHeaders, err := buildCanonicalRequestHash(r, sigData.SignedHeaders, sigData.PayloadHash, source)
	if err != nil {
		return nil, malformed(source, err)
	}

	stringToSign := buildStringToSign(sigData.AmzDate, sigData.CredentialScope(), canonicalReqHash)
	signingKey := deriveSigningKey(secretKey, scopeDate, scopeRegion, scopeService)

	expected := hmacSHA256(signingKey, stringToSign)
	if !hmac.Equal(expected, sigData.SignatureBytes) {
		return nil, &VerificationError{Kind: ErrSignatureMismatch, Source: source}
	}

	return &Result{
		AccessKey:        accessKey,
		ScopeDate:        scopeDate,
		ScopeRegion:      scopeRegion,
		SignedHeaders:    signedHeaders,
		SignatureSource:  source,
		SignatureVersion: 4,
	}, nil
}

// now returns the current time, using v.Now if set or time.Now otherwise.
func (v *Verifier) now() time.Time {
	if v != nil && v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) clockSkew() time.Duration {
	if v.AllowedClockSkew == 0 {
		return 5 * time.Minute
	}
	return v.AllowedClockSkew
}

func (v *Verifier) secretKey(ctx context.Context, accessKey string, source SignatureSource) (string, error) {
	secretKey, err := v.Credentials.SecretKey(ctx, accessKey)
	if err != nil {
		kind := ErrCredentialsProvider
		switch {
		case errors.Is(err, ErrInvalidAccessKey):
			kind = ErrInvalidAccessKey
		case errors.Is(err, ErrConfiguration):
			kind = ErrConfiguration
		}
		return "", &VerificationError{Kind: kind, Source: source, Cause: err}
	}
	return secretKey, nil
}
