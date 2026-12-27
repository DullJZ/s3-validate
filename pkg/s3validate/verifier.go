package s3validate

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Verify validates the SigV4 request signature without reading the body.
// Verify returns a Result describing the signer on success.
func (v *Verifier) Verify(ctx context.Context, r *http.Request) (*Result, error) {
	if v == nil {
		return nil, &VerificationError{Kind: ErrConfiguration, Cause: errors.New("s3validate: verifier is nil")}
	}
	if v.Credentials == nil {
		return nil, &VerificationError{Kind: ErrConfiguration, Cause: errors.New("s3validate: credentials provider is nil")}
	}

	source, sigData, err := extractSignatureData(r)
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
	allowedSkew := v.AllowedClockSkew
	if allowedSkew == 0 {
		allowedSkew = 5 * time.Minute
	}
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

	secretKey, err := v.Credentials.SecretKey(ctx, accessKey)
	if err != nil {
		kind := ErrCredentialsProvider
		if errors.Is(err, ErrInvalidAccessKey) {
			kind = ErrInvalidAccessKey
		}
		return nil, &VerificationError{Kind: kind, Source: source, Cause: err}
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
		AccessKey:       accessKey,
		ScopeDate:       scopeDate,
		ScopeRegion:     scopeRegion,
		SignedHeaders:   signedHeaders,
		SignatureSource: source,
	}, nil
}

// now returns the current time, using v.Now if set or time.Now otherwise.
func (v *Verifier) now() time.Time {
	if v != nil && v.Now != nil {
		return v.Now()
	}
	return time.Now()
}
