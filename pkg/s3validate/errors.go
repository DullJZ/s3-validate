package s3validate

import "errors"

// ErrInvalidCredential indicates an invalid key or secret supplied to a store.
var ErrInvalidCredential = errors.New("s3validate: invalid credential: keys and secrets must be non-empty and contain no line breaks")

// Verification error categories can be matched with errors.Is. A credentials
// provider should return or wrap ErrInvalidAccessKey for an unknown key or
// ErrConfiguration for a missing provider. Other failures use ErrCredentialsProvider.
var (
	ErrMissingSignature    = errors.New("s3validate: no signature found")
	ErrMalformedHeader     = errors.New("s3validate: malformed authorization header")
	ErrMalformedQuery      = errors.New("s3validate: malformed presigned query")
	ErrInvalidDate         = errors.New("s3validate: invalid X-Amz-Date")
	ErrInvalidExpires      = errors.New("s3validate: invalid X-Amz-Expires")
	ErrClockSkew           = errors.New("s3validate: signature time outside allowed clock skew")
	ErrExpired             = errors.New("s3validate: presigned URL has expired")
	ErrInvalidAccessKey    = errors.New("s3validate: invalid access key")
	ErrCredentialsProvider = errors.New("s3validate: credentials provider failed")
	ErrSignatureMismatch   = errors.New("s3validate: signature mismatch")
	ErrConfiguration       = errors.New("s3validate: invalid verifier configuration")
)

// VerificationError exposes the failure category and signature source without
// requiring callers to parse diagnostic text. Cause may contain private details.
type VerificationError struct {
	Kind   error
	Source SignatureSource
	Cause  error
}

func (e *VerificationError) Error() string {
	if e.Cause != nil {
		return e.Cause.Error()
	}
	return e.Kind.Error()
}

func (e *VerificationError) Is(target error) bool { return e.Kind == target }
func (e *VerificationError) Unwrap() error        { return e.Cause }

func malformed(source SignatureSource, cause error) error {
	kind := ErrMalformedHeader
	if source == SignatureSourceQuery {
		kind = ErrMalformedQuery
	}
	return &VerificationError{Kind: kind, Source: source, Cause: cause}
}
