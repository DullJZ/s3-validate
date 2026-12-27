package s3validate

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// extractSignatureData extracts signature components from the request.
func extractSignatureData(r *http.Request) (SignatureSource, signatureData, error) {
	if auth := r.Header.Get("Authorization"); auth != "" {
		data, err := parseAuthorizationHeader(auth)
		if err != nil {
			return SignatureSourceHeader, signatureData{}, err
		}
		data.PayloadHash, err = payloadHashFromHeader(r.Header)
		if err != nil {
			return SignatureSourceHeader, signatureData{}, err
		}
		data.AmzDate = headerOrSingle(r.Header, "x-amz-date")
		if data.AmzDate == "" {
			return SignatureSourceHeader, signatureData{}, fmt.Errorf("%w: missing X-Amz-Date header", ErrInvalidDate)
		}
		return SignatureSourceHeader, data, nil
	}

	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return SignatureSourceQuery, signatureData{}, fmt.Errorf("%w: %w", ErrMalformedQuery, err)
	}
	if q.Has("X-Amz-Signature") || q.Has("X-Amz-Algorithm") || q.Has("X-Amz-Credential") {
		data, err := parsePresignQuery(q)
		return SignatureSourceQuery, data, err
	}

	return SignatureSourceHeader, signatureData{}, ErrMissingSignature
}

// parseAuthorizationHeader parses the Authorization header for signature components.
func parseAuthorizationHeader(header string) (signatureData, error) {
	if !strings.HasPrefix(header, Algorithm+" ") {
		return signatureData{}, errors.New("s3validate: unsupported authorization algorithm")
	}

	segments := strings.Split(header[len(Algorithm)+1:], ",")
	data := signatureData{}

	for _, segment := range segments {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			continue
		}
		kv := strings.SplitN(segment, "=", 2)
		if len(kv) != 2 {
			return signatureData{}, fmt.Errorf("s3validate: malformed authorization component %q", segment)
		}
		key := kv[0]
		value := strings.Trim(kv[1], "\"")
		switch key {
		case "Credential":
			data.Credential = value
		case "SignedHeaders":
			if value == "" {
				return signatureData{}, errors.New("s3validate: empty SignedHeaders")
			}
			data.SignedHeaders = strings.Split(value, ";")
		case "Signature":
			data.Signature = value
		}
	}

	if data.Credential == "" || len(data.SignedHeaders) == 0 || data.Signature == "" {
		return signatureData{}, errors.New("s3validate: missing fields in authorization header")
	}
	sigBytes, err := hex.DecodeString(data.Signature)
	if err != nil {
		return signatureData{}, fmt.Errorf("s3validate: invalid signature encoding: %w", err)
	}
	data.SignatureBytes = sigBytes
	return data, nil
}

// parsePresignQuery parses signature components from presigned URL query parameters.
func parsePresignQuery(q url.Values) (signatureData, error) {
	for _, key := range []string{"X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires", "X-Amz-SignedHeaders", "X-Amz-Signature"} {
		values := q[key]
		if len(values) != 1 || values[0] == "" {
			kind := ErrMalformedQuery
			switch key {
			case "X-Amz-Date":
				kind = ErrInvalidDate
			case "X-Amz-Expires":
				kind = ErrInvalidExpires
			}
			return signatureData{}, fmt.Errorf("%w: expected exactly one non-empty %s", kind, key)
		}
	}
	if q.Get("X-Amz-Algorithm") != Algorithm {
		return signatureData{}, errors.New("s3validate: unsupported X-Amz-Algorithm")
	}
	expires, err := parsePresignExpires(q.Get("X-Amz-Expires"))
	if err != nil {
		return signatureData{}, err
	}

	sigBytes, err := hex.DecodeString(q.Get("X-Amz-Signature"))
	if err != nil || len(sigBytes) != sha256.Size {
		return signatureData{}, errors.New("s3validate: invalid X-Amz-Signature encoding or length")
	}

	payloadHash := q.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		payloadHash = "UNSIGNED-PAYLOAD"
	}

	return signatureData{
		Credential:     q.Get("X-Amz-Credential"),
		SignedHeaders:  strings.Split(q.Get("X-Amz-SignedHeaders"), ";"),
		SignatureBytes: sigBytes,
		PayloadHash:    payloadHash,
		AmzDate:        q.Get("X-Amz-Date"),
		Expires:        expires,
	}, nil
}

func parsePresignExpires(value string) (time.Duration, error) {
	const maxExpires = 7 * 24 * 60 * 60
	seconds, err := strconv.ParseUint(value, 10, 32)
	if err != nil || seconds == 0 || seconds > maxExpires {
		return 0, fmt.Errorf("%w: X-Amz-Expires must be an integer from 1 to 604800 seconds", ErrInvalidExpires)
	}
	return time.Duration(seconds) * time.Second, nil
}

// parseCredentialScope parses the credential string into its components.
func parseCredentialScope(credential string) (accessKey, date, region, svc, term string, err error) {
	parts := strings.Split(credential, "/")
	if len(parts) != 5 {
		return "", "", "", "", "", fmt.Errorf("s3validate: invalid credential scope %q", credential)
	}
	return parts[0], parts[1], parts[2], parts[3], parts[4], nil
}

// headerOrSingle returns a header value, joining multiple values with commas.
func headerOrSingle(h http.Header, key string) string {
	values := h.Values(key)
	if len(values) == 0 {
		return ""
	}
	if len(values) > 1 {
		// Multiple headers are concatenated with commas per SigV4 docs.
		return strings.Join(values, ",")
	}
	return values[0]
}

// payloadHashFromHeader extracts HashedPayload independently of SignedHeaders.
func payloadHashFromHeader(h http.Header) (string, error) {
	values := h.Values("x-amz-content-sha256")
	if len(values) == 0 {
		return "UNSIGNED-PAYLOAD", nil
	}
	if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
		return "", errors.New("s3validate: expected one non-empty X-Amz-Content-Sha256 header")
	}
	return strings.TrimSpace(values[0]), nil
}

// buildStringToSign constructs the string that will be signed.
func buildStringToSign(amzDate, credScope, canonicalHash string) string {
	return strings.Join([]string{
		Algorithm,
		amzDate,
		credScope,
		canonicalHash,
	}, "\n")
}

// deriveSigningKey derives the signing key from the secret and scope components.
func deriveSigningKey(secret, scopeDate, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), scopeDate)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	return kSigning
}

// hmacSHA256 computes HMAC-SHA256 of data using the given key.
func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}
