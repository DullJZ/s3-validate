package s3validate

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" // Required by the legacy S3 Signature Version 2 protocol.
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (v *Verifier) verifyV2(ctx context.Context, r *http.Request, q url.Values, source SignatureSource) (*Result, error) {
	var accessKey, signature, date string
	if source == SignatureSourceQuery {
		for _, key := range []string{"AWSAccessKeyId", "Signature"} {
			if len(q[key]) != 1 || q.Get(key) == "" {
				return nil, malformed(source, fmt.Errorf("s3validate: expected one non-empty %s", key))
			}
		}
		accessKey, signature, date = q.Get("AWSAccessKeyId"), q.Get("Signature"), q.Get("Expires")
		expires, err := strconv.ParseUint(date, 10, 63)
		if len(q["Expires"]) != 1 || err != nil {
			return nil, &VerificationError{Kind: ErrInvalidExpires, Source: source, Cause: errors.New("s3validate: expected a Unix timestamp in Expires")}
		}
		if v.now().Unix() >= int64(expires) {
			return nil, &VerificationError{Kind: ErrExpired, Source: source}
		}
	} else {
		var ok bool
		accessKey, signature, ok = strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "AWS "), ":")
		if !ok || accessKey == "" || strings.TrimSpace(accessKey) != accessKey {
			return nil, malformed(source, ErrMalformedHeader)
		}
		date = r.Header.Get("Date")
		timestamp := date
		if r.Header.Values("X-Amz-Date") != nil {
			// x-amz-date is already included in the canonical Amazon headers.
			timestamp, date = r.Header.Get("X-Amz-Date"), ""
		}
		signedAt, err := http.ParseTime(timestamp)
		if err != nil {
			// AWS's SigV2 examples use numeric zone offsets instead of GMT.
			signedAt, err = time.Parse(time.RFC1123Z, timestamp)
		}
		if err != nil || len(r.Header.Values("Date")) > 1 || len(r.Header.Values("X-Amz-Date")) > 1 {
			return nil, &VerificationError{Kind: ErrInvalidDate, Source: source, Cause: err}
		}
		now, skew := v.now(), v.clockSkew()
		if signedAt.Before(now.Add(-skew)) || signedAt.After(now.Add(skew)) {
			return nil, &VerificationError{Kind: ErrClockSkew, Source: source}
		}
	}
	provided, err := base64.StdEncoding.Strict().DecodeString(signature)
	if err != nil || len(provided) != sha1.Size || strings.ContainsAny(signature, "\r\n") {
		return nil, malformed(source, errors.New("s3validate: invalid SigV2 signature encoding"))
	}
	if len(r.Header.Values("Content-MD5")) > 1 || len(r.Header.Values("Content-Type")) > 1 {
		return nil, malformed(source, errors.New("s3validate: ambiguous content headers"))
	}
	resource, err := v.canonicalResourceV2(r, q)
	if err != nil {
		return nil, malformed(SignatureSourceQuery, err)
	}
	secret, err := v.secretKey(ctx, accessKey, source)
	if err != nil {
		return nil, err
	}
	headers, names := canonicalAmzHeadersV2(r.Header)
	text := strings.Join([]string{r.Method, r.Header.Get("Content-MD5"), r.Header.Get("Content-Type"), date, headers + resource}, "\n")
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write([]byte(text))
	if !hmac.Equal(mac.Sum(nil), provided) {
		return nil, &VerificationError{Kind: ErrSignatureMismatch, Source: source}
	}
	return &Result{AccessKey: accessKey, SignatureSource: source, SignatureVersion: 2, SignedHeaders: names}, nil
}

func canonicalAmzHeadersV2(h http.Header) (string, []string) {
	var names []string
	values := make(map[string][]string)
	for name, list := range h {
		name = strings.ToLower(name)
		if !strings.HasPrefix(name, "x-amz-") {
			continue
		}
		names = append(names, name)
		for _, value := range list {
			values[name] = append(values[name], strings.TrimSpace(value))
		}
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		b.WriteString(name + ":" + strings.Join(values[name], ",") + "\n")
	}
	return b.String(), names
}

// SigV2 signs the escaped path and only S3 subresources and response overrides.
// Ordinary listing filters and the authentication parameters are not included.
func (v *Verifier) canonicalResourceV2(r *http.Request, q url.Values) (string, error) {
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	if v.SigV2Bucket != nil {
		if bucket := v.SigV2Bucket(r); bucket != "" {
			path = "/" + bucket + path
		}
	}
	var keys []string
	for key, values := range q {
		switch key {
		case "acl", "accelerate", "analytics", "cors", "delete", "inventory", "legal-hold", "lifecycle", "location", "logging",
			"metrics", "notification", "object-lock", "partNumber", "policy", "replication", "requestPayment", "restore", "retention",
			"tagging", "torrent", "uploadId", "uploads", "versionId", "versioning", "versions", "website",
			"response-cache-control", "response-content-disposition", "response-content-encoding", "response-content-language", "response-content-type", "response-expires":
			if len(values) != 1 {
				return "", fmt.Errorf("s3validate: repeated subresource %s", key)
			}
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return path, nil
	}
	sort.Strings(keys)
	for i, key := range keys {
		if value := q.Get(key); value != "" {
			keys[i] += "=" + value
		}
	}
	return path + "?" + strings.Join(keys, "&"), nil
}
