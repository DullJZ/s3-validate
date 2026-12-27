# s3-validate

[中文](README-zh.md) | English

`s3-validate` is a tiny Golang package that helps services verify incoming Amazon S3 requests signed with Signature Version 4. It works with both header-based signatures and pre-signed URLs, making it suitable for APIs that need to authenticate uploads or downloads initiated by clients.

## Features

- ✅ Validates AWS Signature V4 for S3 REST requests
- ✅ Supports both Authorization headers and pre-signed query parameters
- ✅ Accepts custom credential providers so you can plug in key stores or databases
- ✅ Enforces configurable clock-skew limits and presigned URL expiration windows

## Installation

```bash
go get github.com/DullJZ/s3-validate/pkg/s3validate
```

## Quick Start

Set `S3_ACCESS_KEY` and `S3_SECRET_KEY` in the environment before running this example.

```go
package main

import (
    "errors"
    "log"
    "net/http"
    "os"

    "github.com/DullJZ/s3-validate/pkg/s3validate"
)

func main() {
    store, err := s3validate.NewCredentialStore(map[string]string{
        os.Getenv("S3_ACCESS_KEY"): os.Getenv("S3_SECRET_KEY"),
    })
    if err != nil {
        log.Fatal(err)
    }
    verifier := &s3validate.Verifier{Credentials: store}

    http.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
        result, err := verifier.Verify(r.Context(), r)
        if err != nil {
            if errors.Is(err, s3validate.ErrCredentialsProvider) || errors.Is(err, s3validate.ErrConfiguration) {
                http.Error(w, "Internal error", http.StatusInternalServerError)
                return
            }
            http.Error(w, "Access denied", http.StatusForbidden)
            return
        }

        // You can access the verified identity information
        log.Printf("Authenticated request from access key: %s, region: %s",
            result.AccessKey, result.ScopeRegion)

        w.WriteHeader(http.StatusOK)
    })

    log.Fatal(http.ListenAndServe(":8080", nil))
}
```

Use `errors.Is` to match `ErrExpired`, `ErrClockSkew`, or `ErrSignatureMismatch`, and `errors.As` to inspect `Kind` and `Source` on `*s3validate.VerificationError`. Providers should return or wrap `ErrInvalidAccessKey` for unknown keys; other lookup errors become `ErrCredentialsProvider`. Do not send raw diagnostic errors to clients.

### In-memory credentials

`NewCredentialStore(map[string]string) (*CredentialStore, error)` creates an independent store each time. To share updates, explicitly assign the same `*CredentialStore` to multiple verifiers. Its `SecretKey(ctx, ak)` method implements `CredentialsProvider` and returns `ErrInvalidAccessKey` for unknown keys.

- `Set(ak, sk string) error` adds a key or rotates its secret. `Delete(ak string) bool` reports whether it removed a key.
- `Replace(map[string]string) error` atomically replaces all credentials. A zero-value `CredentialStore` or a nil or empty map passed to the constructor or `Replace` denies all requests.
- `Has(string) bool` checks for an access key. `Len() int` counts credentials.

Access keys and secrets must be nonempty and contain neither `\r` nor `\n`. The constructor, `Set`, and `Replace` return `ErrInvalidCredential` for invalid input without changing any existing snapshot. The constructor and `Replace` copy the input map; do not mutate it during the copy.

Reads can run concurrently with updates. Each lookup sees one complete snapshot; in-flight lookups may finish using the previous snapshot.

### Customising behaviour

- **Allowed clock skew** — override `Verifier.AllowedClockSkew` (defaults to 5 minutes).
- **Custom clock source** — set `Verifier.Now` for deterministic tests.

### Legacy S3 SigV2 (off by default)

Set `AllowSigV2 bool` to `true` on `Verifier` to accept inbound SigV2 requests. `Authorization` header signatures use `Date` or `x-amz-date`; presigned URLs use `Expires` as an absolute Unix timestamp in seconds.

Leave `SigV2Bucket func(*http.Request) string` nil for path-style requests. For virtual-hosted requests, return the bucket name from trusted routing data. The verifier never retries failed SigV4 verification as SigV2. SigV2 verification does not validate the request body.

## Project Structure

```
pkg/s3validate/     - Core library code (import this)
internal/testutil/  - Internal test utilities
test/              - Comprehensive test suite
```

## Testing

The project includes two comprehensive test suites:

1. **Core verification tests** - Using fixtures from AWS documentation
2. **AWS SDK compatibility tests** - Validates 100% compatibility with AWS SDK v2

Run all tests:
```bash
go test ./...
go test -race ./...
go test -run '^$' -bench CredentialStore -benchmem ./...
```

All tests pass, confirming the library produces identical results to AWS official implementation.

## License

MIT
