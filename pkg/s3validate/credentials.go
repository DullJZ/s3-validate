package s3validate

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
)

// CredentialStore is a concurrent in-memory CredentialsProvider. Its zero value
// is an empty store. Share a pointer between verifiers to share updates; never
// copy a store after first use.
type CredentialStore struct {
	mu       sync.Mutex // serializes writers; published maps are immutable
	snapshot atomic.Pointer[credentialSnapshot]
}

type credentialSnapshot struct {
	credentials map[string]string
}

var _ CredentialsProvider = (*CredentialStore)(nil)

// NewCredentialStore copies the supplied credentials into an independent store.
// A nil or empty map denies all lookups.
func NewCredentialStore(credentials map[string]string) (*CredentialStore, error) {
	s := &CredentialStore{}
	if err := s.Replace(credentials); err != nil {
		return nil, err
	}
	return s, nil
}

func validCredential(accessKey, secretKey string) bool {
	return accessKey != "" && secretKey != "" &&
		!strings.ContainsAny(accessKey, "\r\n") && !strings.ContainsAny(secretKey, "\r\n")
}

// current returns a read-only view. A lookup already in progress may finish
// against the previous snapshot after an update.
func (s *CredentialStore) current() map[string]string {
	if s != nil {
		if snapshot := s.snapshot.Load(); snapshot != nil {
			return snapshot.credentials
		}
	}
	return nil
}

// SecretKey looks up a single access key without acquiring the writer lock.
func (s *CredentialStore) SecretKey(_ context.Context, accessKey string) (string, error) {
	if s == nil {
		return "", ErrConfiguration
	}
	secretKey, ok := s.current()[accessKey]
	if !ok {
		return "", ErrInvalidAccessKey
	}
	return secretKey, nil
}

// Set adds a credential or rotates its secret.
func (s *CredentialStore) Set(accessKey, secretKey string) error {
	if s == nil {
		return ErrConfiguration
	}
	if !validCredential(accessKey, secretKey) {
		return ErrInvalidCredential
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.current()
	if current[accessKey] == secretKey {
		return nil
	}
	next := make(map[string]string, len(current)+1)
	maps.Copy(next, current)
	next[accessKey] = secretKey
	s.snapshot.Store(&credentialSnapshot{credentials: next})
	return nil
}

// Delete removes a credential and reports whether it existed.
func (s *CredentialStore) Delete(accessKey string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.current()
	if _, ok := current[accessKey]; !ok {
		return false
	}
	next := maps.Clone(current)
	delete(next, accessKey)
	s.snapshot.Store(&credentialSnapshot{credentials: next})
	return true
}

// Replace atomically publishes a validated copy of credentials. Do not mutate
// the input map during this call. Invalid input leaves the store unchanged.
func (s *CredentialStore) Replace(credentials map[string]string) error {
	if s == nil {
		return ErrConfiguration
	}
	next := make(map[string]string, len(credentials))
	for key, secret := range credentials {
		if !validCredential(key, secret) {
			return ErrInvalidCredential
		}
		next[key] = secret
	}
	s.mu.Lock()
	s.snapshot.Store(&credentialSnapshot{credentials: next})
	s.mu.Unlock()
	return nil
}

// Has reports whether accessKey is present.
func (s *CredentialStore) Has(accessKey string) bool {
	_, ok := s.current()[accessKey]
	return ok
}

// Len returns the number of credentials in the current snapshot.
func (s *CredentialStore) Len() int { return len(s.current()) }

// String omits both access keys and secrets.
func (s *CredentialStore) String() string {
	return fmt.Sprintf("CredentialStore{count:%d}", s.Len())
}

// GoString also redacts credentials when formatted with %#v.
func (s *CredentialStore) GoString() string { return s.String() }
