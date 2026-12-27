package s3validate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCredentialStoreLifecycle(t *testing.T) {
	ctx := context.Background()
	var store CredentialStore
	check := func(key, want string) {
		t.Helper()
		got, err := store.SecretKey(ctx, key)
		if want == "" {
			if got != "" || !errors.Is(err, ErrInvalidAccessKey) || store.Has(key) {
				t.Fatalf("expected missing key %q, got error %v", key, err)
			}
		} else if err != nil || got != want || !store.Has(key) {
			t.Fatalf("lookup failed for %q: %v", key, err)
		}
	}
	check("first", "")
	if err := store.Set("first", "original"); err != nil {
		t.Fatal(err)
	}
	check("first", "original")
	if err := store.Set("second", "other"); err != nil {
		t.Fatal(err)
	}
	if err := store.Set("first", "rotated"); err != nil {
		t.Fatal(err)
	}
	check("first", "rotated")
	check("second", "other")
	if store.Len() != 2 || !store.Delete("second") || store.Delete("second") || store.Len() != 1 {
		t.Fatal("unexpected count or deletion result")
	}
	check("second", "")
	check("first", "rotated")
	if err := store.Replace(map[string]string{"third": "replacement"}); err != nil {
		t.Fatal(err)
	}
	check("first", "")
	check("third", "replacement")
	for _, empty := range []map[string]string{nil, {}} {
		if err := store.Replace(empty); err != nil {
			t.Fatal(err)
		}
		check("third", "")
		if store.Len() != 0 {
			t.Fatal("expected empty store")
		}
		if err := store.Set("third", "again"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCredentialStoreInputIsolation(t *testing.T) {
	input := map[string]string{"key": "before"}
	store, err := NewCredentialStore(input)
	if err != nil {
		t.Fatal(err)
	}
	input["key"] = "after"
	if got, err := store.SecretKey(context.Background(), "key"); err != nil || got != "before" {
		t.Fatal("constructor retained caller's map")
	}
	if err := store.Replace(input); err != nil {
		t.Fatal(err)
	}
	delete(input, "key")
	if got, err := store.SecretKey(context.Background(), "key"); err != nil || got != "after" {
		t.Fatal("Replace retained caller's map")
	}
}

func TestCredentialStoreValidationAndRedaction(t *testing.T) {
	store, err := NewCredentialStore(map[string]string{"private-access": "private-secret"})
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, store); got != "CredentialStore{count:1}" {
			t.Errorf("unexpected output for %s", format)
		}
	}
	for _, tc := range []struct{ key, secret string }{
		{"", "private-secret"}, {"private-access", ""},
		{"private-access\n", "private-secret"}, {"private-access\r", "private-secret"},
		{"private-access", "private-secret\r"}, {"private-access", "private-secret\n"},
	} {
		input := map[string]string{"new": "new-secret", tc.key: tc.secret}
		invalid, initErr := NewCredentialStore(input)
		if invalid != nil {
			t.Fatal("constructor returned invalid store")
		}
		for _, err := range []error{initErr, store.Set(tc.key, tc.secret), store.Replace(input)} {
			if !errors.Is(err, ErrInvalidCredential) || strings.Contains(err.Error(), "private-") {
				t.Fatal("expected redacted invalid credential error")
			}
		}
		if got, err := store.SecretKey(context.Background(), "private-access"); err != nil || got != "private-secret" || store.Len() != 1 {
			t.Fatal("invalid update changed the snapshot")
		}
	}
}

func TestCredentialStoreEmptyAndNil(t *testing.T) {
	r := testPresignedRequest(t, time.Hour)
	v := verifierAt(signedAt)
	store, err := NewCredentialStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	v.Credentials = store
	if _, err := v.Verify(r.Context(), r); !errors.Is(err, ErrInvalidAccessKey) {
		t.Fatalf("empty store: %v", err)
	}
	var missing *CredentialStore
	v.Credentials = missing
	var failure *VerificationError
	if _, err := v.Verify(r.Context(), r); !errors.As(err, &failure) || failure.Kind != ErrConfiguration {
		t.Fatalf("nil provider: %v", err)
	}
	if missing.Has("key") || missing.Delete("key") || missing.Len() != 0 || !errors.Is(missing.Set("key", "value"), ErrConfiguration) || !errors.Is(missing.Replace(nil), ErrConfiguration) {
		t.Fatal("unexpected nil store behavior")
	}
}

func TestCredentialStoreConcurrentWriters(t *testing.T) {
	var store CredentialStore
	const writers = 64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < writers; i++ {
		key := fmt.Sprintf("key-%d", i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := store.Set(key, "secret"); err != nil {
				t.Error(err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := store.Len(); got != writers {
		t.Fatalf("got %d keys, want %d", got, writers)
	}
}

func TestCredentialStoreConcurrentVerification(t *testing.T) {
	key, secret := testCredentials.AccessKeyID, testCredentials.SecretAccessKey
	initial := map[string]string{key: secret, "marker": "initial"}
	store, err := NewCredentialStore(initial)
	if err != nil {
		t.Fatal(err)
	}
	independent, err := NewCredentialStore(initial)
	if err != nil {
		t.Fatal(err)
	}
	v := verifierAt(signedAt)
	v.Credentials = store
	other := v
	other.Credentials = independent
	r := testPresignedRequest(t, time.Hour)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 200; j++ {
				if _, err := v.Verify(r.Context(), r); err != nil && !errors.Is(err, ErrInvalidAccessKey) && !errors.Is(err, ErrSignatureMismatch) {
					t.Error(err)
					return
				}
				if _, err := other.Verify(r.Context(), r); err != nil {
					t.Errorf("independent verifier: %v", err)
					return
				}
				// Check a single snapshot, not multiple lookups separated by writes.
				snapshot := store.current()
				if snapshot["marker"] != "initial" || (len(snapshot) != 1 && len(snapshot) != 2) {
					t.Error("observed a partial or invalid replacement")
					return
				}
			}
		}()
	}
	close(start)
	for i := 0; i < 300; i++ {
		if err := store.Set(key, "rotated"); err != nil {
			t.Error(err)
		}
		store.Delete(key)
		if err := store.Replace(map[string]string{"marker": "invalid", "bad": ""}); !errors.Is(err, ErrInvalidCredential) {
			t.Error("accepted invalid snapshot")
		}
		if err := store.Replace(initial); err != nil {
			t.Error(err)
		}
		if err := independent.Set("counter", fmt.Sprint(i)); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
}
