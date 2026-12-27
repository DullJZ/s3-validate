package s3validate

import (
	"context"
	"strconv"
	"testing"
)

func benchmarkCredentials(n int) map[string]string {
	credentials := make(map[string]string, n)
	for i := 0; i < n; i++ {
		credentials["key-"+strconv.Itoa(i)] = "example-secret"
	}
	return credentials
}

func BenchmarkCredentialStoreSecretKey(b *testing.B) {
	for _, n := range []int{1, 100, 1000, 10000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			store, err := NewCredentialStore(benchmarkCredentials(n))
			if err != nil {
				b.Fatal(err)
			}
			key := "key-" + strconv.Itoa(n-1)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := store.SecretKey(context.Background(), key); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkCredentialStoreParallel(b *testing.B) {
	store, err := NewCredentialStore(benchmarkCredentials(1000))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := store.SecretKey(context.Background(), "key-999"); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

func BenchmarkCredentialStoreReplace(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			input := benchmarkCredentials(n)
			var store CredentialStore
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := store.Replace(input); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
