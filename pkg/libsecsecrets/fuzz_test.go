// Package libsecsecrets fuzz tests for untrusted key, ciphertext, and Windows path parsers.
package libsecsecrets

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func FuzzParseKeyBytes(f *testing.F) {
	f.Add([]byte(strings.Repeat("a", 64)))
	f.Add([]byte(strings.Repeat("r", 32)))
	f.Add([]byte(strings.Repeat("r", 32) + "\r\n"))
	f.Add([]byte(strings.Repeat("r", 32) + "\n"))
	f.Add([]byte(""))
	f.Add([]byte("short"))
	f.Add(append(bytes.Repeat([]byte{0x00, 0x0a}, 16), '\n'))
	f.Add(bytes.Repeat([]byte("z"), 64))

	f.Fuzz(func(t *testing.T, data []byte) {
		key, err := parseKeyBytes(data, "bytes")
		if err == nil && len(key) != 32 {
			t.Fatalf("parseKeyBytes succeeded with non-32-byte key: len=%d", len(key))
		}
	})
}

func FuzzDecryptBytesWithAAD(f *testing.F) {
	key, err := hex.DecodeString(strings.Repeat("a", 64))
	if err != nil {
		f.Fatalf("decode seed key: %v", err)
	}
	validCT, err := EncryptBytesWithAAD(context.Background(), []byte("seed-secret"), key, []byte("aad"))
	if err != nil {
		f.Fatalf("encrypt seed: %v", err)
	}
	f.Add(validCT, []byte("aad"))
	f.Add([]byte("v1:gcm:"), []byte(nil))
	f.Add([]byte("v2:gcm:AAAA"), []byte(nil))
	f.Add([]byte("not-base64!!!"), []byte(nil))
	f.Add([]byte(""), []byte(nil))

	f.Fuzz(func(t *testing.T, encoded, aad []byte) {
		out, err := DecryptBytesWithAAD(context.Background(), encoded, key, aad)
		if err == nil {
			ZeroBuffer(out)
		}
	})
}

func FuzzNormalizeWindowsPath(f *testing.F) {
	f.Add(`C:\Users\Public\key.txt`)
	f.Add(`\\?\C:\Temp\key.txt`)
	f.Add(`\\?\UNC\server\share\temp\key.txt`)
	f.Add(`\\.\C:/TMP//key.txt\`)
	f.Add("")
	f.Add(`\\\\`)

	f.Fuzz(func(t *testing.T, raw string) {
		once := normalizeWindowsPath(raw)
		twice := normalizeWindowsPath(once)
		if once != twice {
			t.Fatalf("normalizeWindowsPath not idempotent: %q -> %q -> %q", raw, once, twice)
		}
		// Never panic on arbitrary input inside isInsecureWindowsPath either.
		_ = isInsecureWindowsPath(once, []string{`C:\Temp`})
	})
}

func FuzzEncryptDecryptRoundTrip(f *testing.F) {
	key, err := hex.DecodeString(strings.Repeat("a", 64))
	if err != nil {
		f.Fatalf("decode seed key: %v", err)
	}
	f.Add([]byte("secret-value"), []byte("host:user"))
	f.Add([]byte(""), []byte(""))
	f.Add([]byte{0x00, 0xff, 0x0a, 0x0d}, []byte{0x01, 0x02})

	f.Fuzz(func(t *testing.T, plain, aad []byte) {
		ct, err := EncryptBytesWithAAD(context.Background(), plain, key, aad)
		if err != nil {
			t.Fatalf("EncryptBytesWithAAD failed: %v", err)
		}
		if !IsEncryptedBytes(ct) {
			t.Fatalf("EncryptBytesWithAAD output missing v1:gcm: prefix: %q", ct)
		}
		got, err := DecryptBytesWithAAD(context.Background(), ct, key, aad)
		if err != nil {
			t.Fatalf("DecryptBytesWithAAD round-trip failed: %v", err)
		}
		defer ZeroBuffer(got)
		if !bytes.Equal(got, plain) {
			t.Fatalf("round-trip mismatch: got %x, want %x", got, plain)
		}

		// Mutating AAD must fail authentication.
		badAAD := append([]byte(nil), aad...)
		badAAD = append(badAAD, 0x01)
		if leaked, derr := DecryptBytesWithAAD(context.Background(), ct, key, badAAD); derr == nil {
			ZeroBuffer(leaked)
			t.Fatal("DecryptBytesWithAAD unexpectedly succeeded with modified AAD")
		}

		// Flipping a real decoded payload byte must fail authentication.
		rawB64 := ct[len(EncryptedPrefix):]
		raw, err := base64.StdEncoding.DecodeString(string(rawB64))
		if err != nil {
			t.Fatalf("decode ciphertext base64: %v", err)
		}
		raw[len(raw)-1] ^= 0x01
		tampered := append([]byte(EncryptedPrefix), []byte(base64.StdEncoding.EncodeToString(raw))...)
		if leaked, derr := DecryptBytesWithAAD(context.Background(), tampered, key, aad); derr == nil {
			ZeroBuffer(leaked)
			t.Fatal("DecryptBytesWithAAD unexpectedly succeeded with tampered ciphertext")
		}
	})
}

func FuzzIsEncryptedConsistency(f *testing.F) {
	f.Add([]byte("v1:gcm:AAAA"))
	f.Add([]byte("  v1:gcm:AAAA \n"))
	f.Add([]byte("v1:gcm:"))
	f.Add([]byte("v2:gcm:AAAA"))
	f.Add([]byte("plain-text"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		if gotB, gotS := IsEncryptedBytes(data), IsEncrypted(string(data)); gotB != gotS {
			t.Fatalf("IsEncryptedBytes (%t) != IsEncrypted (%t) for %q", gotB, gotS, data)
		}
		// Standard Base64 never contains ':', so hasVersionPrefix must always return false.
		b64 := []byte(base64.StdEncoding.EncodeToString(data))
		if hasVersionPrefix(b64) {
			t.Fatalf("hasVersionPrefix misclassified standard Base64 %q", b64)
		}
	})
}
