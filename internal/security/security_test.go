package security

import (
	"bytes"
	"crypto/rand"
	"regexp"
	"testing"
)

func TestCipherRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := c.Encrypt([]byte("JBSWY3DPEHPK3PXP"))
	enc2, _ := c.Encrypt([]byte("JBSWY3DPEHPK3PXP"))
	if bytes.Equal(enc, enc2) {
		t.Fatal("nonce must make ciphertexts differ")
	}
	got, err := c.Decrypt(enc)
	if err != nil || string(got) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("round trip failed: %v %q", err, got)
	}
	enc[len(enc)-1] ^= 1
	if _, err := c.Decrypt(enc); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
}

func TestRecoveryCodeFormat(t *testing.T) {
	re := regexp.MustCompile(`^[A-Z2-7]{5}-[A-Z2-7]{5}$`)
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		c := NewRecoveryCode()
		if !re.MatchString(c) || seen[c] {
			t.Fatalf("bad or duplicate code %q", c)
		}
		seen[c] = true
		if NormalizeRecoveryCode(" "+toLower(c)+" ") != c[:5]+c[6:] {
			t.Fatal("normalize failed")
		}
	}
}

func toLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
