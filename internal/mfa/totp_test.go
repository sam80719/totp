package mfa

import (
	"encoding/base32"
	"testing"
	"time"
)

// RFC 6238 附錄 B 的 SHA1 測試向量（取末 6 位）。
func TestRFC6238Vectors(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, c := range cases {
		got, err := CodeAt(secret, time.Unix(c.unix, 0))
		if err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("t=%d: got %s want %s", c.unix, got, c.want)
		}
	}
}

func TestVerifySkewAndReplay(t *testing.T) {
	secret, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	cur := now.Unix() / Period

	code, _ := CodeAt(secret, now)
	step, ok := Verify(secret, code, 0, now)
	if !ok || step != cur {
		t.Fatalf("current code should verify, ok=%v step=%d", ok, step)
	}
	// 重放：同一 step 已用過
	if _, ok := Verify(secret, code, step, now); ok {
		t.Fatal("replayed code must be rejected")
	}
	// 前一個時間窗（時鐘慢 30 秒）可接受
	prev, _ := CodeAt(secret, now.Add(-Period*time.Second))
	if _, ok := Verify(secret, prev, 0, now); !ok {
		t.Fatal("previous step within skew should verify")
	}
	// 超出容許範圍
	old, _ := CodeAt(secret, now.Add(-3*Period*time.Second))
	if _, ok := Verify(secret, old, 0, now); ok {
		t.Fatal("code outside skew must be rejected")
	}
	if _, ok := Verify(secret, "12345", 0, now); ok {
		t.Fatal("wrong length must be rejected")
	}
}

func TestProvisioningURI(t *testing.T) {
	u := ProvisioningURI("My App", "alice", "JBSWY3DPEHPK3PXP")
	want := "otpauth://totp/My%20App:alice?algorithm=SHA1&digits=6&issuer=My+App&period=30&secret=JBSWY3DPEHPK3PXP"
	if u != want {
		t.Fatalf("got %s", u)
	}
}
