// Package mfa 實作 RFC 6238 TOTP（HMAC-SHA1、6 位數、30 秒），只使用標準函式庫。
package mfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

const (
	Period     = 30
	Digits     = 6
	Skew       = 1  // 容許前後各一個 time-step（±30 秒）的時鐘誤差
	SecretSize = 20 // 160 bits，RFC 4226 建議值
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret 產生新的 base32 secret（Authenticator App 使用的格式）。
func NewSecret() (string, error) {
	b := make([]byte, SecretSize)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b32.EncodeToString(b), nil
}

func decodeSecret(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.ReplaceAll(secret, " ", ""))
	s = strings.TrimRight(s, "=")
	return b32.DecodeString(s)
}

// hotp 依 RFC 4226 計算指定 counter 的驗證碼。
func hotp(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[off])&0x7f)<<24 |
		uint32(sum[off+1])<<16 |
		uint32(sum[off+2])<<8 |
		uint32(sum[off+3])
	return fmt.Sprintf("%0*d", Digits, bin%1_000_000)
}

// CodeAt 產生指定時間的驗證碼。
func CodeAt(secret string, t time.Time) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	return hotp(key, uint64(t.Unix()/Period)), nil
}

// Verify 驗證 6 位數驗證碼，回傳吻合的 time-step。
// 只接受 step > lastStep 的驗證碼，同一組碼不能被重複使用（防重放）。
func Verify(secret, code string, lastStep int64, now time.Time) (step int64, ok bool) {
	if len(code) != Digits {
		return 0, false
	}
	key, err := decodeSecret(secret)
	if err != nil {
		return 0, false
	}
	cur := now.Unix() / Period
	for d := int64(-Skew); d <= Skew; d++ {
		s := cur + d
		if s <= lastStep || s < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(hotp(key, uint64(s))), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

// ProvisioningURI 回傳 otpauth:// URI（給 Authenticator App 掃描）。
func ProvisioningURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(Digits))
	q.Set("period", fmt.Sprint(Period))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// QRCodeDataURI 產生 QR code PNG 的 data URI，直接放進 <img src>。
func QRCodeDataURI(issuer, account, secret string) (string, error) {
	png, err := qrcode.Encode(ProvisioningURI(issuer, account, secret), qrcode.Medium, 240)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), nil
}
