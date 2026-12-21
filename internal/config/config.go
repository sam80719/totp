package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
)

type Config struct {
	ListenAddr   string
	DBDSN        string
	EncKey       []byte // 32 bytes, AES-256
	TOTPIssuer   string
	CookieSecure bool
}

func Load() (*Config, error) {
	c := &Config{
		ListenAddr: getenv("LISTEN_ADDR", ":8080"),
		DBDSN:      os.Getenv("DB_DSN"),
		TOTPIssuer: getenv("TOTP_ISSUER", "MemberDemo"),
	}
	if c.DBDSN == "" {
		return nil, errors.New("DB_DSN is required")
	}
	raw := os.Getenv("ENC_KEY")
	if raw == "" {
		return nil, errors.New("ENC_KEY is required (base64 of 32 random bytes, e.g. `openssl rand -base64 32`)")
	}
	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("ENC_KEY must be base64 of exactly 32 bytes")
	}
	c.EncKey = key
	c.CookieSecure, _ = strconv.ParseBool(getenv("COOKIE_SECURE", "false"))
	return c, nil
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
