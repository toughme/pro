package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/url"
	"strings"
)

func lureEncKeyMaterial(cfg *Config) []byte {
	if cfg == nil || cfg.GetEncKey() == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(cfg.GetEncKey()))
	return sum[:]
}

// EncodeLureParamsEncrypted wraps EncodeLureQuerySuffix with optional AES-256-GCM (Pro enc_key).
func EncodeLureParamsEncrypted(cfg *Config, baseURL string, params map[string]string) string {
	if len(params) == 0 {
		return baseURL
	}
	key := lureEncKeyMaterial(cfg)
	if key == nil {
		return EncodeLureQuerySuffix(baseURL, params)
	}

	vals := url.Values{}
	for k, v := range params {
		if k == "o" || k == "rid" {
			continue
		}
		vals.Set(k, v)
	}
	if len(vals) == 0 {
		return baseURL
	}

	plain := vals.Encode()
	block, err := aes.NewCipher(key)
	if err != nil {
		return EncodeLureQuerySuffix(baseURL, params)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return EncodeLureQuerySuffix(baseURL, params)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return EncodeLureQuerySuffix(baseURL, params)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	blob := base64.RawURLEncoding.EncodeToString(sealed)

	sep := "?"
	if strings.Contains(baseURL, "?") {
		sep = "&"
	}
	return baseURL + sep + "e=" + blob
}

func DecodeLureParamsEncrypted(cfg *Config, enc string) (map[string]string, error) {
	key := lureEncKeyMaterial(cfg)
	if key == nil {
		return nil, fmt.Errorf("enc_key not configured")
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, err
	}
	vals, err := url.ParseQuery(string(plain))
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for k, v := range vals {
		if len(v) > 0 {
			out[k] = v[0]
		}
	}
	return out, nil
}

func StripURLQuery(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		if i := strings.Index(raw, "?"); i > 0 {
			return raw[:i]
		}
		return raw
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
