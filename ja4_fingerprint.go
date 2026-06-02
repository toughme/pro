package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// ComputeJA4 builds a JA4-style TLS client fingerprint from ClientHelloInfo.
// JA4 format: t{version}{sni}{cipher_count}{ext_count}{alpn}_{cipher_hash}_{ext_hash}
func (fp *JA3Fingerprinter) ComputeJA4(info *ClientHelloInfo) string {
	if info == nil {
		return ""
	}

	tlsVer := ja4TLSVersion(info.TLSVersion)
	sniIndicator := "i"
	if info.ServerName != "" {
		sniIndicator = "d"
	}

	cipherCount := len(info.CipherSuites)
	if cipherCount > 99 {
		cipherCount = 99
	}
	extCount := len(info.Extensions)
	if extCount > 99 {
		extCount = 99
	}

	alpn := ja4ALPN(info.ALPNProtocols)

	cipherStr := ja4SortedHex(info.CipherSuites, 4)
	extStr := ja4SortedHex(info.Extensions, 4)

	cipherHash := truncateHash(sha256Hex(cipherStr), 12)
	extHash := truncateHash(sha256Hex(extStr), 12)

	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s",
		tlsVer, sniIndicator, cipherCount, extCount, alpn, cipherHash, extHash)
}

func ja4TLSVersion(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	default:
		return "00"
	}
}

func ja4ALPN(protocols []string) string {
	if len(protocols) == 0 {
		return "00"
	}
	first := protocols[0]
	if len(first) >= 2 {
		return strings.ToLower(first[:2])
	}
	if len(first) == 1 {
		return strings.ToLower(first) + "0"
	}
	return "00"
}

func ja4SortedHex(vals []uint16, width int) string {
	sorted := append([]uint16(nil), vals...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	parts := make([]string, len(sorted))
	for i, v := range sorted {
		parts[i] = fmt.Sprintf("%0*x", width, v)
	}
	return strings.Join(parts, ",")
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func truncateHash(hash string, n int) string {
	if len(hash) <= n {
		return hash
	}
	return hash[:n]
}

// enrichWithJA4 adds JA4 to fingerprint result when missing.
func (fp *JA3Fingerprinter) enrichWithJA4(result *FingerprintResult, info *ClientHelloInfo) {
	if result == nil || info == nil {
		return
	}
	ja4 := fp.ComputeJA4(info)
	if ja4 == "" {
		return
	}
	result.JA4 = ja4
	result.JA4Hash = truncateHash(sha256Hex(ja4), 12)
}

// Extend FingerprintResult in ja3_fingerprint.go - I need to add JA4 fields there