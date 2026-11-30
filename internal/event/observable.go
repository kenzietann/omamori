package event

import (
	"encoding/hex"
	"net/netip"
	"strings"
)

// Preserve exact identifiers in evidence fields used for joins. Other values take
// the usual sanitizer path, even if a sender gave the field a trusted-looking name.
func ObservableValue(field, value string) (string, bool) {
	switch field {
	case "sha256", "file_hash", "hash", "rule_sha256", "indicator", "observable_value":
		if len(value) == 64 {
			if _, err := hex.DecodeString(value); err == nil {
				return strings.ToLower(value), true
			}
		}
	}
	switch field {
	case "address", "indicator", "observable_value":
		if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" {
			return ip.Unmap().String(), true
		}
		if prefix, err := netip.ParsePrefix(value); err == nil {
			return prefix.Masked().String(), true
		}
	}
	return "", false
}
