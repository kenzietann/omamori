package block

import "net/netip"

// cloudflare holds the addresses that Cloudflare connects from (https://www.cloudflare.com/ips/). A log that has
// these in the place of the visitors comes from a server that is not set up to read the visitor's address, and
// blocking one of them would cut off everybody.
var cloudflare = prefixes(
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
	"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)

// warp is where the users of Cloudflare's own VPN come out. It lies inside the list above, but these are visitors,
// and attackers are known to use it.
var warp = netip.MustParsePrefix("104.28.0.0/16")

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for at, text := range list {
		out[at] = netip.MustParsePrefix(text)
	}

	return out
}

// Guardrail decides who is never blocked.
type Guardrail struct {
	Allow []netip.Prefix
	// Private lets private addresses be blocked. It is for a test in a local network.
	Private bool
}

// Protects returns why a client must not be blocked, or "".
func (rail Guardrail) Protects(client netip.Prefix) string {
	for _, allowed := range rail.Allow {
		if allowed.Overlaps(client) {
			return "it is on your allow list"
		}
	}
	address := client.Addr()
	if address.IsUnspecified() || address.IsMulticast() || (!rail.Private && (address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast())) {
		return "it is a private address, most likely your own proxy"
	}
	if !warp.Contains(address) {
		for _, edge := range cloudflare {
			if edge.Contains(address) {
				return "it belongs to Cloudflare, so the log does not have the visitor's address"
			}
		}
	}

	return ""
}
