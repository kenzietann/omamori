// Package accesslog reads one line of a web server's access log: the combined format of nginx and Apache, or
// one JSON object per line.
package accesslog

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Request is what one line says about one request.
type Request struct {
	Time      time.Time // zero when the line has none
	Address   netip.Addr
	Method    string
	Target    string // the path, with the query when the log has it
	Status    int
	Bytes     int64
	UserAgent string
}

const maxTarget = 2048

var combined = regexp.MustCompile(`^(\S+) \S+ .*?\[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)")?`)

// The names that common servers and loggers use. The first one that the line has is taken.
var (
	addressKeys = []string{"address", "remote_addr", "client_ip", "remote_ip", "clientip", "ip", "client"}
	methodKeys  = []string{"method", "request_method", "http_method", "verb"}
	targetKeys  = []string{"request_uri", "uri", "url", "path", "target"}
	statusKeys  = []string{"status", "status_code", "statusCode", "response_code"}
	bytesKeys   = []string{"bytes", "body_bytes_sent", "bytes_sent", "size", "length"}
	agentKeys   = []string{"user_agent", "http_user_agent", "userAgent", "user-agent", "agent"}
	timeKeys    = []string{"time", "timestamp", "ts", "time_iso8601", "@timestamp", "time_local"}
)

// Parse reads one line. It is false for a line that is not a request, such as an error message.
func Parse(line string) (Request, bool) {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "{") {
		return parseJSON(line)
	}

	return parseCombined(line)
}

func parseCombined(line string) (Request, bool) {
	match := combined.FindStringSubmatch(line)
	if match == nil {
		return Request{}, false
	}
	address, ok := ParseAddress(match[1])
	if !ok {
		return Request{}, false
	}
	// A request line that is not HTTP (a TLS handshake on a plain port) is kept: it says something about the client.
	method, rest, _ := strings.Cut(match[3], " ")
	target := rest
	if at := strings.LastIndex(rest, " HTTP/"); at >= 0 {
		target = rest[:at]
	}
	target = unescape(target)
	status, _ := strconv.Atoi(match[4])
	size, _ := strconv.ParseInt(match[5], 10, 64)
	when, _ := time.Parse("02/Jan/2006:15:04:05 -0700", match[2])

	return Request{Time: when, Address: address, Method: method, Target: clip(target), Status: status, Bytes: size, UserAgent: clip(match[6])}, true
}

var escaped = regexp.MustCompile(`\\x[0-9A-Fa-f]{2}`)

// unescape undoes what nginx and Apache do to quotes and other bytes: \x22 is a quote.
func unescape(target string) string {
	if !strings.Contains(target, `\x`) {
		return target
	}

	return escaped.ReplaceAllStringFunc(target, func(code string) string {
		value, _ := strconv.ParseUint(code[2:], 16, 8)
		return string([]byte{byte(value)})
	})
}

func parseJSON(line string) (Request, bool) {
	var fields map[string]any
	if json.Unmarshal([]byte(line), &fields) != nil {
		return Request{}, false
	}
	// Docker keeps each line of a container inside {"log": "...", "stream": "..."}.
	if inner, ok := fields["log"].(string); ok && fields["stream"] != nil {
		if strings.HasPrefix(strings.TrimSpace(inner), `{"log"`) {
			return Request{}, false
		}
		return Parse(inner)
	}
	// Caddy and pino keep the request in an object of its own.
	if inner, ok := fields["request"].(map[string]any); ok {
		for key, value := range inner {
			if _, taken := fields[key]; !taken {
				fields[key] = value
			}
		}
		if headers, ok := inner["headers"].(map[string]any); ok {
			for key, value := range headers {
				if list, ok := value.([]any); ok && strings.EqualFold(key, "user-agent") && len(list) > 0 {
					fields["user_agent"] = list[0]
				}
			}
		}
	}

	address, ok := ParseAddress(text(fields, addressKeys))
	method, target := text(fields, methodKeys), text(fields, targetKeys)
	if !ok || method == "" || target == "" {
		return Request{}, false
	}

	return Request{
		Time: when(fields), Address: address, Method: method, Target: clip(target),
		Status: int(number(fields, statusKeys)), Bytes: int64(number(fields, bytesKeys)), UserAgent: clip(text(fields, agentKeys)),
	}, true
}

// ParseAddress reads an address with or without a port.
func ParseAddress(value string) (netip.Addr, bool) {
	value = strings.TrimSpace(value)
	if withPort, err := netip.ParseAddrPort(value); err == nil {
		return withPort.Addr().Unmap().WithZone(""), true
	}
	address, err := netip.ParseAddr(strings.Trim(value, "[]"))

	return address.Unmap().WithZone(""), err == nil
}

func text(fields map[string]any, keys []string) string {
	for _, key := range keys {
		if value, ok := fields[key].(string); ok && value != "" {
			return value
		}
	}

	return ""
}

func number(fields map[string]any, keys []string) float64 {
	for _, key := range keys {
		switch value := fields[key].(type) {
		case float64:
			return value
		case string:
			if parsed, err := strconv.ParseFloat(value, 64); err == nil {
				return parsed
			}
		}
	}

	return 0
}

func when(fields map[string]any) time.Time {
	for _, key := range timeKeys {
		switch value := fields[key].(type) {
		case string:
			for _, layout := range []string{time.RFC3339Nano, "02/Jan/2006:15:04:05 -0700"} {
				if parsed, err := time.Parse(layout, value); err == nil {
					return parsed
				}
			}
		case float64:
			if value > 1e11 { // milliseconds
				value /= 1000
			}
			if value > 0 && value < 1e11 {
				return time.Unix(0, int64(value*1e9))
			}
		}
	}

	return time.Time{}
}

func clip(value string) string {
	if len(value) > maxTarget {
		value = value[:maxTarget]
	}
	// A copy, so that a short path does not keep a whole line in memory.
	return strings.Clone(value)
}
