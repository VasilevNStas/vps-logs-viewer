package redact

import "regexp"

var (
	ipv4Re   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	sshKeyRe = regexp.MustCompile(`\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+)\s+[A-Za-z0-9+/=]+`)
)

func redactIPv4(s string) string {
	return ipv4Re.ReplaceAllStringFunc(s, func(ip string) string {
		switch ip {
		case "0.0.0.0", "127.0.0.1", "255.255.255.255":
			return ip
		default:
			return "<ip>"
		}
	})
}

func String(s string) string {
	s = redactIPv4(s)
	s = sshKeyRe.ReplaceAllString(s, "<ssh-key>")
	return s
}

func JSON(data []byte) []byte {
	data = ipv4Re.ReplaceAllFunc(data, func(ip []byte) []byte {
		switch string(ip) {
		case "0.0.0.0", "127.0.0.1", "255.255.255.255":
			return ip
		default:
			return []byte("<ip>")
		}
	})
	data = sshKeyRe.ReplaceAll(data, []byte("<ssh-key>"))
	return data
}
