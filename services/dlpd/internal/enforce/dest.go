package enforce

import (
	"net/url"
	"strings"
)

type orgBlock struct {
	InternalDomains []string `yaml:"internal_domains"`
}

func destinationHost(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" && u.Opaque != "" {
		// non-URL destinations: email-style left part of @-split
		host = strings.ToLower(strings.TrimSpace(strings.Split(u.Opaque, "@")[len(strings.Split(u.Opaque, "@"))-1]))
	}
	return host
}

func hostInternal(host string, internalDomains []string) bool {
	if host == "" {
		return false
	}
	host = strings.ToLower(host)
	for _, d := range internalDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// externalDestination is true when the URL host is outside org.internal_domains (per dlp/policy.py org.is_internal for URLs).
func externalDestination(ev EventAttrs, internalDomains []string) bool {
	dest := ""
	if ev.Attributes != nil {
		dest = first(ev.Attributes["url"], ev.Attributes["destination"])
	}
	if dest == "" {
		return true
	}
	low := strings.ToLower(dest)
	if low == "anyone" || low == "public" || strings.HasPrefix(low, "device:") || strings.HasPrefix(low, "rdp-client:") {
		return true
	}
	if strings.HasPrefix(low, "clipboard:") {
		return false
	}
	host := destinationHost(dest)
	if host == "" {
		return true
	}
	return !hostInternal(host, internalDomains)
}
