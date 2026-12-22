package why

import "strings"

// verdict names the first failure and what usually causes it, apart from what was seen.
func verdict(r Result, t Target) string {
	for _, c := range r.Checks {
		if c.Status != Fail {
			continue
		}
		switch c.Name {
		case "dns":
			if strings.Contains(c.Evidence, "no such name") {
				return "The name does not resolve. Likely: a typo, a missing record, or the wrong DNS server."
			}
			return "The lookup failed. Likely: the DNS server is down or cannot be reached from here."
		case "route":
			if strings.HasPrefix(c.Evidence, "refused:") {
				return "Not tested: the target is an address that is never tested for an agent."
			}
			return "No route to the address. Likely: no default gateway, or no IPv6 on this network."
		case "tcp":
			switch {
			case strings.Contains(c.Evidence, "refused"):
				return "Nothing is listening on the port, or a firewall rejects it. Likely: the service is stopped or on another port."
			case strings.Contains(c.Evidence, "timed out"):
				return "No answer on the port. Likely: a firewall drops it, or the host is down."
			}
			return "The port could not be reached: " + c.Evidence + "."
		case "tls":
			switch {
			case strings.Contains(c.Evidence, "client certificate") && strings.Contains(c.Evidence, "handshake failed"):
				return "The server refused the connection without a client certificate: " + c.Evidence + "."
			case strings.Contains(c.Evidence, "protocol version") || strings.Contains(c.Evidence, "remote error"):
				return "The TLS handshake failed: " + c.Evidence + ". Likely: the server offers only an old TLS version or ciphers, or refuses this name."
			}
			if strings.Contains(c.Evidence, "handshake failed") {
				return "The TLS handshake failed: " + c.Evidence + ". Likely: the port does not speak TLS, or something on the way is cutting the connection."
			}
			return "The certificate or TLS set-up is at fault: " + c.Evidence + "."
		}
		if strings.HasPrefix(c.Evidence, "5") {
			return "The server answered with an error. Likely: the application behind it is failing."
		}
		return "The web request failed: " + c.Evidence + "."
	}

	var warnings []string
	for _, c := range r.Checks {
		if c.Status == Warn {
			warnings = append(warnings, c.Name+": "+c.Evidence)
		}
	}
	found := "Every check passed."
	if len(warnings) > 0 {
		found = "No failure, but " + strings.Join(warnings, "; ") + "."
	}
	if t.Port == 0 {
		if len(warnings) == 0 {
			found = ""
		}
		return strings.TrimSpace("No port was given, so nothing was connected to. " + found)
	}
	return found
}
