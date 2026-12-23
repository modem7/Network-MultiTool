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
			if c.Evidence == "not a valid name" {
				return "The name is not a valid host name. Likely: a typo."
			}
			if strings.HasPrefix(c.Evidence, "not looked up") {
				return "The name was not looked up as typed, so nothing else could be tested."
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
				silent := "No answer on the port. Likely: a firewall drops it, or the host is down."
				if t.Port == 25 {
					silent += " Many networks block outbound port 25."
				}
				return silent
			}
			return "The port could not be reached: " + c.Evidence + "."
		case "starttls":
			return "The port opens but STARTTLS did not work: " + c.Evidence + ". Likely: the server does not have it switched on, or something on the way is removing or blocking it."
		case "tls":
			switch {
			case strings.Contains(c.Evidence, "client certificate") && strings.Contains(c.Evidence, "handshake failed"):
				return "The server refused the connection without a client certificate: " + c.Evidence + "."
			case strings.Contains(c.Evidence, "protocol version") || strings.Contains(c.Evidence, "remote error"):
				return "The TLS handshake failed: " + c.Evidence + ". Likely: the server offers only an old TLS version or ciphers, or refuses this name."
			}
			// The port opened, so small packets get through; the certificates are the first large ones.
			if strings.Contains(c.Evidence, "no answer in time") {
				return "The port opens but the TLS handshake gets no answer. Likely: large packets are lost on the way (an MTU problem, common with a VPN or tunnel), or the port does not speak TLS. tracepath can show the path MTU."
			}
			if strings.Contains(c.Evidence, "handshake failed") {
				return "The TLS handshake failed: " + c.Evidence + ". Likely: the port does not speak TLS, or something on the way is cutting the connection."
			}
			return "The certificate or TLS set-up is at fault: " + c.Evidence + "."
		}
		if strings.HasPrefix(c.Evidence, "no response within") {
			silent := "The port opens but no response came in time. Likely: the application is slow or stuck"
			if passed(r, "tls") {
				return silent + "."
			}
			return silent + ", or large replies are lost on the way (an MTU problem; tracepath can show the path MTU)."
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

func passed(r Result, name string) bool {
	for _, c := range r.Checks {
		if c.Name == name {
			return c.Status != Fail
		}
	}
	return false
}
