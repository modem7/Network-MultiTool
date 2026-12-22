package why

// verdict says what the checks add up to.
func verdict(r Result, t Target) string {
	if t.Port == 0 && r.ExitCode() == 0 {
		return "No port was given, so nothing was connected to."
	}
	return ""
}
