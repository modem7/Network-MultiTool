package why

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// LinkResult is everything found about an interface.
type LinkResult struct {
	Schema         int         `json:"schema"`
	Interface      string      `json:"interface"`
	Verdict        string      `json:"verdict"`
	Notes          []string    `json:"notes"`
	Checks         []Check     `json:"checks"`
	WatchedSeconds int         `json:"watched_seconds"`
	Drops          int         `json:"drops"`
	Events         []LinkEvent `json:"events"`
}

// ExitCode is 1 when a check failed.
func (r LinkResult) ExitCode() int { return Result{Checks: r.Checks}.ExitCode() }

// WriteLink prints the report for a person.
func WriteLink(w io.Writer, r LinkResult) {
	for _, n := range r.Notes {
		fmt.Fprintf(w, "note  %s\n", n)
	}
	for _, c := range r.Checks {
		fmt.Fprintf(w, "%-6s%-9s%s\n", label(c.Status), c.Name, c.Evidence)
	}
	fmt.Fprintf(w, "Verdict: %s\n", r.Verdict)
}

// Link is one interface and what has been seen of it. What it keeps is marked; show makes it
// fit to leave, unmarked or redacted.
type Link struct {
	env     LinkEnv
	name    string
	timeout time.Duration
	show    func(string) string
	notes   []string

	hw      hardware
	set     settings
	cur     linkState
	wasDown bool // down at the start
	start   time.Time
	last    time.Time // the latest reading
	downFor time.Duration
	drops   int
	speed   int // the latest speed while up
	duplex  string
	rose    map[string]uint64 // counters, since the start
	unshown map[string]uint64 // counters, since the latest event
	ahead   int               // drops counted before the kernel counted them
	events  []LinkEvent
}

// OpenLink reads an interface; with no name, the one the default route uses. An error is one of usage.
func OpenLink(ctx context.Context, name string, timeout time.Duration, redact bool, env LinkEnv) (*Link, error) {
	l := &Link{env: env, timeout: timeout, rose: map[string]uint64{}, unshown: map[string]uint64{},
		events: []LinkEvent{}}
	x := &redactor{names: map[string]string{}, count: map[string]int{}}
	l.show = func(s string) string {
		if redact {
			return x.evidence(s, "")
		}
		return marked.ReplaceAllString(s, "$2")
	}

	if name != "" {
		if !env.validName(name) {
			if redact {
				return nil, errors.New("no such interface")
			}
			return nil, fmt.Errorf("no such interface %q", Shorten(name, 40))
		}
		l.name = name
		if under := env.beneath(name); !env.physical(name) && len(under) > 0 {
			l.notes = append(l.notes, mark(markDevice, name)+" sits on "+devices(under)+
				", which can drop while it stays up: name one of them to watch it")
		}
	} else {
		dev, err := env.defaultInterface(ctx, timeout)
		if err != nil {
			return nil, err
		}
		l.name = dev
		if !env.physical(dev) {
			switch under := env.beneath(dev); {
			case len(under) == 1:
				l.name = under[0]
				l.notes = append(l.notes, "the default route uses "+mark(markDevice, dev)+"; watching "+
					mark(markDevice, l.name)+", the adapter beneath it")
			case len(under) > 1:
				if redact {
					return nil, errors.New("more than one adapter is under the default route's interface: name one (run without --redact to see them)")
				}
				return nil, fmt.Errorf("%s has more than one adapter beneath it: name one of %s", dev, strings.Join(under, ", "))
			}
		}
	}
	l.show(mark(markDevice, l.name)) // the watched interface is dev-1

	l.hw = env.hardware(l.name)
	l.set = env.settings(ctx, l.name, timeout)
	l.cur = env.state(l.name)
	l.wasDown = !l.cur.up
	l.speed, l.duplex = l.cur.speed, l.cur.duplex
	l.start = env.Now()
	l.last = l.start
	if l.hw.container {
		l.notes = append(l.notes, "this looks like a container's own virtual interface, not the host's: run with --network host")
	}
	if kernel := strings.ToLower(env.Kernel); strings.Contains(kernel, "linuxkit") || strings.Contains(kernel, "microsoft") {
		l.notes = append(l.notes, "this kernel is a Docker Desktop or WSL virtual machine: it cannot see your computer's adapter")
	}
	return l, nil
}

func devices(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = mark(markDevice, n)
	}
	return strings.Join(out, ", ")
}

// defaultInterface is where the default route with the lowest metric goes, IPv4 before IPv6.
func (e LinkEnv) defaultInterface(ctx context.Context, timeout time.Duration) (string, error) {
	for _, family := range [][]string{nil, {"-6"}} {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		out, err := e.Run(ctx, "ip", slices.Concat([]string{"-j"}, family, []string{"route", "show", "default"})...)
		cancel()
		var routes []struct {
			Dev    string `json:"dev"`
			Metric int    `json:"metric"`
		}
		if err != nil || json.Unmarshal(out, &routes) != nil {
			continue
		}
		best := -1
		for i, r := range routes {
			if e.validName(r.Dev) && (best < 0 || r.Metric < routes[best].Metric) {
				best = i
			}
		}
		if best >= 0 {
			return routes[best].Dev, nil
		}
	}
	return "", errors.New("no default route to pick an interface from: name one")
}

// Name is what the interface is called in the output.
func (l *Link) Name() string { return l.show(mark(markDevice, l.name)) }

// Report is the state of the interface, with everything seen since it was opened.
func (l *Link) Report() LinkResult {
	checks := []Check{l.linkCheck(), l.stateCheck(), l.changesCheck(), l.errorsCheck(), l.powerCheck()}
	for i := range checks {
		checks[i].Evidence = l.show(checks[i].Evidence)
		checks[i].Details = []Detail{}
	}
	notes := []string{}
	for _, n := range l.notes {
		notes = append(notes, l.show(n))
	}
	r := LinkResult{Schema: 1, Interface: l.Name(), Notes: notes, Checks: checks,
		WatchedSeconds: int(l.last.Sub(l.start).Seconds()), Drops: l.drops, Events: l.events}
	r.Verdict = l.verdict(r)
	return r
}

func (l *Link) linkCheck() Check {
	driver := l.hw.driver
	switch {
	case l.hw.virtual:
		driver = "virtual"
	case driver == "":
		driver = "unknown driver"
	}
	s := mark(markDevice, l.name) + ", " + driver
	if l.hw.mac != "" {
		s += ", MAC " + mark(markMAC, l.hw.mac)
	}
	if l.hw.mtu != "" {
		s += ", MTU " + l.hw.mtu
	}
	return Check{Name: "link", Status: OK, Evidence: s}
}

// speedText is such as "up, 1000 Mb/s full duplex".
func speedText(s linkState) string {
	out := "up"
	if s.speed > 0 {
		out += fmt.Sprintf(", %d Mb/s", s.speed)
		if s.duplex != "" {
			out += " " + s.duplex + " duplex"
		}
	}
	return out
}

func downText(s linkState) string {
	switch {
	case !s.present:
		return "gone"
	case s.oper == "down" || s.oper == "up" || s.oper == "unknown":
		return "down"
	}
	return "down (" + s.oper + ")"
}

func (l *Link) stateCheck() Check {
	c := Check{Name: "state", Status: OK}
	if !l.cur.up {
		c.Status, c.Evidence = Fail, downText(l.cur)
		return c
	}
	c.Evidence = speedText(l.cur)
	if l.set.autoneg != "" {
		c.Evidence += ", autonegotiation " + l.set.autoneg
	}
	if l.set.pause != "" {
		c.Evidence += ", pause " + l.set.pause
	}
	if l.cur.duplex == "half" {
		c.Status = Warn
		c.Evidence += "; half duplex"
	}
	if l.cur.speed > 0 && l.set.best > l.cur.speed {
		c.Status = Warn
		c.Evidence += fmt.Sprintf("; both ends offer %d Mb/s", l.set.best)
	}
	if l.wasDown {
		c.Status = Fail
		c.Evidence += "; was down at the start"
	}
	return c
}

func plural(n int, word string) string {
	if n != 1 {
		word += "s"
	}
	return fmt.Sprintf("%d %s", n, word)
}

func (l *Link) changesCheck() Check {
	since := plural(l.cur.drops, "drop") + " since the adapter was set up"
	if !l.cur.present {
		since = "the adapter is gone"
	}
	if l.drops > 0 {
		return Check{Name: "changes", Status: Fail, Evidence: plural(l.drops, "drop") + " while watched; " + since}
	}
	return Check{Name: "changes", Status: OK, Evidence: since}
}

func (l *Link) errorsCheck() Check {
	c := Check{Name: "errors", Status: OK}
	var parts []string
	for _, name := range errorCounters {
		if n := max(l.cur.counters[name], l.rose[name]); n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", name, n))
			if isFault(name) {
				c.Status = Warn
			}
		}
	}
	if c.Evidence = strings.Join(parts, "; "); c.Evidence == "" {
		c.Evidence = "none"
	}
	return c
}

func (l *Link) powerCheck() Check {
	if l.hw.virtual {
		return Check{Name: "power", Status: Skip, Evidence: "a virtual interface has no power settings"}
	}
	c := Check{Name: "power", Status: OK}
	parts := []string{l.set.eee}
	if l.hw.runtime != "" {
		// The kernel's "auto" lets the device sleep; "on" keeps it awake.
		state := map[string]string{"auto": "on", "on": "off"}[l.hw.runtime]
		if state == "" {
			state = l.hw.runtime
		}
		parts = append(parts, "runtime power management "+state)
	}
	switch l.hw.aspm {
	case "1":
		parts = append(parts, "PCIe L1 on")
	case "0":
		parts = append(parts, "PCIe L1 off")
	}
	if l.hw.policy != "" {
		parts = append(parts, "PCIe policy "+l.hw.policy)
	}
	if l.set.eeeActive || l.hw.runtime == "auto" || l.hw.aspm == "1" {
		c.Status = Warn
	}
	c.Evidence = strings.Join(parts, "; ")
	return c
}

// verdict says what was seen. It names no cause that cannot be seen from here.
func (l *Link) verdict(r LinkResult) string {
	cable := max(l.cur.counters["rx_crc_errors"], l.rose["rx_crc_errors"]) > 0 ||
		max(l.cur.counters["rx_frame_errors"], l.rose["rx_frame_errors"]) > 0
	var warnings []string
	saving := false
	for _, c := range r.Checks {
		if c.Status == Warn {
			warnings = append(warnings, c.Name+": "+c.Evidence)
			saving = saving || c.Name == "power"
		}
	}
	switch {
	case !l.cur.present:
		return "The interface has disappeared. Likely: the adapter was unplugged, or it or its driver reset."
	case !l.cur.up:
		return "The interface is down: no link. Check the cable, the port at the other end and that the interface is up."
	case l.drops > 0:
		seen := "It dropped " + plural(l.drops, "time") + " while watched"
		switch {
		case cable:
			return seen + ", and it counts CRC or frame errors: try another cable and port first."
		case saving:
			return seen + ". The cause cannot be seen from here; energy saving is on, so try turning it off."
		}
		return seen + ". The cause cannot be seen from here: compare the times with the other device's log."
	case l.wasDown:
		return "It was down at the start and is up now."
	case cable:
		return "Up, but it counts CRC or frame errors: try another cable and port first."
	case len(warnings) > 0:
		return "No drop seen, but " + strings.Join(warnings, "; ") + "."
	}
	return "No drop seen and nothing looks wrong."
}
