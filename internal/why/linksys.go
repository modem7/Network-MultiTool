// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// LinkEnv is the outside world why link looks at.
type LinkEnv struct {
	Sys    string // where sysfs is
	Run    func(ctx context.Context, name string, args ...string) ([]byte, error)
	Now    func() time.Time
	Ticks  func() (<-chan time.Time, func())
	Kernel string // the kernel's release string
}

// SystemLinkEnv is the real thing.
func SystemLinkEnv() LinkEnv {
	kernel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return LinkEnv{
		Sys:    "/sys",
		Run:    runCommand,
		Now:    time.Now,
		Ticks:  func() (<-chan time.Time, func()) { t := time.NewTicker(time.Second); return t.C, t.Stop },
		Kernel: strings.TrimSpace(string(kernel)),
	}
}

// runCommand gives the command's own words for a failure.
func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output()
	var exit *exec.ExitError
	switch {
	case err != nil && ctx.Err() != nil:
		return nil, errors.New("no answer in time")
	case errors.As(err, &exit) && len(exit.Stderr) > 0:
		return nil, errors.New(strings.TrimSpace(string(exit.Stderr)))
	}
	return out, err
}

// errorCounters are read from statistics/. The dropped ones rise on healthy links too.
var errorCounters = []string{"rx_errors", "tx_errors", "rx_crc_errors", "rx_frame_errors",
	"tx_carrier_errors", "collisions", "rx_dropped", "tx_dropped"}

func isFault(counter string) bool { return !strings.HasSuffix(counter, "_dropped") }

// linkState is one reading of an interface.
type linkState struct {
	present, up bool
	oper        string
	speed       int // Mb/s; 0 when not known
	duplex      string
	drops       int
	index       int // a new one means the adapter was set up again
	counters    map[string]uint64
}

func (e LinkEnv) path(name string, parts ...string) string {
	return filepath.Join(append([]string{e.Sys, "class", "net", name}, parts...)...)
}

// read gives a file's text, or "" when it cannot be read.
func read(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return clean(strings.TrimSpace(string(b)))
}

func (e LinkEnv) attr(name string, parts ...string) string { return read(e.path(name, parts...)) }

func (e LinkEnv) number(name string, parts ...string) int {
	n, _ := strconv.Atoi(e.attr(name, parts...))
	return n
}

// state reads the interface. The drop count is read on both sides of the rest, so that one
// reading never holds a count from before a drop and a carrier from after it.
func (e LinkEnv) state(name string) linkState {
	var s linkState
	for range 3 {
		s = linkState{drops: e.number(name, "carrier_down_count"), oper: e.attr(name, "operstate"),
			index: e.number(name, "ifindex"), counters: map[string]uint64{}}
		if s.oper == "" {
			return linkState{counters: s.counters}
		}
		s.present = true
		s.up = e.attr(name, "carrier") == "1" && (s.oper == "up" || s.oper == "unknown")
		if s.up {
			s.speed = max(e.number(name, "speed"), 0)
			if d := e.attr(name, "duplex"); d != "unknown" {
				s.duplex = d
			}
		}
		for _, c := range errorCounters {
			if n, err := strconv.ParseUint(e.attr(name, "statistics", c), 10, 64); err == nil {
				s.counters[c] = n
			}
		}
		if e.number(name, "carrier_down_count") == s.drops {
			break
		}
	}
	return s
}

// validName keeps a name inside class/net.
func (e LinkEnv) validName(name string) bool {
	return name != "" && name != "." && name != ".." && len(name) <= 15 && clean(name) == name &&
		!strings.ContainsAny(name, "/\\ \t\r\n") && e.attr(name, "operstate") != ""
}

func (e LinkEnv) physical(name string) bool {
	_, err := os.Stat(e.path(name, "device"))
	return err == nil
}

// beneath lists the physical adapters under a bridge, bond or VLAN.
func (e LinkEnv) beneath(name string) []string {
	var found []string
	seen := map[string]bool{}
	var walk func(string)
	walk = func(n string) {
		entries, _ := os.ReadDir(e.path(n))
		for _, entry := range entries {
			lower, ok := strings.CutPrefix(entry.Name(), "lower_")
			if !ok || seen[lower] || !e.validName(lower) {
				continue
			}
			seen[lower] = true
			if e.physical(lower) {
				found = append(found, lower)
			} else {
				walk(lower)
			}
		}
	}
	walk(name)
	slices.Sort(found)
	return found
}

// hardware is what does not change from one reading to the next.
type hardware struct {
	driver, mac, mtu string
	virtual          bool
	container        bool // it looks like the near end of a container's own interface
	runtime          string
	aspm             string // l1_aspm: "1", "0" or ""
	policy           string // the PCIe ASPM policy, when not the default
}

var chosen = regexp.MustCompile(`\[([a-z]+)\]`)

func (e LinkEnv) hardware(name string) hardware {
	h := hardware{mac: e.attr(name, "address"), mtu: e.attr(name, "mtu"), virtual: !e.physical(name)}
	if h.virtual {
		h.container = !strings.Contains(e.attr(name, "uevent"), "DEVTYPE=") &&
			e.attr(name, "iflink") != e.attr(name, "ifindex")
		return h
	}
	if driver, err := os.Readlink(e.path(name, "device", "driver")); err == nil {
		h.driver = clean(filepath.Base(driver))
	}
	device, err := filepath.EvalSymlinks(e.path(name, "device"))
	if err != nil {
		return h
	}
	power := device
	// A USB adapter is suspended as a whole, not as the interface the driver is bound to.
	if strings.Contains(read(filepath.Join(device, "uevent")), "DEVTYPE=usb_interface") {
		power = filepath.Dir(device)
	}
	h.runtime = read(filepath.Join(power, "power", "control"))
	h.aspm = read(filepath.Join(device, "link", "l1_aspm"))
	if m := chosen.FindStringSubmatch(read(filepath.Join(e.Sys, "module", "pcie_aspm", "parameters", "policy"))); m != nil &&
		m[1] != "default" && h.aspm != "" {
		h.policy = m[1]
	}
	return h
}

var speeds = regexp.MustCompile(`(\d+)base`)

// parseLinkModes gives the fastest speed both ends advertise, and whether autonegotiation is on.
func parseLinkModes(out []byte) (best int, autoneg string) {
	modes := map[string][]int{}
	section := ""
	for line := range strings.Lines(string(out)) {
		key, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if found {
			section = key
		} else {
			value = key // a list carried on to the next line
		}
		if section == "Auto-negotiation" && found {
			autoneg = clean(strings.TrimSpace(value))
		}
		for _, m := range speeds.FindAllStringSubmatch(value, -1) {
			n, _ := strconv.Atoi(m[1])
			modes[section] = append(modes[section], n)
		}
	}
	for _, n := range modes["Link partner advertised link modes"] {
		if n > best && slices.Contains(modes["Advertised link modes"], n) {
			best = n
		}
	}
	return best, autoneg
}

// field gives the value after "key:" in ethtool's output.
func field(out []byte, key string) string {
	for line := range strings.Lines(string(out)) {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), key+":"); ok {
			return clean(strings.TrimSpace(value))
		}
	}
	return ""
}

// readError is why something could not be read, marked unless it says nothing about the network.
func readError(err error) string {
	why := err.Error()
	if strings.Contains(why, "executable file not found") {
		return "executable file not found"
	}
	return mark(markError, clean(strings.ReplaceAll(why, "\n", ": ")))
}

// settings are what ethtool knows.
type settings struct {
	best           int
	autoneg, pause string
	eee            string
	eeeActive      bool
}

func (e LinkEnv) settings(ctx context.Context, name string, timeout time.Duration) settings {
	ethtool := func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return e.Run(ctx, "ethtool", append(args, name)...)
	}
	var s settings
	if out, err := ethtool(); err == nil {
		s.best, s.autoneg = parseLinkModes(out)
	}
	if out, err := ethtool("-a"); err == nil {
		switch rx, tx := field(out, "RX") == "on", field(out, "TX") == "on"; {
		case rx && tx:
			s.pause = "on"
		case rx:
			s.pause = "receive only"
		case tx:
			s.pause = "send only"
		default:
			s.pause = "off"
		}
	}
	out, err := ethtool("--show-eee")
	switch {
	case err != nil && strings.Contains(strings.ToLower(err.Error()), "not supported"):
		s.eee = "EEE not supported"
	case err != nil:
		s.eee = "EEE not read: " + readError(err)
	default:
		switch field(out, "EEE status") {
		case "not supported":
			s.eee = "EEE not supported"
		case "enabled - active":
			s.eee, s.eeeActive = "EEE on and active", true
		case "enabled - inactive":
			s.eee = "EEE on, not in use"
		case "disabled":
			s.eee = "EEE disabled"
		default:
			s.eee = "EEE status not recognised"
		}
	}
	return s
}
