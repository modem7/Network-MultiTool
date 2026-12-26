// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeSys is a /sys tree and the commands why link runs.
type fakeSys struct {
	t     *testing.T
	root  string
	now   time.Time
	cmds  map[string]string // command line -> output; absent is a failure
	wrong map[string]string // command line -> error text
}

func newSys(t *testing.T) *fakeSys {
	return &fakeSys{t: t, root: t.TempDir(), now: testNow, cmds: map[string]string{}, wrong: map[string]string{}}
}

func (f *fakeSys) write(path, value string) {
	f.t.Helper()
	p := filepath.Join(f.root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(value+"\n"), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeSys) remove(path string) {
	f.t.Helper()
	if err := os.RemoveAll(filepath.Join(f.root, path)); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeSys) symlink(path, to string) {
	f.t.Helper()
	p := filepath.Join(f.root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	os.Remove(p) // an adapter that comes back has its links already
	if err := os.Symlink(filepath.Join(f.root, to), p); err != nil {
		f.t.Fatal(err)
	}
}

// attrs sets files under class/net/name; an empty value removes one, as a read that fails.
func (f *fakeSys) attrs(name string, attrs map[string]string) {
	f.t.Helper()
	for k, v := range attrs {
		if v == "" {
			f.remove("class/net/" + name + "/" + k)
			continue
		}
		f.write("class/net/"+name+"/"+k, v)
	}
}

// nic is a healthy PCI adapter, up at 1000 Mb/s.
func (f *fakeSys) nic(name string) {
	f.t.Helper()
	f.attrs(name, map[string]string{
		"operstate": "up", "carrier": "1", "carrier_changes": "2", "carrier_down_count": "1",
		"speed": "1000", "duplex": "full", "mtu": "1500", "address": "02:00:00:00:00:01",
		"ifindex": "2", "iflink": "2",
		"statistics/rx_errors": "0", "statistics/tx_errors": "0", "statistics/rx_crc_errors": "0",
		"statistics/rx_dropped": "0",
	})
	dev := "devices/pci0/" + name
	f.write(dev+"/power/control", "on")
	f.write(dev+"/link/l1_aspm", "0")
	f.symlink(dev+"/driver", "bus/pci/drivers/r8169")
	f.symlink("class/net/"+name+"/device", dev)
}

// virtual is an interface with no adapter behind it.
func (f *fakeSys) virtual(name, devtype string) {
	f.t.Helper()
	f.attrs(name, map[string]string{"operstate": "up", "carrier": "1", "carrier_changes": "0",
		"carrier_down_count": "0", "mtu": "1500", "address": "02:00:00:00:00:02", "ifindex": "3", "iflink": "3",
		"uevent": "DEVTYPE=" + devtype})
}

const ethtoolOut = `Settings for eth0:
	Supported ports: [ TP ]
	Supported link modes:   10baseT/Half 10baseT/Full
	                        100baseT/Half 100baseT/Full
	                        1000baseT/Full
	Advertised link modes:  10baseT/Half 10baseT/Full
	                        100baseT/Half 100baseT/Full
	                        1000baseT/Full
	Link partner advertised link modes:  10baseT/Half 10baseT/Full
	                                     100baseT/Half 100baseT/Full
	                                     1000baseT/Full
	Speed: 1000Mb/s
	Duplex: Full
	Auto-negotiation: on
	Link detected: yes
`

const eeeOff = `EEE settings for eth0:
	EEE status: disabled
	Tx LPI: disabled
`

const eeeOn = `EEE settings for eth0:
	EEE status: enabled - active
	Tx LPI: 0 (us)
`

const pauseOff = `Pause parameters for eth0:
Autonegotiate:	on
RX:		off
TX:		off
`

func (f *fakeSys) ethtool(name string) {
	f.cmds["ethtool "+name] = ethtoolOut
	f.cmds["ethtool --show-eee "+name] = eeeOff
	f.cmds["ethtool -a "+name] = pauseOff
}

func (f *fakeSys) env() LinkEnv {
	return LinkEnv{
		Sys: f.root,
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			line := name + " " + strings.Join(args, " ")
			if out, ok := f.cmds[line]; ok {
				return []byte(out), nil
			}
			if msg := f.wrong[line]; msg != "" {
				return nil, errors.New(msg)
			}
			return nil, errors.New("exec: \"" + name + "\": executable file not found in $PATH")
		},
		Now:    func() time.Time { return f.now },
		Kernel: "6.6.0-generic",
	}
}

func (f *fakeSys) open(name string, redact bool) *Link {
	f.t.Helper()
	l, err := OpenLink(context.Background(), name, time.Second, redact, f.env())
	if err != nil {
		f.t.Fatal(err)
	}
	return l
}

func linkCheck(r LinkResult, name string) Check {
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	return Check{}
}

func wantCheck(t *testing.T, r LinkResult, name string, status Status, evidence string) {
	t.Helper()
	c := linkCheck(r, name)
	if c.Status != status || c.Evidence != evidence {
		t.Errorf("%s = %s %q, want %s %q", name, c.Status, c.Evidence, status, evidence)
	}
}

func TestLinkHealthy(t *testing.T) {
	f := newSys(t)
	f.nic("eth0")
	f.ethtool("eth0")
	r := f.open("eth0", false).Report()

	var order []string
	for _, c := range r.Checks {
		order = append(order, c.Name)
	}
	if got := strings.Join(order, " "); got != "link state changes errors power" {
		t.Errorf("checks = %s", got)
	}
	wantCheck(t, r, "link", OK, "eth0, r8169, MAC 02:00:00:00:00:01, MTU 1500")
	wantCheck(t, r, "state", OK, "up, 1000 Mb/s full duplex, autonegotiation on, pause off")
	wantCheck(t, r, "changes", OK, "1 drop since the adapter was set up")
	wantCheck(t, r, "errors", OK, "none")
	wantCheck(t, r, "power", OK, "EEE disabled; runtime power management off; PCIe L1 off")
	if r.Schema != 1 || r.Interface != "eth0" || r.Verdict != "No drop seen and nothing looks wrong." {
		t.Errorf("schema %d, interface %q, verdict %q", r.Schema, r.Interface, r.Verdict)
	}
	if r.ExitCode() != 0 || len(r.Notes) != 0 {
		t.Errorf("exit %d, notes %q", r.ExitCode(), r.Notes)
	}
}

func TestLinkDown(t *testing.T) {
	f := newSys(t)
	f.nic("eth0")
	f.attrs("eth0", map[string]string{"operstate": "down", "carrier": "", "speed": "", "duplex": ""})
	r := f.open("eth0", false).Report()
	wantCheck(t, r, "state", Fail, "down")
	if r.ExitCode() != 1 || !strings.HasPrefix(r.Verdict, "The interface is down") {
		t.Errorf("exit %d, verdict %q", r.ExitCode(), r.Verdict)
	}
}

func TestLinkWarns(t *testing.T) {
	f := newSys(t)
	f.nic("eth0")
	f.ethtool("eth0")
	f.attrs("eth0", map[string]string{"speed": "100", "duplex": "half", "carrier_down_count": "9",
		"statistics/rx_crc_errors": "1204", "statistics/rx_dropped": "7"})
	f.cmds["ethtool --show-eee eth0"] = eeeOn
	f.write("devices/pci0/eth0/power/control", "auto")
	f.write("devices/pci0/eth0/link/l1_aspm", "1")
	r := f.open("eth0", false).Report()

	wantCheck(t, r, "state", Warn, "up, 100 Mb/s half duplex, autonegotiation on, pause off; half duplex; both ends offer 1000 Mb/s")
	wantCheck(t, r, "changes", OK, "9 drops since the adapter was set up")
	wantCheck(t, r, "errors", Warn, "rx_crc_errors 1204; rx_dropped 7")
	wantCheck(t, r, "power", Warn, "EEE on and active; runtime power management on; PCIe L1 on")
	if r.ExitCode() != 0 || !strings.Contains(r.Verdict, "CRC") {
		t.Errorf("exit %d, verdict %q", r.ExitCode(), r.Verdict)
	}
}

func TestLinkDroppedPacketsAlone(t *testing.T) {
	f := newSys(t)
	f.nic("eth0")
	f.attrs("eth0", map[string]string{"statistics/rx_dropped": "7"})
	wantCheck(t, f.open("eth0", false).Report(), "errors", OK, "rx_dropped 7")
}

func TestLinkNoEthtool(t *testing.T) {
	f := newSys(t)
	f.nic("eth0")
	r := f.open("eth0", false).Report()
	wantCheck(t, r, "state", OK, "up, 1000 Mb/s full duplex")
	wantCheck(t, r, "power", OK, "EEE not read: executable file not found; runtime power management off; PCIe L1 off")
}

func TestLinkEEEUnsupported(t *testing.T) {
	// What ethtool says depends on the driver and on the C library.
	for _, answer := range []struct{ out, fail string }{
		{fail: "netlink error: Operation not supported"},
		{fail: "netlink error: Not supported"},
		{out: "EEE settings for eth0:\n\tEEE status: not supported\n"},
	} {
		f := newSys(t)
		f.nic("eth0")
		f.ethtool("eth0")
		delete(f.cmds, "ethtool --show-eee eth0")
		if answer.out != "" {
			f.cmds["ethtool --show-eee eth0"] = answer.out
		}
		f.wrong["ethtool --show-eee eth0"] = answer.fail
		wantCheck(t, f.open("eth0", false).Report(), "power", OK,
			"EEE not supported; runtime power management off; PCIe L1 off")
	}
}

func TestLinkVirtual(t *testing.T) {
	f := newSys(t)
	f.virtual("wg0", "wireguard")
	r := f.open("wg0", false).Report()
	wantCheck(t, r, "power", Skip, "a virtual interface has no power settings")
	wantCheck(t, r, "link", OK, "wg0, virtual, MAC 02:00:00:00:00:02, MTU 1500")
}

func TestLinkNotes(t *testing.T) {
	f := newSys(t)
	f.virtual("eth0", "")
	f.attrs("eth0", map[string]string{"uevent": "INTERFACE=eth0", "iflink": "40"})
	env := f.env()
	env.Kernel = "6.6.0-linuxkit"
	l, err := OpenLink(context.Background(), "eth0", time.Second, false, env)
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(l.Report().Notes, "\n")
	for _, want := range []string{"--network host", "virtual machine"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes %q lack %q", notes, want)
		}
	}
}

func TestLinkDefaultInterface(t *testing.T) {
	f := newSys(t)
	f.nic("eth0")
	f.nic("eth1")
	f.cmds["ip -j route show default"] = `[{"dev":"eth0","metric":200},{"dev":"eth1","metric":100}]`
	if got := f.open("", false).Report().Interface; got != "eth1" {
		t.Errorf("lowest metric: %q", got)
	}

	f.cmds["ip -j route show default"] = `[]`
	f.cmds["ip -j -6 route show default"] = `[{"dev":"eth0"}]`
	if got := f.open("", false).Report().Interface; got != "eth0" {
		t.Errorf("IPv6 fallback: %q", got)
	}

	f.cmds["ip -j -6 route show default"] = `[]`
	if _, err := OpenLink(context.Background(), "", time.Second, false, f.env()); err == nil {
		t.Error("no default route: want an error")
	}
}

func TestLinkThroughBridge(t *testing.T) {
	f := newSys(t)
	f.nic("eth0")
	f.virtual("vmbr0", "bridge")
	f.virtual("vmbr0.5", "vlan")
	f.virtual("veth1", "")
	f.symlink("class/net/vmbr0/lower_eth0", "class/net/eth0")
	f.symlink("class/net/vmbr0/lower_veth1", "class/net/veth1")
	f.symlink("class/net/vmbr0.5/lower_vmbr0", "class/net/vmbr0")
	f.cmds["ip -j route show default"] = `[{"dev":"vmbr0.5"}]`

	r := f.open("", false).Report()
	if r.Interface != "eth0" || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "vmbr0.5") {
		t.Errorf("interface %q, notes %q", r.Interface, r.Notes)
	}

	r = f.open("vmbr0", false).Report()
	if r.Interface != "vmbr0" || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "eth0") {
		t.Errorf("by name: interface %q, notes %q", r.Interface, r.Notes)
	}

	f.nic("eth1")
	f.symlink("class/net/vmbr0/lower_eth1", "class/net/eth1")
	_, err := OpenLink(context.Background(), "", time.Second, false, f.env())
	if err == nil || !strings.Contains(err.Error(), "eth0, eth1") {
		t.Errorf("two adapters: %v", err)
	}
	_, err = OpenLink(context.Background(), "", time.Second, true, f.env())
	if err == nil || strings.Contains(err.Error(), "eth") || strings.Contains(err.Error(), "vmbr") {
		t.Errorf("redacted: %v", err)
	}
}

func TestLinkBadName(t *testing.T) {
	f := newSys(t)
	f.nic("eth0")
	f.write("class/net/bonding_masters", "")
	if runtime.GOOS != "windows" { // Windows has no such folder names
		f.nic("a\x02b") // the kernel allows control characters, which would break redaction
	}
	for _, name := range []string{"..", ".", "a/b", "a\x02b", "../net/eth0", "bonding_masters", "eth9", "has space", "sixteen-chars-xx"} {
		for _, redact := range []bool{false, true} {
			_, err := OpenLink(context.Background(), name, time.Second, redact, f.env())
			if err == nil {
				t.Errorf("%q: want an error", name)
			} else if redact && len(name) > 2 && strings.Contains(err.Error(), name) {
				t.Errorf("%q named in %v", name, err)
			}
		}
	}
}

func TestLinkRedact(t *testing.T) {
	f := newSys(t)
	f.nic("eth0")
	f.ethtool("eth0")
	f.virtual("vmbr0", "bridge")
	f.symlink("class/net/vmbr0/lower_eth0", "class/net/eth0")
	f.cmds["ip -j route show default"] = `[{"dev":"vmbr0"}]`
	delete(f.cmds, "ethtool --show-eee eth0")
	f.wrong["ethtool --show-eee eth0"] = "cannot read eth0 02:00:00:00:00:01: permission denied"
	l := f.open("", true)
	r := l.Report()

	var text strings.Builder
	for _, rec := range append(l.Opening(r, time.Second), l.Closing(r)) {
		WriteLinkRecord(&text, rec)
	}
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{text.String(), string(out)} {
		for _, secret := range []string{"eth0", "vmbr0", "02:00:00", "\x01", `\u0001`} {
			if strings.Contains(s, secret) {
				t.Errorf("%q in %s", secret, s)
			}
		}
	}
	if r.Interface != "dev-1" || !strings.Contains(text.String(), "mac-1") || !strings.Contains(text.String(), "permission denied") {
		t.Errorf("interface %q in %s", r.Interface, text.String())
	}
}

func TestParseModes(t *testing.T) {
	out := []byte("\tAdvertised link modes:  100baseT/Full 2500baseT/Full\n\tLink partner advertised link modes:  Not reported\n\tAuto-negotiation: off\n")
	if best, auto := parseLinkModes(out); best != 0 || auto != "off" {
		t.Errorf("best %d, auto %q", best, auto)
	}
	if best, _ := parseLinkModes([]byte(ethtoolOut)); best != 1000 {
		t.Errorf("best %d", best)
	}
}
