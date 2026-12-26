// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"strings"
	"testing"
	"time"
)

// poll moves the clock on a second and reads once.
func (f *fakeSys) poll(l *Link) (LinkEvent, bool) {
	f.now = f.now.Add(time.Second)
	return l.Poll(context.Background())
}

func (f *fakeSys) quiet(l *Link) {
	f.t.Helper()
	if e, ok := f.poll(l); ok {
		f.t.Errorf("unexpected event %q", e.Evidence)
	}
}

func (f *fakeSys) event(l *Link, state string, drops int, evidence string) {
	f.t.Helper()
	e, ok := f.poll(l)
	if !ok || e.State != state || e.Drops != drops || e.Evidence != evidence || !e.Time.Equal(f.now) {
		f.t.Errorf("event %v %s %d %q, want %s %d %q", ok, e.State, e.Drops, e.Evidence, state, drops, evidence)
	}
}

func (f *fakeSys) watched() *Link {
	f.t.Helper()
	f.nic("eth0")
	f.ethtool("eth0")
	return f.open("eth0", false)
}

func TestWatchDownAndUp(t *testing.T) {
	f := newSys(t)
	l := f.watched()
	f.quiet(l)

	f.attrs("eth0", map[string]string{"operstate": "down", "carrier": "0", "carrier_down_count": "2"})
	f.event(l, "down", 1, "down")
	f.quiet(l)

	f.attrs("eth0", map[string]string{"operstate": "up", "carrier": "1", "speed": "100",
		"statistics/rx_crc_errors": "12"})
	f.event(l, "up", 0, "up, 100 Mb/s full duplex (was 1000); rx_crc_errors +12")
	f.quiet(l)

	r := l.Report()
	wantCheck(t, r, "changes", Fail, "1 drop while watched; 2 drops since the adapter was set up")
	if r.ExitCode() != 1 || r.Drops != 1 || len(r.Events) != 2 || r.WatchedSeconds != 5 {
		t.Errorf("exit %d, drops %d, events %d, watched %d", r.ExitCode(), r.Drops, len(r.Events), r.WatchedSeconds)
	}
	if !strings.Contains(r.Verdict, "dropped 1 time") || !strings.Contains(r.Verdict, "CRC") {
		t.Errorf("verdict %q", r.Verdict)
	}
	summary := strings.Join(l.Summary(), "\n")
	if summary != "Watched 5s, 1 drop, 2 changes; seen down for about 2s.\ncounters that rose: rx_crc_errors +12" {
		t.Errorf("summary %q", summary)
	}
}

func TestWatchDropsBetweenReadings(t *testing.T) {
	f := newSys(t)
	l := f.watched()
	f.attrs("eth0", map[string]string{"carrier_down_count": "3"})
	f.event(l, "up", 2, "up again; dropped and came back 2 times since the last check")
}

func TestWatchDownWithoutACount(t *testing.T) {
	f := newSys(t)
	l := f.watched()
	f.attrs("eth0", map[string]string{"operstate": "down", "carrier": ""})
	f.event(l, "down", 1, "down")
	f.quiet(l)
	// A count that arrives late is the same drop.
	f.attrs("eth0", map[string]string{"carrier_down_count": "2"})
	f.quiet(l)
	if r := l.Report(); r.Drops != 1 {
		t.Errorf("drops %d", r.Drops)
	}
}

func TestWatchInterfaceGoneAndBack(t *testing.T) {
	f := newSys(t)
	l := f.watched()
	f.remove("class/net/eth0")
	f.event(l, "gone", 1, "gone: the interface disappeared")
	f.quiet(l)
	if r := l.Report(); linkCheck(r, "state").Status != Fail || !strings.Contains(r.Verdict, "disappeared") {
		t.Errorf("while gone: %+v %q", linkCheck(r, "state"), r.Verdict)
	}

	f.nic("eth0")
	f.attrs("eth0", map[string]string{"carrier_down_count": "0"})
	f.event(l, "up", 0, "back: up, 1000 Mb/s full duplex")
	f.quiet(l)
	f.attrs("eth0", map[string]string{"carrier_down_count": "1"})
	f.event(l, "up", 1, "up again; dropped and came back 1 time since the last check")
}

func TestWatchDownThenGone(t *testing.T) {
	f := newSys(t)
	l := f.watched()
	f.attrs("eth0", map[string]string{"operstate": "down", "carrier": "0", "carrier_down_count": "2"})
	f.event(l, "down", 1, "down")
	f.remove("class/net/eth0")
	f.event(l, "gone", 0, "gone: the interface disappeared")
}

func TestWatchDownAtStart(t *testing.T) {
	f := newSys(t)
	f.nic("eth0")
	f.attrs("eth0", map[string]string{"operstate": "down", "carrier": "0"})
	l := f.open("eth0", false)
	f.ethtool("eth0")
	f.attrs("eth0", map[string]string{"operstate": "up", "carrier": "1"})
	f.event(l, "up", 0, "up, 1000 Mb/s full duplex")
	r := l.Report()
	wantCheck(t, r, "state", Fail, "up, 1000 Mb/s full duplex, autonegotiation on, pause off; was down at the start")
	if r.ExitCode() != 1 || r.Drops != 0 {
		t.Errorf("exit %d, drops %d", r.ExitCode(), r.Drops)
	}
}

func TestWatchVerdicts(t *testing.T) {
	for control, want := range map[string]string{"auto": "try turning it off", "on": "compare the times"} {
		f := newSys(t)
		f.nic("eth0")
		f.write("devices/pci0/eth0/power/control", control)
		l := f.open("eth0", false)
		f.attrs("eth0", map[string]string{"carrier_down_count": "2"})
		f.poll(l)
		if got := l.Report().Verdict; !strings.Contains(got, want) {
			t.Errorf("%s: verdict %q lacks %q", control, got, want)
		}
	}
}

func TestWatchRedacted(t *testing.T) {
	f := newSys(t)
	f.nic("eth0")
	l := f.open("eth0", true)
	f.remove("class/net/eth0")
	e, _ := f.poll(l)
	r := l.Report()
	for _, s := range []string{e.Evidence, r.Verdict, r.Interface, r.Checks[0].Evidence, strings.Join(l.Summary(), " ")} {
		if strings.Contains(s, "eth0") || strings.Contains(s, "02:00:00") {
			t.Errorf("not redacted: %q", s)
		}
	}
}

func TestWatchResetBetweenReadings(t *testing.T) {
	for name, reset := range map[string]map[string]string{
		"the count fell":    {"carrier_down_count": "0"},
		"a new adapter":     {"ifindex": "7", "iflink": "7"},
		"new and count new": {"ifindex": "7", "iflink": "7", "carrier_down_count": "0"},
	} {
		f := newSys(t)
		l := f.watched()
		f.attrs("eth0", reset)
		e, ok := f.poll(l)
		if !ok || e.Drops != 1 {
			t.Errorf("%s: event %v %+v", name, ok, e)
		}
		f.quiet(l)
	}
}

func TestWatchDropsWhileDown(t *testing.T) {
	f := newSys(t)
	l := f.watched()
	f.attrs("eth0", map[string]string{"operstate": "down", "carrier": "0", "carrier_down_count": "2"})
	f.event(l, "down", 1, "down")
	f.attrs("eth0", map[string]string{"operstate": "up", "carrier": "1", "carrier_down_count": "3"})
	f.event(l, "up", 1, "up, 1000 Mb/s full duplex; dropped 1 time since the last check")
}

func TestWatchSpeedUnknownForAMoment(t *testing.T) {
	f := newSys(t)
	l := f.watched()
	f.attrs("eth0", map[string]string{"speed": "-1", "duplex": "unknown"})
	f.quiet(l)
	f.attrs("eth0", map[string]string{"speed": "100", "duplex": "full"})
	f.event(l, "up", 0, "up, 100 Mb/s full duplex (was 1000)")
}

func TestWatchStoppedWhileReadingSettings(t *testing.T) {
	f := newSys(t)
	l := f.watched()
	f.attrs("eth0", map[string]string{"operstate": "down", "carrier": "0", "carrier_down_count": "2"})
	f.poll(l)
	f.attrs("eth0", map[string]string{"operstate": "up", "carrier": "1"})
	clear(f.cmds) // a stopped watch must not replace what it knows with failures
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok := l.Poll(ctx); !ok {
		t.Error("want the link coming back")
	}
	if got := linkCheck(l.Report(), "power").Evidence; !strings.HasPrefix(got, "EEE disabled") {
		t.Errorf("power = %q", got)
	}
}

func TestWatchReadsSettingsAgainAfterABriefDrop(t *testing.T) {
	f := newSys(t)
	l := f.watched()
	f.cmds["ethtool -a eth0"] = strings.ReplaceAll(pauseOff, "off", "on")
	f.attrs("eth0", map[string]string{"carrier_down_count": "2"}) // too short to be seen down
	f.event(l, "up", 1, "up again; dropped and came back 1 time since the last check")
	if got := linkCheck(l.Report(), "state").Evidence; !strings.Contains(got, "pause RX on") && !strings.Contains(got, "pause on") {
		t.Errorf("settings not read again: %q", got)
	}
}

func TestWatchResetWhileDownIsNoDrop(t *testing.T) {
	f := newSys(t)
	l := f.watched()
	f.attrs("eth0", map[string]string{"operstate": "down", "carrier": "0", "carrier_down_count": "2"})
	f.event(l, "down", 1, "down")
	f.attrs("eth0", map[string]string{"ifindex": "9", "carrier_down_count": "1"})
	f.quiet(l)
	if r := l.Report(); r.Drops != 1 {
		t.Errorf("drops %d", r.Drops)
	}
}
