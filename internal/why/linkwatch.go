// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// LinkEvent is a change seen while watching.
type LinkEvent struct {
	Time      time.Time `json:"time"`
	State     string    `json:"state"` // up, down or gone
	SpeedMbps int       `json:"speed_mbps"`
	Duplex    string    `json:"duplex"`
	Drops     int       `json:"drops"`
	Evidence  string    `json:"evidence"`
}

// Poll takes one reading; false means there is nothing new to say. A cancelled ctx still reads the
// interface, but asks ethtool nothing.
func (l *Link) Poll(ctx context.Context) (LinkEvent, bool) {
	now := l.env.Now()
	prev, cur := l.cur, l.env.state(l.name)
	if !prev.up {
		l.downFor += now.Sub(l.last)
	}
	l.cur, l.last = cur, now
	// A new index, or a count that fell, means the adapter went and came back between readings.
	reset := prev.present && cur.present && (cur.index != prev.index || cur.drops < prev.drops)
	if reset {
		l.count(linkState{}, cur)
	} else {
		l.count(prev, cur)
	}

	drops, what := 0, ""
	switch {
	case !cur.present:
		if !prev.present {
			return LinkEvent{}, false
		}
		if prev.up {
			drops = 1
		}
		l.ahead = 0
		what = "gone: the interface disappeared"
	case !prev.present:
		l.refresh(ctx)
		if what = "back: " + downText(cur); cur.up {
			what = "back: " + speedText(cur)
		}
	default:
		if reset {
			drops, l.ahead = cur.drops, 0
			switch {
			case prev.up:
				drops = max(drops, 1)
			case !cur.up:
				drops = max(drops-1, 0) // the adapter counts one for coming back without a link
			}
		} else {
			drops = l.dropped(prev, cur)
		}
		was := ""
		// A speed or duplex that cannot be read for a moment is not a change.
		faster := cur.speed > 0 && cur.speed != l.speed
		if cur.up && l.speed > 0 && faster {
			was = fmt.Sprintf(" (was %d)", l.speed)
		}
		changed := cur.up && (faster || cur.duplex != "" && cur.duplex != l.duplex)
		// A drop too short to see can still have renegotiated the link.
		if reset || changed || cur.up && (!prev.up || drops > 0) {
			l.refresh(ctx)
		}
		switch {
		case cur.up && prev.up && drops > 0:
			what = "up again; dropped and came back " + plural(drops, "time") + " since the last check"
			if changed {
				what += ", now " + strings.TrimPrefix(speedText(cur), "up, ") + was
			}
		case cur.up && (!prev.up || changed):
			what = speedText(cur) + was
			if drops > 0 {
				what += "; dropped " + plural(drops, "time") + " since the last check"
			}
		case !cur.up && (prev.up || drops > 0):
			what = downText(cur)
			if drops > 1 {
				what += ", after dropping " + plural(drops, "time") + " since the last check"
			}
		default:
			return LinkEvent{}, false
		}
	}

	var rose []string
	for _, name := range errorCounters {
		if n := l.unshown[name]; n > 0 && isFault(name) {
			rose = append(rose, fmt.Sprintf("%s +%d", name, n))
		}
	}
	clear(l.unshown)
	if len(rose) > 0 {
		what += "; " + strings.Join(rose, ", ")
	}
	if cur.up && cur.speed > 0 {
		l.speed = cur.speed
	}
	if cur.up && cur.duplex != "" {
		l.duplex = cur.duplex
	}
	state := "up"
	switch {
	case !cur.present:
		state = "gone"
	case !cur.up:
		state = "down"
	}
	l.drops += drops
	e := LinkEvent{Time: now, State: state, SpeedMbps: cur.speed, Duplex: cur.duplex, Drops: drops, Evidence: l.show(what)}
	l.events = append(l.events, e)
	return e, true
}

// count adds what each counter rose by. One that went backwards was reset, and counts from zero.
func (l *Link) count(prev, cur linkState) {
	for name, n := range cur.counters {
		if old := prev.counters[name]; n >= old {
			n -= old
		}
		l.rose[name] += n
		l.unshown[name] += n
	}
}

// dropped is how many new drops lie between two readings of an interface that stayed. The
// kernel's count catches those too short to see; a fall in state catches those it does not count.
func (l *Link) dropped(prev, cur linkState) int {
	rise := cur.drops - prev.drops
	drops := max(rise-l.ahead, 0)
	l.ahead = max(l.ahead-rise, 0)
	switch {
	case rise > 0:
	case prev.up && !cur.up:
		drops, l.ahead = 1, 1 // a count that arrives later is this drop
	case cur.up:
		l.ahead = 0
	}
	return drops
}

// refresh reads again what can differ once a link is back.
func (l *Link) refresh(ctx context.Context) {
	l.hw = l.env.hardware(l.name)
	if ctx.Err() != nil {
		return
	}
	// Answers cut short by a stop would replace good ones with failures.
	if set := l.env.settings(ctx, l.name, l.timeout); ctx.Err() == nil {
		l.set = set
	}
}

// Watched is how long the watch has run.
func (l *Link) Watched() time.Duration { return l.last.Sub(l.start) }

// Summary is what was seen over the whole watch.
func (l *Link) Summary() []string {
	first := "Watched " + l.last.Sub(l.start).Round(time.Second).String() + ", " + plural(l.drops, "drop") + ", " +
		plural(len(l.events), "change")
	if l.downFor > 0 {
		first += "; seen down for about " + l.downFor.Round(time.Second).String()
	}
	out := []string{first + "."}
	var rose []string
	for _, name := range errorCounters {
		if n := l.rose[name]; n > 0 && isFault(name) {
			rose = append(rose, fmt.Sprintf("%s +%d", name, n))
		}
	}
	if len(rose) > 0 {
		out = append(out, "counters that rose: "+strings.Join(rose, ", "))
	}
	return out
}
