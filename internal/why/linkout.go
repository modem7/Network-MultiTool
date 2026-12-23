package why

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// LinkRecord is one line of output, in the shape "why watch" uses.
type LinkRecord struct {
	Schema    int      `json:"schema"`
	Time      string   `json:"time"`
	Event     string   `json:"event"` // start, state, change or stop
	Interface string   `json:"interface,omitempty"`
	Interval  string   `json:"interval,omitempty"` // empty when not watching
	Notes     []string `json:"notes,omitempty"`
	Check     string   `json:"check,omitempty"`
	Status    Status   `json:"status,omitempty"`
	Evidence  string   `json:"evidence,omitempty"`
	Was       *LinkWas `json:"was,omitempty"`

	// A change also says what the link became.
	State     string `json:"state,omitempty"` // up, down or gone
	SpeedMbps int    `json:"speed_mbps,omitempty"`
	Duplex    string `json:"duplex,omitempty"`

	// A change counts its own drops, and stop counts them all.
	WatchedSeconds *int     `json:"watched_seconds,omitempty"`
	Drops          *int     `json:"drops,omitempty"`
	Changes        *int     `json:"changes,omitempty"`
	Verdict        string   `json:"verdict,omitempty"`
	Summary        []string `json:"summary,omitempty"`
}

// LinkWas is what was shown before a change.
type LinkWas struct {
	Status   Status `json:"status"`
	Evidence string `json:"evidence"`
}

func linkStamp(at time.Time) string { return at.UTC().Format(time.RFC3339) }

// Opening is the start of a watch and the first state of every check. An interval of zero means
// the interface is not watched.
func (l *Link) Opening(r LinkResult, interval time.Duration) []LinkRecord {
	at := linkStamp(l.start)
	start := LinkRecord{Schema: 1, Time: at, Event: "start", Interface: r.Interface, Notes: r.Notes}
	if interval > 0 {
		start.Interval = interval.String()
	}
	out := []LinkRecord{start}
	for _, c := range r.Checks {
		if c.Name == "state" {
			l.was = LinkWas{c.Status, c.Evidence}
		}
		out = append(out, LinkRecord{Schema: 1, Time: at, Event: "state", Check: c.Name, Status: c.Status, Evidence: c.Evidence})
	}
	return out
}

// Change is the line for an event.
func (l *Link) Change(e LinkEvent) LinkRecord {
	status := OK
	switch {
	case e.State != "up" || e.Drops > 0:
		status = Fail
	case e.Duplex == "half" || e.SpeedMbps > 0 && l.set.best > e.SpeedMbps:
		status = Warn
	}
	was := l.was
	l.was = LinkWas{status, e.Evidence}
	return LinkRecord{Schema: 1, Time: linkStamp(e.Time), Event: "change", Check: "state", Status: status,
		Evidence: e.Evidence, Was: &was, State: e.State, SpeedMbps: e.SpeedMbps, Duplex: e.Duplex, Drops: &e.Drops}
}

// Closing sums up the watch, with the verdict on everything seen.
func (l *Link) Closing(r LinkResult) LinkRecord {
	changes := len(r.Events)
	return LinkRecord{Schema: 1, Time: linkStamp(l.last), Event: "stop", WatchedSeconds: &r.WatchedSeconds,
		Drops: &r.Drops, Changes: &changes, Verdict: r.Verdict, Summary: l.Summary()}
}

// WriteLinkRecord prints a line for a person.
func WriteLinkRecord(w io.Writer, r LinkRecord) {
	switch r.Event {
	case "start":
		for _, n := range r.Notes {
			fmt.Fprintf(w, "note  %s\n", n)
		}
		if r.Interval != "" {
			fmt.Fprintf(w, "Watching %s every %s, Ctrl-C to stop. Times are UTC.\n", r.Interface, r.Interval)
		}
	case "stop":
		fmt.Fprintf(w, "%s\nVerdict: %s\n", strings.Join(r.Summary, "\n"), r.Verdict)
	default:
		fmt.Fprintf(w, "%s  %-6s%-10s%s\n", r.Time, label(r.Status), r.Check, r.Evidence)
	}
}
