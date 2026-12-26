// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxResolvers is how many configured DNS servers are asked, which is as many as resolv.conf uses.
const maxResolvers = 3

// Round is one run of the checks on the target, with the default gateway and the resolvers beside them.
func Round(ctx context.Context, t Target, timeout time.Duration, env Env) Result {
	r := Result{Schema: 1, Target: t.String(), Notes: proxyNotes(env), Checks: []Check{}}
	var gateway, resolver Check
	var wg sync.WaitGroup
	wg.Go(func() { gateway = checkGateway(ctx, timeout, env) })
	wg.Go(func() { resolver = checkResolver(ctx, timeout, env) })
	run(ctx, &r, t, timeout, env)
	wg.Wait()
	r.Checks = append(r.Checks, gateway, resolver)
	r.marked, r.Checks = r.Checks, unmark(r.Checks)
	r.Verdict = verdict(r, t)
	return r
}

// together makes one check of several things, each of whose evidence says which it is.
func together(name string, details []Detail) Check {
	c := Check{Name: name, Status: OK, Details: details}
	var text []string
	failed := 0
	for _, d := range details {
		text = append(text, d.Evidence)
		if d.Status != OK {
			c.Status = Warn
		}
		if d.Status == Fail {
			failed++
		}
	}
	if failed == len(details) {
		c.Status = Fail
	}
	if c.Status != Fail {
		c.took, c.timed = slowest(details)
	}
	c.Evidence = strings.Join(text, ", ")
	return c
}

func checkGateway(ctx context.Context, timeout time.Duration, env Env) Check {
	ctx, cancel := context.WithTimeout(ctx, 3*timeout)
	defer cancel()
	routes, err := env.Gateways(ctx)
	switch {
	case err != nil:
		return Check{Name: "gateway", Status: Warn, Details: []Detail{},
			Evidence: "cannot tell: could not read the default route: " + mark(markError, clean(err.Error()))}
	case len(routes) == 0:
		return Check{Name: "gateway", Status: Fail, Details: []Detail{}, Evidence: "no default route"}
	}
	details := make([]Detail, len(routes))
	var wg sync.WaitGroup
	for i, r := range routes {
		wg.Go(func() { details[i] = pingGateway(ctx, r, timeout, env) })
	}
	wg.Wait()
	return together("gateway", details)
}

func pingGateway(ctx context.Context, r Route, timeout time.Duration, env Env) Detail {
	a, err := netip.ParseAddr(r.Gateway)
	if err != nil {
		return Detail{Status: OK, Evidence: "direct on dev " + mark(markDevice, r.Dev) + ", no gateway to ping"}
	}
	d := Detail{Address: a.String(), Status: OK}
	shown := mark(markAddr, a.String())
	// One more try, so that one lost or rate-limited ping is not a change.
	var up bool
	start := time.Now()
	for try := 0; try < 2 && !up && err == nil; try++ {
		pingCtx, cancel := context.WithTimeout(ctx, timeout)
		up, err = env.Ping(pingCtx, a)
		cancel()
	}
	switch {
	case err != nil:
		d.Status, d.Evidence = Warn, shown+" cannot tell: ping "+pingTrouble(err)
	case up:
		d.Evidence = shown + " replies"
		d.took, d.timed = time.Since(start), true
	default:
		d.Status, d.Evidence = Fail, shown+" no reply"
	}
	return d
}

func pingTrouble(err error) string {
	if strings.Contains(err.Error(), "not permitted") {
		return "is not permitted"
	}
	return "failed: " + mark(markError, clean(err.Error()))
}

func checkResolver(ctx context.Context, timeout time.Duration, env Env) Check {
	servers := env.Resolvers[:min(len(env.Resolvers), maxResolvers)]
	if len(servers) == 0 {
		return Check{Name: "resolver", Status: Fail, Details: []Detail{}, Evidence: "no resolver is configured"}
	}
	details := make([]Detail, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			s = clean(s)
			details[i] = Detail{Address: s, Status: OK, Evidence: mark(markAddr, s) + " answers"}
			start := time.Now()
			if err := env.Ask(ctx, s); err != nil {
				details[i].Status, details[i].Evidence = Fail, mark(markAddr, s)+" "+dialError(err)
				return
			}
			details[i].took, details[i].timed = time.Since(start), true
		})
	}
	wg.Wait()
	return together("resolver", details)
}

// Event is one line of a watch.
type Event struct {
	Schema   int      `json:"schema"`
	Time     string   `json:"time"`
	Event    string   `json:"event"` // start, state, change, slow, recovered or stop
	Target   string   `json:"target,omitempty"`
	Interval string   `json:"interval,omitempty"`
	Notes    []string `json:"notes,omitempty"`
	Check    string   `json:"check,omitempty"`
	Status   Status   `json:"status,omitempty"`
	Evidence string   `json:"evidence,omitempty"`
	Details  []Detail `json:"details,omitempty"`
	Was      *Was     `json:"was,omitempty"`
	Rounds   *int     `json:"rounds,omitempty"`
	Changes  *int     `json:"changes,omitempty"`
	MS       *int64   `json:"ms,omitempty"`       // of a slow or recovered check
	LimitMS  int64    `json:"limit_ms,omitempty"` // what it was compared with
	Timings  []Timing `json:"timings,omitempty"`
	Elapsed  string   `json:"-"`
}

// Timing is what one check did over a whole watch. The times are of the rounds it succeeded in.
type Timing struct {
	Check     string `json:"check"`
	Lost      int    `json:"lost"` // rounds it failed
	AverageMS *int64 `json:"average_ms,omitempty"`
	WorstMS   *int64 `json:"worst_ms,omitempty"`
}

// Was is what a changed check showed before.
type Was struct {
	Status   Status `json:"status"`
	Evidence string `json:"evidence"`
}

// WriteEvent prints an event for a person.
func WriteEvent(w io.Writer, e Event) {
	switch e.Event {
	case "start":
		for _, n := range e.Notes {
			fmt.Fprintf(w, "note  %s\n", n)
		}
		fmt.Fprintf(w, "Watching %s every %s. Times are UTC.\n", e.Target, e.Interval)
	case "stop":
		fmt.Fprintf(w, "Watched %s, %s, %s.\n", e.Elapsed, plural(*e.Rounds, "round"), plural(*e.Changes, "change"))
		writeTimings(w, e.Timings)
	case "slow":
		fmt.Fprintf(w, "%s  %-6s%-10s%d ms (limit %d ms)\n", e.Time, "slow", e.Check, *e.MS, e.LimitMS)
	case "recovered":
		fmt.Fprintf(w, "%s  %-6s%-10s%d ms, no longer slow\n", e.Time, label(OK), e.Check, *e.MS)
	default:
		was := ""
		if e.Was != nil {
			was = " (was: " + e.Was.Evidence + ")"
		}
		fmt.Fprintf(w, "%s  %-6s%-10s%s%s\n", e.Time, label(e.Status), e.Check, e.Evidence, was)
		// The one line names one address, so say which others are at fault. The gateway and resolver
		// lines already name each.
		if len(e.Details) > 1 && e.Check != "gateway" && e.Check != "resolver" {
			for _, d := range e.Details {
				if d.Status != OK {
					fmt.Fprintf(w, "                      %-6s%s  %s\n", label(d.Status), d.Address, d.Evidence)
				}
			}
		}
	}
}

// writeTimings prints the table that ends a watch, or nothing when no round finished.
func writeTimings(w io.Writer, timings []Timing) {
	if len(timings) == 0 {
		return
	}
	ms := func(v *int64) string {
		if v == nil {
			return "-"
		}
		return fmt.Sprintf("%d ms", *v)
	}
	const row = "%-10s%-6s%-9s%s\n"
	fmt.Fprintf(w, row, "check", "lost", "average", "worst")
	for _, t := range timings {
		fmt.Fprintf(w, row, t.Check, strconv.Itoa(t.Lost), ms(t.AverageMS), ms(t.WorstMS))
	}
}

func plural(n int, word string) string {
	if n != 1 {
		word += "s"
	}
	return fmt.Sprintf("%d %s", n, word)
}

// What differs from one round to the next without anything having changed.
var (
	volatile = regexp.MustCompile(` in \d+ ms|; the clocks differ by [^;]+| in \d+ days|, redirects to \x01n[^\x02]*\x02`)
	dates    = regexp.MustCompile(`\d{4}-\d{2}-\d{2}`)
)

// steady removes from marked evidence what is not a change: timings and the wording of errors.
func steady(evidence string) string {
	evidence = marked.ReplaceAllStringFunc(evidence, func(m string) string {
		if rune(m[1]) != markError {
			return m
		}
		return kinds.FindString(m[2 : len(m)-1])
	})
	return volatile.ReplaceAllString(evidence, "")
}

// view is what of one marked check is compared between rounds.
type view struct {
	state     string            // must stay the same as the time before
	addresses map[string]string // so must the outcome of an address that was there the time before
	facts     []string          // count only when new: a name's addresses and certificate dates, which rotate
}

func compared(c Check) view {
	v := view{addresses: map[string]string{}}
	one := func(status Status, evidence string) string {
		evidence = steady(evidence)
		if c.Name == "tls" {
			v.facts = append(v.facts, dates.FindAllString(evidence, -1)...)
			evidence = dates.ReplaceAllString(evidence, "DATE")
		}
		return string(status) + " " + evidence
	}

	status := c.Status
	// A clock that is out is not a change, though it turns a good answer into a warning.
	if c.Name == "http" && status == Warn && strings.Contains(c.Evidence, "; the clocks differ by ") &&
		!strings.HasPrefix(c.Evidence, "4") {
		status = OK
	}
	var states []string
	switch {
	case c.Name == "dns" && (status == OK || status == Warn):
		// Only the answer: the resolver's own address comes after it, then what is wrong with a warning.
		if status == Warn {
			states = []string{c.Evidence[strings.LastIndex(c.Evidence, "; ")+2:]}
		}
		answer, _, _ := strings.Cut(c.Evidence, " (")
		for _, m := range marked.FindAllStringSubmatch(answer, -1) {
			if rune(m[1][0]) == markAddr {
				v.facts = append(v.facts, m[2])
			}
		}
	case len(c.Details) == 0:
		states = []string{one(status, c.Evidence)}
	default:
		// Which addresses there are can rotate, so only the set of outcomes is in the state.
		for _, d := range c.Details {
			outcome := one(d.Status, d.Evidence)
			states = append(states, outcome)
			v.addresses[d.Address] = outcome
		}
		slices.Sort(states)
		states = slices.Compact(states)
	}
	v.state = string(status) + "|" + strings.Join(states, "|")
	return v
}

type last struct {
	view
	was  Was // as printed
	seen map[string]bool

	lost, timedRounds int
	total, worst      time.Duration
	slow              bool // in a slow patch
}

type watcher struct {
	t               Target
	x               *redactor // one for the whole run, so placeholders stay put; nil shows everything
	host            string
	checks          map[string]*last
	order           []string      // the names in checks, as they first appeared
	slow            time.Duration // a check over this is slow; 0 for none
	rounds, changes int
	failed          bool
}

func newWatcher(t Target, redact bool) *watcher {
	w := &watcher{t: t, checks: map[string]*last{}}
	if redact {
		w.x = &redactor{names: map[string]string{}, count: map[string]int{}}
		w.host = w.x.host(t)
	}
	return w
}

func (w *watcher) target() string {
	if w.x != nil {
		return target(w.t, w.host)
	}
	return w.t.String()
}

// add takes in one round: every check the first time, then only those that changed.
func (w *watcher) add(at time.Time, r Result) []Event {
	shown := r.Checks
	if w.x != nil {
		shown = w.x.checks(r.marked, w.host)
	}
	first := w.rounds == 0
	w.rounds++

	var events []Event
	for i, c := range r.marked {
		w.failed = w.failed || c.Status == Fail
		prev := w.checks[c.Name]
		if prev != nil && c.Status == Skip { // a slow patch stays open
			continue
		}
		v := compared(c)
		if prev == nil {
			prev = &last{seen: map[string]bool{}}
			w.checks[c.Name] = prev
			w.order = append(w.order, c.Name)
		}
		changed := v.state != prev.state
		for a, outcome := range v.addresses {
			before, there := prev.addresses[a]
			changed = changed || there && before != outcome
		}
		for _, f := range v.facts {
			changed = changed || !prev.seen[f]
			prev.seen[f] = true
		}
		now := shown[i]
		e := Event{Schema: 1, Time: stamp(at), Event: "state", Check: now.Name, Status: now.Status,
			Evidence: now.Evidence, Details: now.Details}
		// A check that first appears after the first round has no earlier line to compare with.
		if !first && prev.state != "" {
			e.Event, e.Was = "change", &Was{prev.was.Status, prev.was.Evidence}
		}
		if first || changed {
			events = append(events, e)
			if e.Event == "change" {
				w.changes++
			}
		}
		prev.view, prev.was = v, Was{now.Status, now.Evidence}
		if kind := w.measure(prev, c); kind != "" {
			ms := c.took.Milliseconds()
			events = append(events, Event{Schema: 1, Time: stamp(at), Event: kind, Check: c.Name,
				MS: &ms, LimitMS: w.slow.Milliseconds()})
		}
	}
	return events
}

// measure counts one round of a check, and returns slow or recovered when a slow patch starts or ends.
func (w *watcher) measure(l *last, c Check) string {
	switch {
	case c.Status == Fail:
		l.lost++
		l.slow = false // the FAIL line says why the patch ended
	case c.Status != Skip && c.timed:
		l.timedRounds++
		l.total += c.took
		l.worst = max(l.worst, c.took)
		if slow := w.slow > 0 && c.took > w.slow; slow != l.slow {
			l.slow = slow
			if slow {
				return "slow"
			}
			return "recovered"
		}
	}
	return ""
}

// timings sums up each check seen, in the order they first appeared.
func (w *watcher) timings() []Timing {
	var out []Timing
	for _, name := range w.order {
		l := w.checks[name]
		t := Timing{Check: name, Lost: l.lost}
		if l.timedRounds > 0 {
			average, worst := (l.total / time.Duration(l.timedRounds)).Milliseconds(), l.worst.Milliseconds()
			t.AverageMS, t.WorstMS = &average, &worst
		}
		out = append(out, t)
	}
	return out
}

func stamp(at time.Time) string { return at.UTC().Format(time.RFC3339) }

// WatchOptions say how to watch.
type WatchOptions struct {
	Interval, Timeout time.Duration
	Redact            bool
	Slow              time.Duration // report a check that takes longer; 0 for never
}

// Watch runs a round every interval until ctx ends, and reports whether anything ever failed, or no
// round finished. A round that ctx cuts short is thrown away.
func Watch(ctx context.Context, t Target, o WatchOptions, env Env, emit func(Event)) (failed bool) {
	w := newWatcher(t, o.Redact)
	w.slow = o.Slow
	began := env.Now()
	emit(Event{Schema: 1, Time: stamp(began), Event: "start", Target: w.target(),
		Interval: o.Interval.String(), Notes: proxyNotes(env)})

	tick := time.NewTicker(o.Interval)
	defer tick.Stop()
	for ctx.Err() == nil {
		// Read again each round, as the resolver and /etc/hosts can change under us.
		now := env
		if env.Reload != nil {
			now = env.Reload()
		}
		at := now.Now()
		r := Round(ctx, t, o.Timeout, now)
		if ctx.Err() != nil {
			break
		}
		for _, e := range w.add(at, r) {
			emit(e)
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}

	end := env.Now()
	emit(Event{Schema: 1, Time: stamp(end), Event: "stop", Elapsed: end.Sub(began).Round(time.Second).String(),
		Rounds: &w.rounds, Changes: &w.changes, Timings: w.timings()})
	return w.failed || w.rounds == 0
}
