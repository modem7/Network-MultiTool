package why

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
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
			if err := env.Ask(ctx, s); err != nil {
				details[i].Status, details[i].Evidence = Fail, mark(markAddr, s)+" "+dialError(err)
			}
		})
	}
	wg.Wait()
	return together("resolver", details)
}

// Event is one line of a watch.
type Event struct {
	Schema   int      `json:"schema"`
	Time     string   `json:"time"`
	Event    string   `json:"event"` // start, state, change or stop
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
	Elapsed  string   `json:"-"`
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
	default:
		was := ""
		if e.Was != nil {
			was = " (was: " + e.Was.Evidence + ")"
		}
		fmt.Fprintf(w, "%s  %-6s%-10s%s%s\n", e.Time, label(e.Status), e.Check, e.Evidence, was)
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
		return kinds.FindString(m)
	})
	return volatile.ReplaceAllString(evidence, "")
}

// compared splits a marked check into what must stay the same as the time before, and facts that
// count only when new: the addresses of a name and the dates of certificates, which rotate.
func compared(c Check) (state string, facts []string) {
	one := func(address string, status Status, evidence string) string {
		evidence = steady(evidence)
		switch {
		case status != OK:
			// Which address is failing is part of the change.
			evidence = address + " " + evidence
		case c.Name == "tls":
			facts = append(facts, dates.FindAllString(evidence, -1)...)
			evidence = dates.ReplaceAllString(evidence, "DATE")
		}
		return string(status) + " " + evidence
	}

	var states []string
	switch {
	case c.Name == "dns" && c.Status == OK:
		for _, m := range marked.FindAllStringSubmatch(c.Evidence, -1) {
			if rune(m[1][0]) == markAddr {
				facts = append(facts, m[2])
			}
		}
		states = []string{string(OK)}
	case len(c.Details) == 0:
		states = []string{one("", c.Status, c.Evidence)}
	default:
		for _, d := range c.Details {
			states = append(states, one(d.Address, d.Status, d.Evidence))
		}
		slices.Sort(states)
		states = slices.Compact(states)
	}
	return string(c.Status) + "|" + strings.Join(states, "|"), facts
}

type last struct {
	state string
	was   Was // as printed
	seen  map[string]bool
}

type watcher struct {
	t               Target
	x               *redactor // one for the whole run, so placeholders stay put; nil shows everything
	host            string
	checks          map[string]*last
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
		if prev != nil && c.Status == Skip {
			continue
		}
		state, facts := compared(c)
		if prev == nil {
			prev = &last{seen: map[string]bool{}}
			w.checks[c.Name] = prev
		}
		changed := state != prev.state
		for _, f := range facts {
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
		prev.state, prev.was = state, Was{now.Status, now.Evidence}
	}
	return events
}

func stamp(at time.Time) string { return at.UTC().Format(time.RFC3339) }

// WatchOptions say how to watch.
type WatchOptions struct {
	Interval, Timeout time.Duration
	Redact            bool
}

// Watch runs a round every interval until ctx ends, and reports whether anything ever failed.
// A round that ctx cuts short is thrown away.
func Watch(ctx context.Context, t Target, o WatchOptions, env Env, emit func(Event)) (failed bool) {
	w := newWatcher(t, o.Redact)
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
		Rounds: &w.rounds, Changes: &w.changes})
	return w.failed
}
