# `why tui`: a board of targets

## Intent

`why` tests one target and exits. During a fault the question is often how far it reaches: one service,
DNS, or the network. `why tui` tests several targets and shows them side by side, so a network engineer
or sysadmin can see that at a glance, change something and test again.

## Goals

- Several targets on one screen, each check in its own column, with the full `why` output one key away.
- A rerun shows what changed since the last one.
- The result can be kept or shared after quitting.
- A README screenshot taken from the real program.

## Non-goals

- Repeating on a timer or keeping a log over time: that is `why watch`.
- Link state: that is `why link`. Screens for either may be added later.
- Pinging. A bare host still stops after `route`.
- Changing anything on a network.

## Anti-goals

- A cell that reads "ok" for something not tested, or an old result that looks current.
- A summary that guesses a cause the checks did not observe.

## Constraints

- In the `full` image only; `minimal` and `extra` do not change.
- amd64, arm64 and arm/v7; no capabilities, works as a non-root user.
- `internal/why/` stays standard library only.
- The README stays under Docker Hub's 25,000 bytes.
- `why link` and `why watch` are being built alongside: `cmd/why/main.go` gets only the dispatch and
  usage lines.

## Approaches

1. **Bubble Tea and Lip Gloss** (chosen by the owner). Keys, resizing and redraw are handled, and screen
   behaviour is testable. About 20 more modules, from outside the Go team.
2. **`golang.org/x/term` only.** One Go-team dependency; key reading, drawing and resizing are ours.
3. **tcell.** About 7 modules; table and layout are still ours.

## Command

```
why tui [--file PATH] [--timeout DURATION] [--redact] [TARGET...]
```

- Targets take the same forms as for `why`. Those from `--file` come first, then the arguments.
- `--file`: one target per line; blank lines and lines starting `#` are skipped. A bad line stops the
  start with its line number, never its text, which may hold a password.
- With no target, the board is empty and says how to add one.
- `--redact`: the screen and the printed report use placeholders, one set for the whole session, so
  `private-ip-1` is the same address in every row. A target typed into the add field is visible as typed
  until it is accepted.
- Needs a terminal on both input and output, so the report cannot be redirected: copy it from the
  scrollback. Without one it says so (with the `docker run -it` form) and exits `2`.
- A host named `tui` is tested with `why tui:443`.

## The screen

```
why tui                                                      2 of 4 targets fail
  target               dns    route  tcp    tls    http    checked
> https://nas.lan      ok     ok     ok     FAIL*  ok      14:03:12
  db.lan:5432          ok     ok     FAIL   -      -       14:03:12
  https://github.com   ok     ok     ok     ok     ok      14:03:12
  192.168.1.1          -      ok     -      -      -       14:03:12
Verdict: The certificate or TLS set-up is at fault: certificate expired on 2026-12-19.
a add  d delete  r rerun  R rerun all  enter details  q quit
```

- Cells: `ok`, `warn`, `FAIL`, `skip`, or `-` where the check does not apply. The word carries the
  meaning; colour only repeats it, and `NO_COLOR` turns it off.
- `*` marks a check whose status differs from the previous run of that row.
- A row being tested shows `...` in place of its old results.
- The top line counts failing targets. When two or more fail and all fail first at the same check, it
  says so ("3 of 4 targets fail at dns"). It names no cause.
- The line above the keys is the selected row's verdict.
- A bare host shows only what was tested; the details say no port was given, so nothing was connected to.

**Details** (`enter`): the same text `why TARGET` prints, plus "was ok" style notes on changed checks.
`esc` goes back.

**Keys:** arrows or `j`/`k` move; `a` adds a target (a bad one shows why and stays in the field); `d`
removes the selected row; `r` and `R` rerun; `q` or Ctrl-C quits. A long list scrolls. A narrow terminal
shortens the target column first.

## Running checks

Each row runs `why.Run` when added and on rerun, up to 8 rows at a time, with `--timeout` per step as for
`why` (default `5s`). A row already running is not started again. Quitting does not wait for checks.

## On quit

The board and the verdict of each failing or warning row are printed to standard output as plain text,
so they stay in the scrollback. A row still being tested is printed as `not finished`, without old cells.
Exit code: `0` no row's last completed run had a failure, `1` one did, `2` wrong usage. A row with no
completed run counts as neither.

## Parts

- `internal/tui/`: the board model, keys and drawing. It takes the check as a function, so tests use
  made-up results and no network.
- `internal/why/redact.go`: redaction gains a form that shares one set of placeholders across results.
- `cmd/why/tui.go`: flags, the target file, the terminal check and the report.
- `Dockerfile`: no change expected; its licence step already covers new modules.

## Done when

Unit tests pass on Linux; the smoke test checks `why tui` in `full` (help, and the no-terminal message);
`docs/why.md` describes it; the README has a short section and a screenshot rendered from a real run of
the built image (test targets only, no private names or addresses); the image size change is reported in
the pull request; CI is green. Nothing is merged or released.

## Left to the builder

Colours, exact spacing, how the screenshot is rendered, and library versions.
