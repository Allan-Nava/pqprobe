# CLAUDE.md — pqprobe

`pqprobe` (`github.com/Allan-Nava/pqprobe`) dials one TLS endpoint with several
deliberately different client shapes and reports which classes of client can
still complete a handshake with it. One static Go binary, zero dependencies, no
application data ever sent: `internal/clientprofile` defines the client shapes,
`internal/probe` performs one handshake and classifies how it ended,
`internal/verdict` turns a set of results into a class and findings,
`internal/inventory` reads the target list, `internal/output` renders,
`cmd/pqprobe` is the CLI. `pq/` is the public Go API, the only importable package:
its exported fields are listed in `docs/compatibility.md`, a test holds the two
together, and removing, renaming or retyping one is a major version.
`contrib/quic` and `contrib/utls` are modules of their own, because they have
dependencies and the root module has none; CI builds, tests and scans each of them.

This file is the Claude Code copy of the operating brief. [AGENTS.md](AGENTS.md)
is the original — when the two disagree, AGENTS.md wins and this file gets
fixed.

[INTENT.md](INTENT.md) says **why** the tool exists, what it commits to and what
is deliberately out of scope. Read it before proposing a feature: a non-goal
there is a decision, not a gap.

## Working rules (ALWAYS)

- **Every feature earns its place against one sentence**: *say which client
  classes this endpoint still accepts, and how it refuses the others*. A check
  that grades a TLS configuration belongs in `testssl.sh`; a check that watches
  certificate lifecycles belongs in
  [checkfleet](https://github.com/Allan-Nava/checkfleet); anything that sends a
  request belongs somewhere else entirely.
- **Zero dependencies, no requests, no subprocesses.** `go.mod` has no `require`
  block and CI enforces it, along with a grep that fails the build on `net/http`
  or `os/exec`. pqprobe handshakes and closes. That is what makes it safe to
  point at production, and it is a product property, not an aesthetic.
- **A profile is a capability class, never a fingerprint.** Go's `crypto/tls`
  cannot reproduce Chrome's ClientHello, and no report may imply that it can.
  Profiles pin *groups and versions*; the client names travel as prose so a
  finding can say who is affected.
- **Grade against the baseline.** Every post-quantum conclusion is conditional
  on the classical profile having connected. An endpoint nobody reached is
  `unreachable` with an ERROR — grading it would put every firewalled host in
  the "intolerant" bucket, and a monitoring system that does that is one nobody
  reads.
- **An alert is not a reset.** The peer that declines a group has negotiated;
  the peer that vanishes mid-hello is broken for every client that offers
  ML-KEM. `Kind.Abrupt()` is the only predicate that may stand for this
  distinction — do not re-derive it from error strings at the call site.
- **Capability and certificate stay separate.** The dialler never verifies; the
  chain is verified afterwards from what the peer sent. A tool that reported an
  expired certificate as "refuses post-quantum clients" would be worse than no
  tool.
- **Exit 0 whenever the probe ran.** Findings are output. Only `--exit-on`
  produces a non-zero exit; a usage error or an unparseable target list exits 2.
- **Worst findings first**, in every renderer, and a finding carries `Value`/
  `Unit` wherever there is a number, so a machine consumer never parses
  `Message`.
- **Test first, always.** The failing test lands before the implementation. The
  URL-versus-SNI parsing bug (`?q=1` read as a server name) was found this way,
  by a table case written before the parser was finished.
- **Backlog first**: work exists in `BACKLOG.md` with a `PQ-n` id, and
  `ROADMAP.md` is generated — run `scripts/backlog.sh roadmap` after editing the
  backlog or CI fails. Commits and CHANGELOG entries reference the id.
- **The machine-facing documents are golden-tested.** `--json`, both
  `--findings` shapes, the Prometheus textfile and the markdown report are
  compared byte for byte against `internal/output/testdata/`. A deliberate
  change is `go test ./internal/output/ -update` **in the same commit**, and the
  diff is the review: it is a change to somebody else's parser, not to a file of
  ours.
- **Align everything**: a new profile, class or flag lands in the same commit as
  its README row, its `--help` text, its tests, the backlog tick and the
  CHANGELOG line.
- **Every commit is a version.** Not "releases happen when enough has piled
  up": a commit lands with its own dated `## [X.Y.Z]` section (Keep a Changelog)
  and an annotated `vX.Y.Z` tag on it. `scripts/release.sh <X.Y.Z> --commit` is
  how you commit here — it runs every gate, dates the section, rewrites
  `ver=unreleased` in the backlog, regenerates the roadmap, then makes **one**
  commit and the tag. `minor` when a capability appears (a profile, a class, a
  flag, an output, a delivery route); `patch` for fixes and documentation.
  `scripts/version.sh check` is the gate that keeps it honest, and CI runs it.
  The point is that `CHANGELOG.md` becomes the dated history of the *tool*
  rather than of the code, and `git log` can answer "when did this behaviour
  change?" without reading diffs.
- **Work lands on a branch, through a pull request, with green CI.** `main` is
  protected by a GitHub ruleset — no direct push, no force, no deletion — and a
  `pre-push` hook says the same thing locally before the network does
  (`scripts/hooks.sh install`, asserted by `scripts/hooks_test.sh`). The loop
  is: branch, `scripts/release.sh <X.Y.Z> --commit`, push the **branch**, open
  the PR, wait for the checks, merge. The gates that matter — race, fuzz,
  interop, the golden documents, the two-way flags check — run on the pull
  request, and a direct push is a release whose gates ran only on the machine
  that was in a hurry.
- **Never push `main` or a tag yourself**, even from a branch — the merge and
  the tag are the maintainer's call, and the tag is what starts the Release
  workflow. No `Co-Authored-By` trailers.

## Pattern for adding a profile or a class

1. **Backlog first**: a `PQ-n` with a milestone, `prio`, `size` and `labels`.
   Regenerate the roadmap.
2. **Red first**: stand up a local server in the test with the property planted
   — a restricted group list, a version ceiling, a ClientHello size limit — and
   watch the assertion fail for the right reason. No production endpoint is ever
   named in a test.
3. **A profile pins its groups and versions.** Falling back to Go's defaults
   means the run proves something different after every toolchain upgrade.
4. **A class states what to do about it.** The `Hint` names the affected clients
   and the next action, because the class name alone tells an operator nothing
   at 03:00.
5. **Two tests minimum**: one that plants the condition and asserts it is found
   *and correctly attributed*, and one that asserts a healthy endpoint stays
   quiet.
6. `go test -race ./...`, `gofmt`, `go vet`.
7. **Close the loop**: a CHANGELOG entry referencing the `PQ-n`, then
   `scripts/release.sh <X.Y.Z> --commit` — it ticks the backlog, regenerates the
   roadmap, commits and tags. No push.

## Known traps / technical rules

- **A scripted edit that does not match is silent.** Three times in this
  repository an anchor stopped matching — once because `gofmt` had realigned
  struct tags, once because a paragraph had been reworded — and the file was
  written back unchanged while everything downstream believed the edit had
  landed. `--watch` shipped with its loop never called, and only running the
  binary found it. So: assert the anchor before replacing, re-read a file a
  formatter may have touched, and **run the feature** rather than trusting the
  diff. `scripts/gates_test.sh` and the two-way flags/`--help` test exist
  because a missed edit is invisible to every other gate.

- **A large ClientHello is split across TCP segments**, and a middlebox that
  drops the second one produces a hang, not an error. That is why `KindTimeout`
  counts as abrupt: on a post-quantum profile a timeout is a size symptom, not a
  slow server.
- **Go reports a locally generated alert as a plain error string**, not as
  `tls.AlertError` — "no mutually supported protocol versions" and "tls: server
  selected unsupported group" never become typed alerts.
  The classifier tests the string as well, and both paths mean *civil refusal*.
- **`InsecureSkipVerify` is load-bearing here.** It is not a shortcut: it is
  what keeps an expiry problem from being reported as a capability problem.
  Never "fix" it.
- **The URL form is parsed before the `=sni` form.** A query string contains an
  `=`, so splitting on it first turns `https://h/x?q=1` into a probe of `h` with
  server name `1` — a silently wrong result rather than an error.
- **`[group:vars]` is not a list of hosts**, and `ansible_host=` is the address
  that actually resolves. Both rules exist because the alternative is a page of
  DNS errors that look like a real finding.
- **Profiles of one endpoint are dialled in sequence.** Three connections
  landing at once measures a connection limit instead of a capability.
- **Post-quantum key exchange is a TLS 1.3 feature.** An endpoint that tops out
  at 1.2 can never satisfy a PQ-required client, whatever its group list says —
  that is `no-tls13`, and it is a ceiling rather than a setting.

## graphify

**This section is deliberately Claude-only.** The rule at the top of this file —
CLAUDE.md is a copy of [AGENTS.md](AGENTS.md), and a divergence means AGENTS.md
wins — does not apply to it: `graphify` is a Claude Code integration written by
`graphify claude install`, AGENTS.md stays tool-neutral (the sibling repos do
the same), and "fixing" the divergence by deleting this would remove the only
place the graph is documented.

The graph itself is **not** in the repository: `graphify-out/` is gitignored
because it is derived from the sources, and it is not a CI gate either — that
would make graphify a build dependency of a project whose whole point is having
none.

It may not exist on this machine: when `graphify-out/` is missing, read the sources, or build the graph with `graphify build .`.

Rules:
- For codebase questions, first run `graphify query "<question>"` when graphify-out/graph.json exists. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for focused concepts. These return a scoped subgraph, usually much smaller than GRAPH_REPORT.md or raw grep output.
- If graphify-out/wiki/index.md exists, use it for broad navigation instead of raw source browsing.
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no API cost).
