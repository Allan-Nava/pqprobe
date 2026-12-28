# Changelog

All notable changes to pqprobe are recorded here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the versioning is
[Semantic Versioning](https://semver.org/). Every release is a tagged `vX.Y.Z`
with its own section; `minor` for new profiles, checks or flags, `patch` for
fixes. Items reference their `PQ-n` id in [BACKLOG.md](BACKLOG.md).

## [1.1.7] - 2026-12-28

### Changed

- **Built and tested with Go 1.27, on GitHub Actions for Node 24 (PQ-83).** The
  released binaries and the container image move from Go 1.26 to 1.27. Building from
  source still needs only Go 1.26, and the build matrix now reads that version from
  `go.mod`, so the promise is checked. Renovate opens one PR for all the actions and
  one for the Go toolchain, instead of one each.

## [1.1.6] - 2026-12-23

### Changed

- **`CLAUDE.md` describes the public API and the `contrib/` modules.** It named
  every package but `pq/`, the one other programs import, and did not say that
  `contrib/quic` and `contrib/utls` are modules of their own. It also no longer
  assumes the knowledge graph exists on the machine. Documentation only.

## [1.1.5] - 2026-12-08

### Fixed

- **The Homebrew cask installs on Intel Macs again, with a hook Homebrew still
  supports** (PQ-82). The weekly check failed on `macos-15-intel`, where an older
  Homebrew could not read the cask GoReleaser writes, and the quarantine strip was a
  Ruby `postflight` that GoReleaser has deprecated. The hook is now Homebrew's
  install steps (`must_succeed: false`, so a failed strip still leaves an install),
  and the check updates Homebrew before installing, as a user's install does.

## [1.1.4] - 2026-12-01

### Security

- **`contrib/utls` on fixed dependencies, and contrib/ scanned in CI (PQ-81).**
  `golang.org/x/crypto` 0.36.0 → 0.52.0, `github.com/klauspost/compress`
  1.17.4 → 1.20.2 and `github.com/andybalholm/brotli` 1.0.6 → 1.2.7 close the
  16 alerts on the module (7 critical) and the two govulncheck also reported.
  The root module is unchanged: it has no dependencies. The alerts had piled up
  because the `govulncheck` job only scanned the root; it now walks every module
  under `contrib/`, and `scripts/contrib_test.sh` asserts it does.

## [1.1.3] - 2026-11-27

### Changed

- **The compatibility page lists the fields of `pq/`, with their types
  (PQ-79).** The Go API table named the exported functions and types but not
  the fields of the structs, so PQ-71 could add five fields to `pq.Options`
  without the page moving — and a field removed, renamed or retyped, which is a
  major for an embedder, would not have moved it either. Every exported field is
  now a row, `Options.Timeout` · `time.Duration`, and a test reads the structs
  with `reflect` to assert the table has a row and a type for each one.

## [1.1.2] - 2026-11-27

### Fixed

- **The Homebrew check tries Apple Silicon again (PQ-80).** GitHub retired the
  `macos-14` runner image, and a job that asks for a retired image is not
  failed but cancelled, next to an Intel leg that stays green: from 2026-11-09
  the weekly run of `brew.yml` looked healthy and never installed the cask on
  arm64. The leg runs on `macos-15`, and `scripts/goreleaser_test.sh` fails on
  any workflow that asks for a retired macOS image, or on a `brew.yml` without
  both an arm64 and an Intel leg.

## [1.1.1] - 2026-11-01

### Added

- **`docs/certificates.md`: the projection's arithmetic, where it can be checked
  (PQ-75).** `chain-projection` reports a number computed from FIPS 204
  parameter sets; until now the only published explanation was "roughly 4 KB per
  certificate" in the background page, and *roughly* is exactly what a planner
  cannot use.

  The page is generated from `mldsaSets` — the same table the code computes
  with — so the sizes on it cannot drift from the sizes in a finding. The worked
  example goes further: it is produced by calling `chainProjection` itself, so
  the page cannot state an arithmetic the code does not perform. One test
  asserts the total the page prints is the total the finding carries; another
  that every parameter set in the table is described, because a size that turns
  up in a message with nowhere to look it up is the same gap one level down.

  It also draws the boundary this milestone kept having to restate: the
  **ClientHello** is the client→server size problem (`--size-sweep`,
  `hello_bytes`) and the **certificate flight** is the server→client one
  (`chain-projection`, `--cert-headroom-warn`). They fail for the same reason in
  opposite directions, and conflating them is how somebody shortens a
  certificate chain to fix a ClientHello problem.

## [1.1.0] - 2026-11-01

### Added

- **`--cert-headroom-warn`: the headroom threshold PQ-72 deliberately left out
  (PQ-74).** A projected chain past roughly 14 KB no longer fits the ten-segment
  initial congestion window most stacks still ship, which is where a handshake
  stops costing one round trip and starts costing two — or stops working, on a
  path that already dislikes large flights. Past the threshold the
  `chain-projection` finding becomes a WARN; the default is 14000 bytes and `0`
  turns it off, because 14 KB is a default and not a law.

  `pq.Options.CertHeadroomWarn` carries it too, with the zero value meaning the
  default and `-1` meaning off — the reading `Timeout` and `Concurrency` already
  have, since a struct an embedder did not fill in has to mean the usual run.

  Two things kept deliberately in hand. The message is worded as the condition
  it is — *would be*, not *is* — because nothing serves ML-DSA certificates yet
  and a sentence that said otherwise would send somebody looking for a problem
  that is not there. And the threshold grades the **finding**, never the
  endpoint: a `pq-ready` endpoint with a 60 KB projected chain stays `pq-ready`,
  which has its own test, because turning a working endpoint into a failure over
  a migration nobody has started is how a monitoring system becomes one nobody
  reads.

  What the hint says is actionable today: not the signature, which is somebody
  else's roadmap, but the length of the chain — one intermediate fewer is the
  cheapest kilobytes there are.

## [1.0.0] - 2026-09-22

The version number is the only thing that changes here. That is the point of it.

pqprobe has answered the same question since 0.1.0 — **which classes of client
can still complete a TLS handshake with this endpoint, and how does it refuse the
others** — and 1.0 does not add to it. What 1.0 says is that the answers now come
in shapes somebody else can build on, and that those shapes will not move without
a major.

### What is now promised

- **The documents.** `--json`, both `--findings` shapes and the Prometheus
  textfile carry a `schema` number, and [docs/schema.md](docs/schema.md) — generated
  from the types that render them — says what every field means, what the wrapped
  `id` is a fingerprint of, and which parts are allowed to grow (PQ-69, PQ-70).
- **Everything else on the surface.** [docs/compatibility.md](docs/compatibility.md),
  generated from the code it describes, states what a major, a minor and a patch
  mean for the 31 flags, the three exit codes, the 11 classes, the 19 checks and
  the exported surface of `pq/` (PQ-78).
- **The Go API.** `pq.Options` asks everything the command line asks, including
  STARTTLS, the per-group pass, the size sweep and Encrypted Client Hello, with
  the same rule: an unknown value is an error, never a quietly different run
  (PQ-71).

### What is deliberately still not promised

The prose of a message or a hint, anything under `internal/`, `contrib/`, how
many findings a run emits, and every measured number — those describe the
endpoint and the network rather than this tool. Read `check`, `status`, `class`,
`value` and `unit`, which exist so that nothing has to parse a sentence.

### What has not changed, and will not

Zero dependencies. No request, no application data, no credential, no
subprocess — a handshake and a close, which is what makes it reasonable to point
at production. A civil refusal and an abrupt one stay different things, and
`Kind.Abrupt()` stays the only place that distinction lives. No endpoint is
graded that nobody reached. The dialler never verifies, so a certificate problem
can never be reported as a capability problem. Exit 0 whenever the probe ran.

## [0.52.0] - 2026-09-22

### Added

- **`pq.Options` can ask what the CLI can ask (PQ-71).** `StartTLS`,
  `PerGroup`, `SizeSweep`, `ALPNCheck` and `ECHConfig`. Until now an embedder
  who wanted the answer for port 587, or the per-group breakdown a migration is
  planned against, had to shell out to the binary — which is the thing `pq/`
  exists to avoid.

  The extra passes are extra *profiles*, appended in the same order the CLI
  appends them, so the binary and the library cannot dial different runs from
  the same request. And the refusals come first, with the rule the command line
  has: an unknown `StartTLS` protocol and a value that is not an ECHConfigList
  are errors **before** anything is dialled. A library that quietly ignored
  `StartTLS: "gopher"` would return a report about implicit TLS on port 587 and
  call it an answer.

  This was the last item standing between the tool and a 1.0: declaring a major
  while the public Go API could not do what the binary does would mean the first
  thing after it is an embedder writing code around an absence.

### Changed

- **The ECHConfigList validation moved to `internal/probe`** and the CLI calls
  it, keeping only the flag name in its own error message. Two copies of a
  validation is how a binary and its library come to disagree about what they
  accept.

## [0.51.0] - 2026-09-22

### Added

- **`docs/compatibility.md`: what a major, a minor and a patch mean (PQ-78).**
  The schema page says when a *document* contract moves. Nothing said the same
  for the rest of the surface — the flags, the exit status, the class names, the
  check names, the `pq/` API — and a 1.0 is exactly a promise about those.

  The page is generated from the code it describes: the flag set as the binary
  declares it, `verdict.Classes()` with their descriptions, the check names read
  out of the two places that write them, and the exported surface of `pq/`
  walked with `go/ast`. The prose — what a major is for, what is deliberately
  not stable, how long a deprecated flag keeps working — lives in the generator,
  so half the page cannot go stale while the other half regenerates.

  Reading the checks from the verdict alone would have under-promised three of
  them: `egress`, `resolver` and `net` are said once for the whole run by the
  CLI, not by the verdict. The generator reads both places, and a second gate
  ties the list to [docs/findings.md](docs/findings.md) — a check the tool emits
  and that page never describes is a promise nobody documented.

  What the page refuses to promise is as deliberate as what it does: the prose
  of a message or a hint, anything under `internal/`, `contrib/`, how many
  findings a run emits, and every measured number. A deprecated flag keeps
  working for at least two minor releases and says so on stderr; nothing is ever
  repurposed; an unknown value is always an error, never a quietly different run.

## [0.50.0] - 2026-09-22

### Added

- **`signatures`: what signs this chain today (PQ-73).** `chain-projection` says
  what the chain costs once it moves; this is the inventory the move gets
  planned against — how many endpoints are RSA-2048, how many ECDSA P-256, which
  ones carry an intermediate from a different era than their leaf. The
  certificates were already parsed and none of it was written down.

  One finding per endpoint: the leaf's key and signature algorithm in the
  message, every certificate in the hint, and the leaf's key size as
  `value`/`unit` — "how many endpoints are still 2048" is the fleet question it
  exists to answer, and it should not require parsing prose. `probe.Cert` gains
  `key_alg`, `key_bits` and `sig_alg`.

  `key_bits` is absent rather than zero for a key kind this build cannot size: a
  made-up number in an inventory is worse than a blank. And the finding does not
  grade — whether RSA-2048 is good enough, or SHA-1 unacceptable, is a
  configuration opinion, and configuration opinions are `testssl.sh`'s job. This
  records what the peer sent, because it is in hand and because it decides what
  the chain costs when the signature changes.

## [0.49.2] - 2026-09-21

### Fixed

- **The fuzz gate could not tell a finding from a flake (PQ-77).**
  `FuzzLDAPResponse` came back `context deadline exceeded` on a loaded CI runner
  after 1.1M executions, with **no** failing input saved — and passed locally at
  5.1M executions on the same commit. That is the fuzzing coordinator missing
  its own shutdown deadline, not a parser that hangs, and it failed the whole
  gate as though a bug had been found.

  The distinction Go already makes is the one to read: a real finding is written
  to `<package>/testdata/fuzz/<target>/`, becomes a permanent seed, and
  reproduces under a plain `go test` without the fuzzer. So the gate now retries
  **once**, and only when nothing was saved. Retrying a gate is a way to hide a
  real bug, which is why the rule is that narrow and why
  `scripts/fuzz_test.sh` exists to keep it there: it drives `fuzz.sh` with a
  fake `go` and asserts that a deadline is retried, that the same deadline twice
  still fails, and that a saved input fails immediately rather than costing
  another minute first.

## [0.49.1] - 2026-09-21

### Fixed

- **The `action` job could never pass on a pull request.** It exercises the
  composite action with `uses: ./` and `version: ${{ github.sha }}` — and on a
  `pull_request` event that is the synthetic merge commit, which exists only as
  refs/pull/N/merge and which the Go module proxy cannot fetch: `invalid
  version: unknown revision`. Green for two years of pushes straight to main,
  red on the very first pull request under the new practice. Now the head sha
  with a push fallback, and `scripts/action.sh` refuses the bare `github.sha`
  form so it cannot come back.

- **Three releases shipped saying `unreleased`, and a dozen backlog items kept
  `ver=unreleased` after they went out.** `release.sh` dates the section written
  as `## [Unreleased]`; a section written as `## [X.Y.Z] - unreleased` names the
  version, so `release_state` read it as *already prepared* and skipped the
  preparation entirely — both the date **and** the rewrite of `ver=unreleased`
  in the backlog, which is the same step. Nothing announced it, because nothing
  looked past the version number: 0.47.0, 0.48.0 and 0.49.0 all went out
  undated, and the backlog lost the shipping version of 28 items.

  `release_state` now requires an actual date before calling a section prepared,
  the dating step accepts both forms, and `version.sh check` — the gate that
  runs in CI on every tag — fails on a section that names a version without a
  date. The three sections are dated from their tags, and the 28 items carry the
  release that first described them in the CHANGELOG.

  Both of these are the same shape as the failure that started the practice
  change: not a wrong answer, but a path nobody had exercised.

## [0.49.0] - 2026-09-21

### Changed

- **`main` is no longer pushed directly (PQ-77).** Everything lands through a
  pull request whose CI went green. Not because a direct push is dangerous in
  itself, but because the gates that matter run *there*: the race detector, the
  fuzz pass, the interop lab, the golden documents, the two-way flags check. A
  push straight to main is a release whose gates ran only on the machine that
  was in a hurry.

  A GitHub ruleset on `main` is the enforcement — no direct push, no force, no
  deletion, and the core checks required before a merge. It is the half that
  works regardless of which machine the push comes from.

### Added

- **`scripts/hooks/pre-push`, and `scripts/hooks.sh` to install it.** The local
  half: it refuses a push to `main` offline, before the network does, and says
  what to do instead rather than only saying no. `PQPROBE_ALLOW_MAIN_PUSH=1` is
  the way past it, deliberately explicit and loud — a hook nobody can get past
  on the one day it matters is a hook that gets deleted rather than overridden,
  and a deleted hook protects nothing on every other day.

  The hook is **copied** into `.git/hooks` rather than pointed at with
  `core.hooksPath`: setting that would take `.git/hooks` out of service, and
  this repository already has hooks living there that nothing in it installed.
  Protecting a branch by breaking somebody else's tooling is not a trade worth
  making.

- **`scripts/hooks_test.sh`**, which drives the hook the way git drives it — two
  arguments, the refs on stdin — against a throwaway repository: a test that
  proved the hook works by *not pushing* would pass with the hook deleted. It
  asserts the refusal, the feature branch that must keep working, a deletion of
  main, the override, a mixed push, and that the installer leaves existing hooks
  alone. Wired into CI and `release.sh`, which `gates_test.sh` now enforces.

### Added

- **Milestone M16 — v1.0.0.** A 1.0 is a promise that what other people built
  against does not move without a major. Most of it is already kept and tested;
  what is left is PQ-71, the public `pq/` API that cannot ask what the CLI can
  ask, and PQ-78, the compatibility promise written where it can be checked.

## [0.48.0] - 2026-09-17

### Added

- **`chain-projection`: what this chain weighs once it is signed post-quantum
  (PQ-72).** Key exchange is the migration happening now; authentication is the
  next one, and it fails in the same shape for the same reason — an ML-DSA-65
  signature is 3309 bytes and its public key 1952, where ECDSA P-256 spends 64
  and 65. Until now the tool said what the chain costs *today* and left the rest
  to a hint in prose, which no consumer can threshold on and no operator can
  paste into a capacity decision.

  The projection is arithmetic over numbers already in hand: a post-quantum
  certificate is the same certificate with its subjectPublicKeyInfo and its
  signature replaced, and both arrived in the handshake. So `probe.Cert` now
  records `key_bytes` and `sig_bytes` from the DER the peer sent, and the
  finding carries the ML-DSA-65 total as `value`/`unit`, both parameter sets in
  the message, and the per-certificate breakdown in the hint — one fat
  intermediate is a different problem from three ordinary certificates.

  What it deliberately does not do is grade. A projection is not a probe, and an
  endpoint that works today must not acquire a warning over a migration nobody
  has started; the threshold and the flag that moves it are PQ-74. What it also
  does not do is guess: a result missing those sizes produces no projection
  rather than one computed from zeros, which would claim the chain grows by the
  full ML-DSA weight with nothing coming out — wrong by kilobytes, in the
  alarming direction, on a document that reads like a measurement.

  The assumptions travel with the number, in the finding and in
  [docs/background.md](docs/background.md): the FIPS 204 sizes, nothing else
  changed, every certificate moving. A projection whose assumptions are not
  visible is a number nobody trusts twice.

## [0.47.0] - 2026-09-13

### Added

- **Every machine-facing document says which contract it speaks (PQ-70).**
  `--json` and `--findings=wrapped` carry `"schema": 1`, and the Prometheus
  textfile carries `pqprobe_schema_version`. Until now the only thing in a
  pqprobe document a parser could branch on was the string `pqprobe`, so a
  consumer had no way to tell a document it understands from one written by a
  build that moved a field — it could only fail at the field, in production, at
  the point where the answer was needed.

  The number moves when the **shape** moves: a field renamed or removed, an
  object nested differently, an array that becomes an object. It does not move
  for a new field, a new class, a new check or a new metric family — a number
  that moved every release is a number nobody pins. The flat `--findings` array
  has nowhere to carry it, and the page says so rather than leaving somebody to
  wonder: its contract is the finding object, and it moves with the same number.

- **`docs/schema.md`, generated from the types that render the documents.**
  Every field, its JSON type, whether it is always present, and what it means —
  including what the wrapped `id` is a fingerprint of (the first six bytes of
  `sha256(check|target)`, deliberately not the message, which carries days and
  byte counts that change on their own) and which parts of a document are
  allowed to grow. A reflection walk builds the tables, so a field added,
  renamed or removed changes the page in the same commit; a field with nothing
  said about what it means is a failing test rather than an empty cell.

### Changed

- **`--baseline` refuses a document from a newer schema** instead of half-reading
  it: the fields it would be read for may mean something else. A document with
  no `schema` at all is still read — every baseline on disk today has no number,
  and an upgrade that lost a history would be worse than no gate.

## [0.46.1] - 2026-09-13

### Fixed

- **The `pq-other-hybrid` row appeared twice in the README's class table**, in
  two wordings that differed by one character. Both landed in the same commit
  (0.40.0): the edit that inserted the row was applied twice, the second run
  finding its anchor — the `no-tls` row — still present and still unique. The
  lesson is not the typo but that nothing compares that table against
  `verdict.Classes()`, the way the two-way test compares the flag set against
  `--help`.

## [0.46.0] - 2026-09-06

### Added

- **Golden files for every machine-facing document (PQ-69).** `--json`, both
  `--findings` shapes, the Prometheus textfile and the markdown report are now
  compared byte for byte against `internal/output/testdata/`. None of those
  shapes was asserted anywhere: renaming a field, dropping a metric label or
  reordering a nested object passed every gate in this repository and broke a
  consumer in silence — the same failure mode the audit found inside the tool,
  one layer out.

  The fixture runs through `verdict.Evaluate` with a fixed clock rather than
  hand-written findings, so the golden is a contract over the whole pipeline
  from results to document. It covers the shapes that vary: a healthy endpoint,
  one cut off mid-hello, one nothing answered, findings with `value`/`unit`,
  findings with a hint, and a class that is not a grade.

  A deliberate change is `go test ./internal/output/ -update` in the same
  commit, and the diff is the review. Proved by renaming `tool` to `toolname`
  and watching it go red, because a gate nobody has seen fail is a gate nobody
  knows works.

## [0.45.0] - 2026-09-06

### Added

- **Fuzzing and property tests, wired into CI and every release (PQ-66, PQ-67,
  PQ-68).** The audit found seven bugs in code every gate called green, and they
  had one shape: an invariant stated in prose, checked by a test written by
  whoever wrote the code. A fuzzer does not share the author's assumptions, and
  Go has one in the standard library, so this costs no dependency.

  Seven targets. Five drive the parsers that read bytes an *endpoint* chose — a
  DNS answer with its compression pointers, an LDAP response, a MySQL greeting,
  an XMPP element — where a panic is not a wrong answer but a monitoring tool
  that dies halfway through somebody's fleet. One asserts the verdict's
  invariants over *generated* result sets: the class is one `explain` knows, no
  post-quantum grade without a working baseline, no negative byte counts, every
  number carries a unit, findings sorted worst-first. One does the same for the
  target parser.

  `scripts/fuzz.sh` discovers the targets rather than listing them — a target
  added without a line somewhere would never run and nothing would say so. CI
  gives each 40s, `release.sh` 10s, and the seed corpus runs in every
  `go test`.

### Fixed

Four more bugs, all found by the new tests within minutes of writing them.

- **`ech` could report a negative size.** The guard added the same day by PQ-65
  tested for a hello of zero bytes, not for a negative *difference*. ECH cannot
  make a hello smaller, so the pair is reported only when the difference is
  positive; the ALPN pair got the same correction. The failing input is
  committed under `testdata/fuzz` and is a plain test case from now on.

- **`origin.example:` parsed to an empty port**, so the run dialled
  `origin.example:` and failed with an error about an address rather than about
  the line somebody typed.

- **`]:` parsed to the host `]:`**, producing the address `[]:]:443` — which
  nothing can dial and no message explained. A colon in a host is now allowed
  only where the host really is an IPv6 literal.

- **`origin.example=#0000` sent `#0000` as a server name.** The same family as
  the `?q=1` bug, which had been fixed for the URL form only. A server name
  carrying a path, a query or a fragment is a usage error naming the word.

## [0.44.1] - 2026-09-06

### Fixed

Seven bugs from one audit of `internal/`, `cmd/` and `pq/` (PQ-65), each with a
failing test in front of the fix.

- **A number derived from a hello that never went out — three times.** A sweep
  step that failed before writing read as *no size limit found in the swept
  range*; the ALPN pair reported `Value: -1519` with a hint beginning "-1519
  bytes of ALPN is the difference"; the ECH pair called the whole hello the cost
  of ECH. Zero is a real byte count, and using it as a sentinel is how a probe
  that never reached the wire becomes evidence. 0.29.2 fixed this once for the
  case where *every* attempt wrote nothing; the mixed case survived it. Each now
  says what was not measured instead of inventing a number.

- **XMPP stopped reading at `<proceed`, mid-element.** With the rest of the
  element in a later TCP segment, those plaintext bytes were still in the socket
  when the TLS handshake began: `tls.Client` read them as a record header, the
  kind was `record` — which is abrupt — and a healthy XMPP server was graded
  `pq-intolerant`. The worst of the seven, since not saying that is the tool's
  one job. Reproduced by splitting the element across two writes.

- **The generated zsh completion overwrote zsh's own `words` array**, which *is*
  the command line being completed, so the `explain`, `--exit-on` and
  `--min-severity` branches read the class list instead and could never match.

- **`--port` replaced a port the operator had written.** `--port 8443
  origin.example:443` probed an endpoint nobody named; the flag is documented as
  the default "for targets written without one", and `Target.PortWritten` now
  records which is which.

- **`pq.Probe` dropped unparseable targets** unless every one of them failed, so
  an embedder's fleet check reported on nine nodes out of ten and looked
  complete. They arrive as reports with class `unreachable` and an ERROR saying
  why — the same contract as every other target that cannot be probed. Callers
  will see rows they did not see before, which is the point.

## [0.44.0] - 2026-09-06

### Added

- **HAProxy, Envoy and both mTLS legs in the lab (PQ-64).** Seventeen cases now,
  all green. The most valuable part is not the one the item named: Envoy is
  **BoringSSL**, so the alert-versus-reset distinction — the one thing this tool
  exists to get right — now holds across three independent TLS implementations
  rather than Go's plus OpenSSL. If it were a property of a library instead of a
  property of TLS, this is where it would have shown.

  Both mutual-TLS legs are asserted against a server that really does demand a
  client certificate. On TLS 1.3 the class stays `pq-ready` and what the report
  owes the reader is the `client-auth` finding — exactly what PQ-26 claimed and
  could only demonstrate against Go until now — so the case asserts the class
  *and* the finding. On TLS 1.2 the handshake fails and the class is
  `mtls-required`, the leg that had never met a real implementation.

  **M11 is complete.**

## [0.43.0] - 2026-09-06

### Added

- **Every `--starttls` protocol, against a real daemon (PQ-63).** Postfix,
  Dovecot, OpenLDAP, MySQL and Postgres are in the lab, plus a Postgres with TLS
  switched off asserting `no-tls`. Each negotiation was written from an RFC and,
  until now, asserted only against an in-process fake that agreed with our
  reading of it by construction — the BER StartTLS request most of all. FTP had
  already shown what that costs: a real server's banner turned a healthy
  endpoint into a refusal, and only running it against one found that.

  Third-party daemons are asserted as `any-tls` — *the negotiation reached a
  handshake* — because what is under test is the upgrade, not the group list
  somebody's image ships with; pinning that would turn an upstream improvement
  into a red build. Servers the lab configures itself keep exact classes.

  Two things the containers taught: Dovecot greets with **two lines**, the first
  a provisional `* OK Waiting for authentication process to respond..`, and
  Dovecot 2.4 rewrote its configuration schema — so that case is pinned to 2.3,
  since chasing a config format is not what the lab is for and the IMAP on the
  wire is the same. Readiness also had to learn two ways of asking, because the
  MySQL image ships no `nc`: it said "never answered" about a server whose own
  log had already printed "ready for connections".

## [0.42.0] - 2026-09-06

### Added

- **The wall, reproduced against a real server and a real packet filter
  (PQ-62).** The class pqprobe exists for had only ever been asserted against a
  Go listener with a size limit planted by hand. The lab now runs an OpenSSL 3.5
  behind `iptables -m length --length 1000:65535 -j DROP`, which is what a
  middlebox unable to carry the second segment of a large ClientHello does to a
  connection: the classical hello (~285 B) crosses, the hybrid one (~1.5 KB)
  never arrives, and pqprobe reports `pq-intolerant` with a timeout reproduced
  on the second dial — a wall, not a flap.

  A second case runs `--size-sweep` against the same filter and asserts the
  report *finds* it, so the number the tool quotes is measured against a
  threshold whose value is known. The case table grew a column for assertions
  beyond the class.

### Fixed

- **Two faults in the lab harness, neither in pqprobe.** `openssl s_server`
  serves one connection at a time and exits on a client that completes a
  handshake and closes without reading its `-www` response, so every case after
  the first looked like a dead port; it runs in a restart loop now. And
  readiness was asked from *outside* the container, where `docker run -p`
  publishes the port before the server exists — "ready" answered within a second
  and five servers came back `tls-broken` at once, which is never what five
  different servers do. Readiness is now asked inside the container.

## [0.41.0] - 2026-09-06

### Added

- **An interop lab, against stacks that are not Go (PQ-61).** Every other test
  here stands up a listener from Go's own `crypto/tls`, which means the
  alert-versus-reset distinction the whole tool rests on had only ever been
  checked against an implementation that shares our bugs.
  `scripts/interop.sh` points pqprobe at real servers and asserts the class each
  one deserves: OpenSSL 3.5 with hybrid plus classical groups (`pq-ready`),
  classical only (`pq-blind`), the P-256 hybrid alone (`pq-other-hybrid`), an
  OpenSSL with TLS 1.3 off (`no-tls13`), and nginx with a classical curve list
  (`pq-blind`). Five cases, all green.

  It runs as its own CI job and from `release.sh`, where it **skips** without
  Docker — a maintainer's laptop is not a reason to block a release. Containers
  are a CI dependency and never the binary's: `go.mod` is still empty, and this
  is what proves that what ships is right. The lab had already paid for itself
  before it was written — the first container stood up by hand is what found
  PQ-59.

  **M10 is complete.**

## [0.40.0] - 2026-09-06

### Added

- **The class `pq-other-hybrid` and the `hybrid` finding (PQ-60).** The sentence
  the report could not say: *post-quantum key exchange works here, but only in a
  group no browser sends*. An endpoint doing hybrid ML-KEM on
  `SecP256r1MLKEM768` — what a FIPS-shaped stack has — was reported
  `tls-broken`, which says the port is faulty when it is merely configured for
  somebody else.

  The rule that makes this safe: the single-group probes may **soften**
  `tls-broken` and may never create a grade. No real client dials one group at a
  time, and grading on that is how a peer gets called intolerant for declining
  P-521 — but they are evidence that a peer is not broken. The new class is BAD
  rather than ERROR: something was concluded, and ERROR is the bucket for
  endpoints that never answered.

  Both shapes verified against real OpenSSL 3.5.8: with only the P-256 hybrid
  the class moves to `pq-other-hybrid`; with the realistic FIPS list (that
  hybrid plus classical NIST curves) it stays `pq-blind` — browsers do get a
  handshake — while the `hybrid` finding says the work is a group policy rather
  than switching post-quantum on, because it is already on.

### Changed

- **`tls-broken` now points at the run that can tell the difference.** Its hint
  says to try `--per-group` before believing it: a peer that speaks only a
  P-curve hybrid looks exactly like a broken port and is not one.

## [0.39.0] - 2026-09-06

### Added

- **The other two hybrid groups (PQ-59).** Go exposes three — `X25519MLKEM768`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` — and pqprobe offered one. That was
  not a limitation of the language: an OpenSSL 3.5.8 server configured with the
  P-256 hybrid alone completes a handshake with Go today, and pqprobe called it
  `tls-broken` — a fully post-quantum endpoint reported as a faulty port. A
  FIPS-shaped stack is exactly where those groups turn up.

  All three are now in `--per-group`, named in reports, and known to `IsPQ` —
  which would otherwise have graded a completed `SecP256r1MLKEM768` handshake
  *classical*, so even an endpoint that connected came out `pq-blind`. The
  browser profiles are unchanged and deliberately so: Chrome and Firefox send
  X25519MLKEM768, a peer that speaks only a P-curve hybrid is still unreachable
  for them, and widening `pq-preferred` to hide that would be the same lie in
  the other direction. The class such a peer gets is still `tls-broken` — that
  is PQ-60.

### Changed

- **pqprobe requires Go 1.26** (go.mod, both contrib modules, the Docker image,
  the CI and release pins). The constants exist only there. Building on 1.25
  with raw codepoints would have compiled and produced a *different run* — the
  group advertised and never completed — which is the toolchain-dependent answer
  this project refuses everywhere else. The names reports print are pinned in
  `GroupName` rather than taken from Go's `String()`, with a test on the exact
  three, so a compiler upgrade cannot move what a run says.

## [0.38.0] - 2026-09-06

### Added

- **`pqprobe completion bash|zsh|fish` and `pqprobe man` (PQ-57).** Both are
  generated from the flag set and from the same help text the binary prints, and
  nothing is committed: there is no artefact that can go stale between releases,
  and no second place a flag has to be remembered. PQ-40 is the precedent — a
  flag declared in one place and documented in another drifts silently, and the
  two-way test that caught that only covered `--help`. A test now walks the
  FlagSet against all four outputs.

  Completing `explain` and `--exit-on` is most of the value: the classes are
  hyphenated, similar, and read off a report under pressure. `pqprobe man >
  /usr/local/share/man/man1/pqprobe.1` installs the page; it indents the help as
  a literal block rather than rewording it, because a second wording is a second
  thing to keep true. **M9 is complete.**

## [0.37.0] - 2026-09-06

### Added

- **`--exit-on` takes a class as well as a status (PQ-56).** "Fail the pipeline
  when an endpoint is `pq-intolerant`" had to be spelled `--exit-on BAD`, which
  also fires on `pq-refusing`, on a certificate about to expire, and on whatever
  BAD ships next — and a gate that fires for reasons its author did not choose
  is a gate somebody switches off. A status is still a threshold, at or above; a
  class is **exact**, because classes are not a scale. A word that is neither
  is a usage error listing both vocabularies, the way `explain` does.

### Changed

- **`--dns` governs every lookup the run makes (PQ-58).** It arrived with the
  ECH record and governed only that, so `--per-address` and the dial itself
  still went through the machine's own resolver — a run asking one resolver
  about ECH and another about addresses, reporting on two networks at once and
  saying nothing about the split. From inside a network, where the interesting
  answer is the internal one, that is not a preference but a wrong answer.

  It now reaches the address expansion *and* the dialler (`net.Dialer.Resolver`,
  which is the half that would have been missed: a target named rather than
  addressed is resolved by the dial). The resolver is Go's own rather than the
  system's, since the cgo path would ignore the flag, and one `resolver` finding
  says which one answered — two runs of the same fleet can disagree for this
  reason, and the report has to carry it.

## [0.36.0] - 2026-09-05

### Added

- **Four more ports: `--starttls ftp|nntp|ldap|xmpp` (PQ-53, PQ-54, PQ-55).**
  None of them is a port a browser will ever visit, which is exactly why nobody
  has noticed what their TLS stacks look like — and a directory server is the
  most likely thing in a fleet to be running one nobody has touched in a decade.

  FTP (`AUTH TLS`, RFC 4217) and NNTP (`STARTTLS`, RFC 4642) are SMTP's shape;
  NNTP greets `200` **or** `201` depending on whether posting is allowed, and
  both are a healthy server. LDAP is the extended operation of RFC 4511 §4.14 —
  a BER-encoded request carrying OID `1.3.6.1.4.1.1466.20037`, with **no bind**
  and therefore no credentials — and a non-zero result code arrives as `no-tls`
  with the server's own diagnostic quoted, because "unwilling to perform" and
  "protocol error" send an operator to two different files. XMPP opens a stream
  and asks for `<starttls/>`, carrying the `to=` attribute pqprobe already sends
  as SNI: a virtual host answers for whatever it is asked about, which is the
  same reason the `1.2.3.4=origin.example` form exists.

  Everything the rest of `--starttls` promises still holds: only the negotiation
  goes on the wire, and a peer that will not upgrade is `no-tls` rather than a
  post-quantum verdict. **M8 is complete.**

### Fixed

- **FTP's multi-line reply is not SMTP's, and reading it as one invented a
  refusal.** RFC 959 marks continuation with a dash on the *first* line and says
  nothing about the lines after it — real servers put a banner and terms of use
  there, with no code at all. Reusing the SMTP reader turned a live server's
  `220-Welcome` into "the server answered See https://…" and graded a healthy
  endpoint `no-tls`. Found by running it against a real FTPS server rather than
  by reading the RFC; `expectFTP` is now its own reader, bounded at 100 lines,
  and the test server speaks the real banner shape.

  Verified against real services: FTP and XMPP and LDAP all come back
  `pq-blind` — a public FTPS host, `jabber.org:5222`, and a FreeIPA demo
  directory whose private CA is reported by the chain check and not by the
  capability one, which is the separation this tool promises. NNTP is covered
  offline only: the public servers tried were unreachable from here.

## [0.35.0] - 2026-09-05

### Added

- **`explain` answers for topics, not only classes (PQ-52).** ECH is reported
  and deliberately never graded, so it has no class — and `explain` knew only
  classes, which left the `ech` finding as a sentence with nowhere to read the
  rest of it. `pqprobe explain ech` and `explain ech-reject` now print meaning,
  who is affected and what to do, with no network call; the no-argument listing
  shows the topics under the classes, and an unknown word prints both
  vocabularies. A topic renders without a status, because a grade is exactly
  what it is not, and a test asserts no word is both a class and a topic.

  The grading half of the item shipped with PQ-50 and is asserted there: the ECH
  pair is held out of the classification, and an endpoint cut off with ECH keeps
  its class. **M7 is complete.**

## [0.34.0] - 2026-09-05

### Added

- **`--ech` takes each ECH config from DNS (PQ-51).** Pasting base64 is not a
  fleet workflow: the config lives in the endpoint's own HTTPS record (type 65,
  the `ech=` parameter), and Go's resolver exposes no arbitrary record type — so
  the query is written into pqprobe, with no dependency added to a module that
  has none. `--dns HOST:PORT` picks the resolver; without it, the ones in
  `/etc/resolv.conf`.

  One lookup per **name** rather than per target, so a fleet behind one CDN asks
  once. A truncated answer is retried over TCP — ordinary rather than exotic
  here, since a record carrying an ECH config passes 512 bytes easily, and half
  a record parsed as a whole one is a config that fails inside the handshake
  where it reads as the endpoint's fault. Every answer record is scanned, not
  only the one whose owner matches, because an answer routinely arrives as a
  CNAME plus the record for the canonical name.

  An endpoint that publishes nothing keeps the ordinary profiles and says so
  once; it is not a failure of anything. `--ech-config` still takes a config you
  choose, and asking for both at once is a usage error rather than a silent
  precedence rule — they answer different questions.

  Real run: `crypto.cloudflare.com` fetched and accepted, 1489 B → 1661 B, the
  same +172 bytes the pasted config produced; `github.com` publishes none.

### Changed

- **A run no longer assumes one profile set for the whole fleet.** The ECH
  config differs per endpoint, so `run` takes the profiles *for a target*. The
  lookup happens once, before the run: a `--watch` that re-queried every tick
  would report a config rotation as an endpoint change, which is a different
  finding from the one it looks like.

## [0.33.0] - 2026-09-05

### Added

- **`--ech-config` — Encrypted Client Hello as a capability class (PQ-50).** ECH
  is the question this tool always asks, one layer out: a client capability that
  makes the ClientHello **bigger**, on top of a hybrid hello already sitting near
  the MTU, and Chrome and Firefox send it wherever DNS advertises a config.

  It is dialled as a pair — `ech:off` and `ech:on`, both pinned to TLS 1.3 — so
  the only difference on the wire is ECH itself. ECH requires 1.3, so a single
  profile compared against plain `pq-preferred` would have differed in two things
  at once, which is precisely the mistake PQ-25 made and recorded. Acceptance is
  read from `ConnectionState.ECHAccepted`, never inferred from a completed
  handshake: a server that ignores the extension completes one too, with the
  server name still in the clear.

  Real numbers: `crypto.cloudflare.com` accepts it, 1489 B → 1661 B (**+172
  bytes**); `github.com` declines the same config. Declining is the new
  non-abrupt kind `ech-reject`, an `OK` finding, and **no change of class** — no
  client requires ECH, so an endpoint that does not offer it has failed nothing.
  The one case that earns a WARN is the size story: the control connects and the
  ECH twin is cut off.

### Fixed

- **A declined ECH is not a certificate problem.** Running it turned up what no
  reading of the API would have: when a peer declines ECH, Go verifies its
  certificate against the config's *public name* before trusting the retry
  configs, and `InsecureSkipVerify` does not disable that path. An endpoint
  behind a private CA therefore answered the ECH probe with a verification
  error — the capability-versus-certificate confusion this tool exists to avoid.
  It is now classified as what it is, a declined ECH, with the reason spelled out
  in the error text.

## [0.32.1] - 2026-09-05

### Changed

- **M6 is shipped and M7 is the current milestone.** All four of "Reach the rest
  of the fleet" (PQ-45 through PQ-48, plus the release-tooling fix PQ-49) are
  out, so the milestone carries the release it finished in rather than the one
  it was aimed at, and Encrypted Client Hello moves from `next` to `now`. The
  roadmap is generated from this, so a milestone left saying `now` after it is
  done is a plan that quietly describes the past.

## [0.32.0] - 2026-09-05

### Added

- **One `egress` finding instead of forty identical ones (PQ-47).** PQ-12
  already refused to call an address this host cannot route a property of the
  peer; this is the volume half. A workstation without IPv6 egress produced one
  `unroutable` per AAAA record across the whole fleet, and forty findings that
  are all the same local fact bury the one finding that is about an endpoint.
  The reason is now established once, as an ERROR `egress` finding carrying the
  number of endpoints it accounts for, and those endpoints stop guessing at the
  cause in their own hints.

  The local question is asked with `probe.HasEgress`: a UDP "dial" against a
  documentation prefix, which is a route lookup and a local bind with **no
  packet sent**. It runs only when something has already failed that way, so a
  healthy fleet pays nothing — and a family is only blamed when it is knowable,
  meaning an address literal or a pinned `--net`. A name dialled unpinned had
  every address it resolved to tried, so naming a family there would be a guess
  in a report.

- **Targets from a pipe (PQ-48).** `pqprobe probe -` reads the list from stdin,
  and so do `--list -` and `--inventory -` for a flat list and an INI inventory.
  The fleet worth probing is usually the output of something else, and requiring
  a temporary file first is the step people skip — which is how a stale list
  gets probed. Stdin is one stream: two claims on it is a usage error (exit 2)
  rather than half a fleet probed and a report that looks complete.

## [0.31.1] - 2026-09-05

### Fixed

- **The release renders and checks its derived files in both states (PQ-49).**
  `scripts/seo.sh render` sat inside the arm taken only when the CHANGELOG still
  had an `[Unreleased]` section, so a release whose section was written already
  dated — a state `release.sh --state` recognises and accepts — committed a
  `docs/llms.txt` still naming the previous version. Two releases in a row were
  tagged that way and had to be amended on top of the tag, which is the one
  operation that goes badly wrong once a tag has been pushed.

  The render now happens after the branch, and `seo.sh check` runs *before* the
  commit rather than only after the tag: a gate that fails afterwards leaves no
  fix but an amend. Only `version.sh check`, which genuinely needs the tag to
  exist, stays behind it. Two structural assertions in `release_test.sh` hold
  both lines where they are — no gate can test this by running `release.sh`,
  since `release.sh` is what runs the gates.

## [0.31.0] - 2026-09-05

### Added

- **`--starttls mysql` (PQ-45)** — the port PQ-20 left out on purpose, because
  its upgrade is not a line somebody types: the server speaks first, and the
  client answers with a 32-byte `SSLRequest`, which is the first 32 bytes of a
  login packet and nothing after them — stopping exactly where the user, the
  password and the database would have gone. Still no application data.

  A greeting whose capability flags do not carry `CLIENT_SSL` is `no-tls` with
  an ERROR, never `pq-intolerant`: a database with TLS switched off has refused
  *TLS*. Verified against a real MySQL 8.4 as well as the in-process server —
  `pq-blind`, P-256 after a hello retry, a stack no post-quantum-only client
  will ever reach and no health check would mention. The X Protocol on 33060 is
  a different, protobuf-framed negotiation and is deliberately not spoken; a
  test asserts the list so it cannot arrive by accident.

### Fixed

- **The plaintext negotiation is bounded by `--timeout`, for every protocol.** A
  port that accepted the connection and then said nothing hung the probe for
  ever: `--timeout` covers the TLS handshake, and until the upgrade lands there
  is no TLS handshake to cover. Found by the failing test for MySQL, where the
  server speaking first makes a silent greeting the ordinary failure. It is
  reported as `starttls` and is never abrupt — waiting for a greeting that never
  came says nothing about post-quantum clients.

## [0.30.0] - 2026-09-05

### Added

- **`--net tcp4|tcp6` pins the address family every connection uses (PQ-46).**
  Unpinned — which is still the default — a dual-stack name is graded on
  whichever address the resolver handed over that minute, so two runs can
  disagree with nothing having changed on the endpoint. Pinning the family makes
  an IPv6-only failure reproducible on demand and the two answers comparable.

  The family the run used is stated in the report as an `OK` `net` finding: a
  run that could only use IPv4 and says nothing about it reads afterwards as
  "IPv6 is fine". With `--per-address` only the records of that family are
  probed, and a name that resolves with nothing in it keeps its target with
  *resolved, but no address in the IPv6 family* — a different sentence from
  "did not resolve". With `--socks5` the flag governs only the hop to the proxy,
  and pqprobe says so. `pq.Options.Net` carries the same choice to embedders,
  where an unknown family is an error rather than a quietly wider run.

### Fixed

- **An address family excluded by `--net` is `unroutable`, never a grade.** Go
  reports it as "no suitable address found", which classified as `other` and
  would have been read as the endpoint doing something. It is a fact about the
  prober — the same judgement PQ-12 made for a missing route — and this time
  about a flag the operator passed. Found by the failing test, before the flag
  was wired up.

## [0.29.2] - 2026-09-05

### Fixed

- **`size-limit` no longer reports headroom on an endpoint that answered
  nothing.** A sweep against an unroutable address never writes a ClientHello,
  so every attempt carries 0 bytes — and the check read that as "answered a
  ClientHello of 0 B, the largest tried" and marked it OK, directly beside an
  `unreachable` verdict saying no conclusion was available. A hello that never
  left the machine is not evidence either way, so a sweep made only of those now
  produces no finding at all. Same rule as grading against the baseline: silence
  beats a reassuring number nobody earned.

## [0.29.1] - 2026-09-05

### Changed

- **PQ-18 (post-quantum authentication) is closed as superseded, not as built**
  — and saying which is the point. Its actionable half shipped in 0.29.0 as
  PQ-44: the certificate chain is measured on every run and the finding says
  what the number is for. The other half — a profile that offers ML-DSA and
  reports whether a peer can authenticate with it — is blocked on the ecosystem:
  Go exposes no ML-DSA signature scheme, so a client cannot offer one, and no
  public endpoint serves such a certificate, so there would be nothing to
  answer. Writing it now would mean code no test could exercise against
  anything.

  When something does serve ML-DSA, that is a new item with a red test in front
  of it rather than this one reopened. **The backlog is now empty**: 44 items,
  44 shipped.

## [0.29.0] - 2026-09-05

### Added

- **What the certificate chain costs** (PQ-44) — a `chain-size` finding on every
  run: the bytes of DER the peer actually sent, with the number of certificates.
  `example.com` sends 2718 bytes over 3, `github.com` 3658 over 4.

  It is reported *before* it is a problem, which is the point. Post-quantum
  **authentication** is the next migration and it is a size problem in the other
  direction: an ML-DSA-65 signature is around **3.3 KB** where an ECDSA one is
  64 bytes, and its public key around 2 KB, so every certificate in a chain
  gains roughly 4 KB and a typical 3 KB chain lands past 10 — travelling towards
  the client, past a different set of middleboxes from the ones that mishandle a
  large ClientHello today. A chain already at 8 KB is a WARN now, while
  shortening it is a choice rather than an outage.

  This is as far as PQ-18 can honestly go: nothing serves ML-DSA certificates
  yet, so there is nothing to probe. What can be given is the number somebody
  will be starting from.

- **An explanation of ML-KEM** (PQ-44) — the tool's entire subject is one
  number and the documentation never said where it comes from.
  [docs/background.md](docs/background.md), the site and the README now do:
  ML-KEM is a key encapsulation mechanism whose security does not rest on the
  discrete logarithm problem; `X25519MLKEM768` is a **hybrid**, so the session
  survives if either half does; the ML-KEM share is **1216 bytes**, which takes
  the ClientHello from ~270 to ~1500; and a standard MTU is 1500, leaving ~1460
  for TCP payload — so the hybrid hello is the first ClientHello in thirty years
  that does not fit one segment. *Harvest now, decrypt later* is why the
  migration is happening at all: the traffic being copied this afternoon is what
  a future machine decrypts.

  Every number there is one the tool prints — `hello 273 B` classical against
  `hello 1495 B` hybrid — rather than a figure quoted from a specification.

## [0.28.0] - 2026-09-05

### Added

- **The same question over HTTP/3** (PQ-19) — [contrib/quic](contrib/quic) and
  `pqprobe-quic`: a second nested module on the pattern PQ-10 established,
  because a QUIC stack is a dependency and the root module has none. The same
  capability classes, so the two answers are comparable, and every profile
  offers `h3` — over QUIC that is not optional the way ALPN is over TCP.
  `cloudflare.com` and `www.google.com` both negotiate X25519MLKEM768 over h3.

  The transport is not the point; the failure is. A peer that declines a group
  answers with a **CRYPTO_ERROR** carrying the TLS alert, which is civil and is
  classified as such — deferred to `pq.Classify` wherever the error is
  TLS-shaped, because the meaning of an alert lives in one place. A path that
  cannot carry the ClientHello — which has to fit QUIC's Initial packet, with a
  hybrid key share of about 1.2 KB in it — gives **nothing at all**: UDP has no
  reset, so the handshake never completes and the result is indistinguishable
  from an endpoint that is not there. That is the quieter half of the failure
  this whole tool is about, asserted against a real quic-go listener, including
  that a dead UDP port gives up on the caller's deadline rather than on the
  stack's own retransmission schedule.

- **The contrib gate is generic** (PQ-19) — `scripts/contrib_test.sh` walked
  `contrib/utls` by name, so the second module would have been isolated,
  correct, and built by nobody. It now walks every module under `contrib/` and
  asserts each one is in the CI matrix; CI runs one leg per module. Proved by
  removing `quic` from the matrix and watching the gate go red.

## [0.27.1] - 2026-09-04

### Fixed

- **The release gates still ran two scripts the cask had deleted** (PQ-43) —
  `sh scripts/brew_test.sh` and `./scripts/brew.sh check` stayed in the tag
  gates of the Release workflow after 0.27.0 removed both files, so the next
  release would have failed with `cannot open scripts/brew_test.sh` — *after*
  the tag was pushed, which is the worst moment to find out. Repointed at
  `goreleaser_test.sh` and `goreleaser.sh check`.
- **The Brew workflow was triggering on paths that no longer exist** (PQ-43) —
  `Formula/**` and `scripts/brew.sh`. That fails the other way round and in
  silence: nothing errors, the workflow simply never runs again. It now triggers
  on `.goreleaser.yaml` and `scripts/goreleaser.sh`, which are what the cask is
  generated from.
- **`gates_test.sh` only checked one direction** (PQ-43) — it asserted that
  every script that exists is wired, and nothing about a workflow naming a
  script that is gone. That is precisely the hole both bugs above went through.
  It now also walks every `scripts/*.sh` named by a workflow or by
  `release.sh` and fails if the file is missing, comments stripped so a note
  about a removed script is not mistaken for a reference to one.

## [0.27.0] - 2026-09-04

### Changed

- **Homebrew is a goreleaser cask now, not a formula built from source**
  (PQ-42) — `brew install --cask Allan-Nava/tap/pqprobe`. What arrives is the
  prebuilt binary from the release; the previous in-repo formula cloned the tag
  and asked every user to install Go and compile it. goreleaser generates the
  cask on each tag and pushes it to
  [Allan-Nava/homebrew-tap](https://github.com/Allan-Nava/homebrew-tap), the tap
  the sibling tools already use, and it now owns the archives, the checksums and
  the GitHub release too — with the notes still taken from this file rather than
  from commit subjects.

  This reverses a decision recorded in 0.2.0 (PQ-16), which avoided goreleaser
  on the grounds that a pipeline with no dependencies suits a binary with none.
  That argument was about the binary, and the binary is untouched: nothing
  goreleaser does enters `go.mod`, and the gate that asserts it now runs as a
  goreleaser `before` hook, so a release stops if a dependency ever appears.

  Removed with the formula: `Formula/`, `scripts/brew.sh`, `brew_test.sh` and the
  render step in `scripts/release.sh` — there is nothing to commit any more,
  since the cask is generated when the tag reaches GitHub. In their place
  `scripts/goreleaser.sh check` and `scripts/goreleaser_test.sh` assert the
  parts a checkout cannot show you: CGO off and `-trimpath`, the tap repository
  and its token, the postflight that strips macOS's quarantine attribute from an
  unsigned binary — without which the install succeeds and Gatekeeper refuses to
  run it — and `skip_upload: "auto"`, so a `v1.0.0-rc.1` tag never becomes the
  cask everybody installs. That last one is checkfleet's scar (CF-160), borrowed
  rather than re-earned.

  Verified before automating: `goreleaser check` passes, and a snapshot build
  printed the cask it would publish, per-architecture URLs, checksums, postflight
  and all. The `Brew` workflow now installs that cask on arm64 and Intel after
  every release and asserts the quarantine attribute is gone, because an install
  nobody performs proves nothing.

## [0.26.0] - 2026-09-04

### Fixed

- **The formula had an audit error nobody could see** (PQ-41) — `brew audit`
  rejects `version "0.25.1"` as "redundant with version scanned from URL",
  because Homebrew reads the version off the tag. Our own gate compares the
  formula against the script that renders it, so it agreed with itself all the
  way to anybody who tapped the repo. The line is gone, and the assertion in
  `brew_test.sh` is now the opposite of what it was: stating the version was my
  preference, and Homebrew's audit is the authority.

### Added

- **A Brew workflow** (PQ-41) — Homebrew's own opinion, on a schedule. It taps
  the checkout, runs `brew style` and `brew audit`, installs
  `--build-from-source` on **arm64 and Intel**, runs the formula's `brew test`,
  asserts `pqprobe version --short` equals what the CHANGELOG says, and probes a
  real endpoint with the installed binary. It runs after a release, weekly
  (because a tap rots on its own — a deleted tag, a Go version that stops
  building, a policy change), on demand, and on a pull request touching the
  formula, where the install is skipped since the tag it clones does not exist
  yet.

  Three traps are encoded in it rather than left to be rediscovered:
  `brew install ./Formula/pqprobe.rb` is **disabled** in current Homebrew;
  Homebrew 6+ **ignores untrusted taps**, so a headless run installs nothing
  unless `HOMEBREW_NO_REQUIRE_TAP_TRUST` is set — both found by running the
  commands here; and `macos-13` is retired, where a job asking for a label with
  no runners **queues forever** instead of failing, which is how the sibling
  repository lost a day. `brew_test.sh` asserts all three, reading the effective
  YAML with comments stripped — the first version of that check flagged the
  comment explaining the fix as the mistake itself.

## [0.25.1] - 2026-09-04

### Fixed

- **`backlog_issues_test.sh` never ran in a release** (PQ-40) — CI ran it and
  `scripts/release.sh` did not, so every local release skipped the issue
  planner's tests. Nothing announces a gate that runs in one place and not the
  other: it simply passes wherever it is missing.

### Added

- **Two gates for the mistake that keeps happening** (PQ-40) — a scripted edit
  whose anchor no longer matches is written back unchanged, *silently*, and
  everything downstream believes it landed. It has happened three times here;
  once `--watch` shipped with its loop never called, and only running the binary
  found it.

  `scripts/gates_test.sh` asserts every gate script and every `*_test.sh` is
  wired to **both** CI and `scripts/release.sh`. It found the bug above, and
  then found itself unwired, which is the best first day a gate can have.

  A two-way test in `cmd/pqprobe/main_test.go` walks the probe's `FlagSet`
  against `--help`: a flag declared and not documented, or documented and not
  declared, now fails. Proved by planting `--undocumented-on-purpose` and
  watching it go red. The flags moved into one `newProbeFlags`, which is what
  makes them enumerable — the same lesson as every other testability seam in
  this repo.

  The trap is written into `AGENTS.md`, because the durable fix is not a gate:
  assert the anchor, re-read a file a formatter may have touched, and run the
  feature rather than trusting the diff.

## [0.25.0] - 2026-09-04

### Added

- **A real browser ClientHello** (PQ-10) — [contrib/utls](contrib/utls): a
  module of its own, with its own `go.mod`, its own `go.sum` and its own binary
  `pqprobe-utls`. Chrome 131's hello is **1721 bytes** and negotiates ML-KEM
  against `example.com`; Firefox 120's is 659 and does not. That is the question
  the capability classes deliberately refuse to answer, and it now has a home
  that costs the default binary nothing.

  A build tag would not have been enough, which is why this moved out of M2:
  uTLS is a dependency, so `go.mod` would carry a `require` and CI fails the
  build on exactly that. The nested module has a **relative** replace on the
  root, so it always builds from the checkout instead of waiting for a version
  to be published, and `scripts/contrib_test.sh` keeps the arrangement honest —
  no `require` in the root `go.mod`, no root `go.sum`, no root package importing
  uTLS, and `go list ./...` not reaching into contrib. CI builds and tests it in
  a job of its own, so somebody else's dependency can never fail the build of
  the binary that has none.

  It does not judge: whether a failure was a civil refusal or the peer choking
  on the hello comes from `pq.Classify`, exposed for exactly this. Two copies of
  that distinction is one copy too many.

- **`pq.Classify`** (PQ-10) — the alert-versus-abrupt judgement, available to an
  embedder that dials with its own TLS stack.

### Fixed

- **The classifier missed two of Go's own refusal strings** (PQ-10) — the brief
  quoted "no mutually supported group" as the canonical case caught by string.
  That string does not exist in Go: the real ones are `no mutually supported
  protocol versions` and `tls: server selected unsupported group`, read out of
  the toolchain source rather than remembered, and neither was in the list. Both
  are locally generated refusals, so both are civil — they classify as `alert`
  now instead of `other`, and the brief quotes what Go actually says.
- **A uTLS preset that fails against everything no longer blames the endpoint**
  (PQ-10) — `HelloSafari_16_0` and `HelloIOS_14` cannot verify a modern server's
  handshake signature, against *any* server including a local listener. Found by
  running the tool. Those failures are flagged `Local` and rendered `SKIP` with a
  note saying they say nothing about this endpoint; reporting "example.com
  refuses Safari" would have been the exact mistake this toolchain exists to
  avoid.

## [0.24.0] - 2026-09-04

### Added

- **Ports that are not 443** (PQ-20) — `--starttls smtp|imap|postgres` reaches
  TLS through the protocol's own negotiation. Implicit TLS never needed anything
  (465, 993 and 6514 already worked), so the missing half was this one:
  `smtp.gmail.com:587` comes back **pq-ready**, verified live, and the mutual-TLS
  note from PQ-26 correctly points out that Gmail asks for a client certificate.

  What goes on the wire is stated exactly, in the help, the docs and
  `INTENT.md`: a greeting is read, then `EHLO` and `STARTTLS`, or `a1 STARTTLS`,
  or Postgres's eight-byte `SSLRequest`. No mail, no query, no credential. That
  is the line — without the negotiation these ports cannot be probed at all, and
  with anything more this would be a different tool, so the promise in INTENT.md
  gained the clause rather than being left approximately true.

  A peer that will not upgrade gets the new class **`no-tls`** with an `ERROR`,
  never `pq-intolerant`: a relay with TLS switched off has refused *TLS*, and
  grading that as a post-quantum failure would send somebody hunting a middlebox
  that does not exist. The table-driven test from PQ-28 refused to let the class
  exist without an explanation, which is exactly what it was written for.

  MySQL is deliberately not included: its upgrade rides the connection-phase
  packet format rather than a line protocol, so it earns its own item instead of
  a footnote.

## [0.23.0] - 2026-09-04

### Changed

- **M3 — Fit the toolchain is complete** (PQ-14 … PQ-17, PQ-21, PQ-29 … PQ-33,
  PQ-36): the checkfleet module, the Prometheus textfile output, the release
  pipeline, Homebrew and the published image, the docs site and its SEO, the
  About box as data, the issue sync, the intent document, and "every commit is a
  version".

  The last item was PQ-14, and it shipped in **checkfleet v1.30.0** as
  `checks.pq` (CF-187 there), importing this repository's `pq/` package. It
  reimplements nothing: the alert-versus-reset classification stays in one
  place, which is the only reason the module was worth having rather than a
  second copy that goes quietly wrong. A fleet already described in
  `checkfleet.yml` gains the check without a second inventory.

  Three milestones of five are now closed (M1, M2, M3, M5 — four), and what is
  left in M4 is `ongoing` by construction: uTLS and QUIC each need a separate
  module to keep this binary dependency-free, ML-DSA needs something to probe,
  and the non-HTTPS ports are a capability rather than a refinement.

## [0.22.0] - 2026-09-03

### Added

- **A public surface for embedders** (PQ-39) — [pq/](pq/pq.go): `Probe`,
  `Classes`, `Explain`, `Describe`. Strings in, reports out, and nothing
  internal leaking through it, so the packages that do the work stay free to
  move.

  It exists because PQ-14 (the checkfleet module) turned out to be impossible as
  written: every package here is under `internal/`, which no other module may
  import, so the only alternatives were duplicating the alert-versus-reset
  classification inside checkfleet — the one thing in this tool that must live
  in exactly one place — or exposing a surface. This is the surface.

  Two contract decisions, both asserted: an **unreachable target is a report**
  with class `unreachable`, never an error, because a fleet check has to keep
  going and name the node that is down — an error is only ever something the
  caller got wrong (no targets, an unknown profile, nothing parseable); and
  findings carry `Value`/`Unit`, so an embedder never parses `Message`.

### Fixed

- **The zero-dependency gates only looked at `cmd` and `internal`** (PQ-39) —
  both the CI check and `scripts/release.sh` named those two directories, so the
  new public package would have slipped past the `net/http`/`os/exec` grep and
  the gofmt check. Widened in the same commit that created the hole.

## [0.21.0] - 2026-09-03

### Added

- **`--findings=wrapped`** (PQ-37) — the shape a fleet aggregator actually
  consumes: `{check, status, summary, findings:[{id, severity, title, detail}]}`
  with lowercase severities. The flat array is untouched, so `--findings` keeps
  behaving exactly as it did and no existing caller changes; the flag answers to
  both because it implements `IsBoolFlag`, which is also why the shape needs the
  `=` rather than a space.

  The **id** is the whole point, and it is a fingerprint of the check and the
  target — never of the message. Days-to-expiry and byte counts move on their
  own, so an id derived from the text would report a new problem every morning,
  which is the opposite of what an aggregator wants; a test pins that by
  changing the message and asserting the id does not move. Two findings of one
  check on one target in a single run get a suffix instead of colliding.

### Fixed

- **The README promised interoperability that did not exist** (PQ-37) — it
  called the flat array "the flat findings array the sibling tools speak" while
  the aggregator that reads it wanted the wrapped object, so every consumer
  translated. Both shapes now exist and the README says which is which, rather
  than one line covering for the gap.

## [0.20.0] - 2026-09-03

### Added

- **`pqprobe version --short`** (PQ-38) — the version alone, `0.20.0`, for a
  generated header or a Docker tag. The bare command still prints `pqprobe
  0.20.0`, because that is what a person running it wants and changing it would
  break anybody parsing it today; what was broken is that the *only* form
  printed the name twice when embedded: `pqprobe pqprobe 0.19.1`.

### Fixed

- **`version` ignored its flags** (PQ-38) — `version --help` printed the version
  and said nothing about what the subcommand accepts, and a typo did the same,
  which is how a typo survives into a script. `--help` now describes it and an
  unknown flag exits 2 naming the real one.

## [0.19.1] - 2026-09-03

### Changed

- **`ux` is a label, and `medium` is not a priority** — PQ-37 and PQ-38 arrived
  with `prio=medium` (the vocabulary is `high|med|low`) and `labels=…,ux`, which
  the linter rejected and so blocked the release. `ux` was clearly deliberate —
  "how the tool reads and embeds" is not `cli` and not `docs` — so it joins the
  vocabulary properly: one entry in `scripts/backlog.sh`, which the label gate
  then required a colour and a description for, and a line in the backlog's own
  how-to. `prio` was corrected to `med` rather than the vocabulary widened: a
  fourth spelling of three priorities is how a filter starts missing items.
- **graphify wired into this repository** — `graphify claude install` (a
  `PreToolUse` hook in [.claude/settings.json](.claude/settings.json) plus a
  section in `CLAUDE.md`) and `graphify hook install` (post-commit and
  post-checkout git hooks, local to the clone). The graph is built with
  `graphify update .`: 568 nodes, 1338 edges, 57 communities, AST-only, no API
  key and no cost. The most connected node is `verdict.Evaluate` at 49 edges,
  which is the right answer for this tool.

  Three deliberate decisions, since each one is the kind that gets undone by
  somebody tidying up:
  - `graphify-out/` is **gitignored**, as in the sibling repos: it is derived
    from the sources and rebuilt by a command.
  - The `graphify` section lives in `CLAUDE.md` and **not** in `AGENTS.md`, so
    the brief stays tool-neutral. Because this repository's own rule says
    CLAUDE.md is a copy of AGENTS.md and a divergence means AGENTS.md wins, the
    section says in as many words that it is the exception — otherwise the next
    reader "fixes" it by deleting the only documentation of the graph.
  - `.gitattributes` was dropped: `graphify hook install` writes a
    `graphify-out/graph.json merge=graphify` line, and with the directory
    ignored that attribute has nothing to apply to.

  Not a CI gate, and not going to be: that would make graphify a build
  dependency of a project whose entire argument is having none.

## [0.19.0] - 2026-09-03

### Added

- **Prometheus textfile output** (PQ-15) — `--textfile
  /var/lib/node_exporter/pqprobe.prom` writes eight families: the class as a
  label, the severity as a number so an alert is `pqprobe_status > 1`, findings
  per status, `pqprobe_cert_expiry_days` taken from the finding rather than
  recomputed, `pqprobe_handshake_ok` and the measured `pqprobe_hello_bytes` per
  profile, and `pqprobe_last_run_timestamp_seconds` — alert on that one too,
  because a probe that silently stopped running looks exactly like a fleet that
  is fine.

  The file is written to a temporary file in the same directory and renamed over
  the target, and that is the first thing the tests assert rather than the
  metric names: the collector reads whatever is in the file when it scrapes,
  including half of it, and an old run's series left behind would report one
  target as two classes at once. It is a side output rather than a renderer, so
  it combines with `--json`, `--markdown` or plain text, and is rewritten on
  every `--watch` tick.

  Label values go through Go's `%q`, which is exactly Prometheus escaping for
  the three characters that matter — the first version escaped them itself and
  then handed the result to `%q`, escaping everything twice. A target is a
  string somebody else chose, so the test uses one with a quote and a backslash
  in it.

## [0.18.1] - 2026-09-03

### Changed

- **M2 — Say it more precisely is complete** (PQ-9, PQ-11, PQ-12, PQ-13,
  PQ-34): HelloRetryRequest and the measured ClientHello size, the size sweep,
  every address behind a name, watch mode, and an ad-hoc `--groups` capability
  class. Target recorded as the release that finished it rather than the one it
  was aimed at eighteen versions ago.
- **PQ-10 (real ClientHello shapes with uTLS) moved to M4** — with the reason
  written into the item, because "behind a build tag" is not enough and finding
  that out at implementation time would cost a day. uTLS is a dependency: it
  would put a `require` in `go.mod`, and CI fails the build on exactly that,
  because the zero-dependency binary is a product property in `INTENT.md` and
  not an aesthetic. The only shape that keeps it is a **separate module**
  (`contrib/utls/` with its own `go.mod`), invisible to the root module and its
  gates — which is also why it is XL: the work is mapping capability classes
  onto fingerprints without letting the default binary imply it sends them.

  M2 therefore closes on the five items that *are* the milestone. Claiming a
  sixth by quietly reinterpreting it would have been the other way to reach
  100%.

## [0.18.0] - 2026-09-03

### Added

- **Watch mode** (PQ-13) — `--watch 30s` re-probes on an interval and prints
  only what moved, reusing the transition diff `--baseline` already built. The
  first report goes out in full, because you have to know the state you are
  watching from; after that a quiet tick prints **nothing at all**, since the
  window this exists for — a CDN or a load balancer being changed — is one where
  a screen of unchanged endpoints hides the line that matters.

  Two refusals instead of surprises: the interval has a **5s floor**, because it
  is a rate against somebody's production endpoint and `--watch 100ms` is a typo
  rather than an intention; and `--watch` with `--json`, `--findings` or
  `--markdown` is a usage error, because a stream of documents is not a document
  and being told now beats finding out halfway through a pipe. Ctrl-C stops it
  cleanly and exits **0** — the probe ran, which is the contract everywhere else
  in this tool.

## [0.17.0] - 2026-09-03

### Added

- **The SEO gate refuses a sitemap URL with nothing behind it** (PQ-36) — found
  while porting `scripts/seo.sh` to segcheck, where the first sitemap listed
  `running-in-containers.html` and GitHub Pages serves `docs/` exactly as
  committed: the `.md` answers 200 and the `.html` 404s. A declared URL that
  does not exist wastes crawl budget on every crawl, which is the same reason
  the host root only lists sitemaps that answer 200. pqprobe's sitemap holds one
  URL today, so nothing was broken here — the gate is in so the second one
  cannot arrive broken.

## [0.16.1] - 2026-09-03

### Fixed

- **The note about `robots.txt` on GitHub Pages was wrong** (PQ-36) — 0.16.0
  said a project page's `robots.txt` "is read by nobody" and only becomes
  correct on a custom domain. Half right, and the wrong half is the useful half.
  Crawlers do read only the **host root's** — `https://allan-nava.github.io/robots.txt`
  — but that host belongs to `Allan-Nava.github.io`, which already generates its
  per-project `Sitemap:` lines from a daily sync (`robots-sync.yml`) that
  enumerates the owner's non-fork repos with Pages enabled and keeps the ones
  whose `/<repo>/sitemap.xml` answers **200**. No list to maintain, nothing to
  declare.

  So the actual rule is the opposite of "wait for a custom domain": **ship a
  sitemap that answers 200 and the host root picks it up by itself** — which is
  why 28 of that owner's live Pages sites are missing from it, pqprobe among
  them until 0.16.0. Verified rather than assumed: the site, its sitemap and its
  `llms.txt` all answer 200, and the host root currently lists `checkfleet` and
  `Hugo-TuttoCampo`. Corrected in `scripts/seo.sh`, the generated `robots.txt`
  header and the backlog item.

## [0.16.0] - 2026-09-02

### Added

- **SEO for the published page** (PQ-36) — the crawler-facing half of the site,
  generated from the page rather than maintained beside it: `sitemap.xml`,
  `robots.txt`, and an [llms.txt](docs/llms.txt) for the crawlers that read
  prose rather than markup. In the page: `robots`, `theme-color` and
  `og:locale` meta, `og:image:alt`, a JSON-LD `SoftwareApplication` graph with
  its author and site, and width/height on the external badges so they cannot
  shift the hero as they arrive — layout shift is a ranking factor and the
  badges are the only external requests on the page.

  `scripts/seo.sh check` is a CI gate, because every failure here is silent: a
  canonical that drifted from the About box, a sitemap naming last month's URL,
  a JSON-LD block truncated by an edit. Nothing renders differently and the page
  quietly stops being found. Two things stated rather than glossed: the classes
  table is **not** marked up as an `FAQPage` — it is documentation, and claiming
  otherwise to chase a rich result would be a claim about the content that is not
  true — and `robots.txt` on a GitHub *project* page is read by nobody, since
  crawlers only fetch the domain root's, which belongs to another repository. It
  ships because it costs nothing and becomes correct on a custom domain.

### Fixed

- **The GitHub Action failed to load** (PQ-27) — with `An expression was
  expected`, because GitHub evaluates `${{ … }}` anywhere in a `run` string
  **including inside a shell comment**, and the comment explaining that inputs
  must not travel through an expression was itself an empty one. Neither
  `bash -n` nor actionlint caught it: actionlint reads workflows, not action
  metadata. There is now `scripts/action.sh check` with seven fixture tests,
  enforcing exactly the rule that comment was trying to state — no expression
  inside a run block, ever — so the day somebody writes the explanation again it
  cannot break the file. CI validates the action before using it.

## [0.15.0] - 2026-09-02

### Added

- **Egress through a SOCKS5 proxy** (PQ-35) — `--socks5 HOST:PORT` reaches every
  endpoint through a no-auth SOCKS5 proxy (RFC 1928), which from many networks
  is the only way out. SOCKS5 and nothing else: HTTP `CONNECT` is a *request*,
  and sending one would trade away the property that makes this binary safe to
  point at production, so the flag is named after what it supports rather than
  disappointing you later. No authentication either — pqprobe holds no
  credentials by design, and a proxy that wants some says exactly that.

  The host name is sent **unresolved** so the proxy resolves it, because inside
  a network that is frequently the only place it can be resolved; combining
  `--per-address` with `--socks5` prints a warning, since the former resolves
  here. A failure at the proxy is the new `proxy` kind and is **never** abrupt,
  asserted by a test against a fake proxy that wants credentials, refuses, or is
  not there: reading any of those as abrupt would file somebody else's endpoint
  as `pq-intolerant` for a fault on this side.

### Changed

- **M5 — Make the verdict actionable is complete** (PQ-22 … PQ-28, PQ-35): the
  per-group map, confirmation before condemning, the baseline diff, ALPN as a
  variable, mutual TLS told apart from a refusal, pull-request delivery,
  `explain`, and proxy egress.

## [0.14.0] - 2026-09-02

### Added

- **Pull-request delivery** (PQ-27) — `--markdown` renders the run as a table,
  worst endpoint first, with each endpoint's findings in a collapsible
  `<details>` block: the same findings, the same order and the same
  `--min-severity` as every other renderer, with no colour, because a comment
  carrying terminal escapes would be unreadable in the one place this format
  exists for. An empty run says so in a sentence rather than printing an empty
  table.
- **A GitHub Action** (PQ-27) — [action.yml](action.yml), composite: it installs
  the binary with the runner's Go toolchain (no image to pull), writes the
  markdown report to the job summary, exposes the findings array as the
  `findings` output and fails the step only on `exit-on`. Its inputs reach the
  shell through the environment, never through `${{ }}` inside the script. CI
  runs `uses: ./` against the commit under test, because an action nobody
  exercises is a file that used to work.

## [0.13.0] - 2026-09-02

### Added

- **`pqprobe explain <class>`** (PQ-28) — what a class means, which real clients
  it affects and what to do next, with **no network call**: runnable while the
  incident is still on, which is the point, since the hints otherwise exist only
  inside a run and finding out what the word meant would mean reproducing the
  failure. No argument lists every class; a leading `--` is tolerated because
  that is what a hand types; an unknown word prints the vocabulary and exits 2.
  A table-driven test asserts every class has an explanation whose status agrees
  with the grading table, so a class added later cannot arrive without one.

## [0.12.0] - 2026-09-02

### Added

- **An ad-hoc capability class** (PQ-34) — `--groups X25519MLKEM768,X25519`
  dials exactly that set, in that order, with the same version window as
  `pq-preferred` so the two results are comparable. It shows up as
  `custom:X25519MLKEM768+X25519` with its own handshake finding — the caller
  asked for that dial — and it does not decide the class, because a set somebody
  described is a question, not a baseline. Group names are the ones reports
  print, case-insensitive and round-tripped by a test, and an unknown name is a
  usage error listing the known ones rather than a silently smaller set: a run
  that quietly dropped a group would prove something other than what was asked.

## [0.11.0] - 2026-09-02

### Added

- **ALPN as a variable** (PQ-25) — `--alpn-check` dials the same client a second
  time carrying `h2,http/1.1`, the list a browser or CDN actually sends, and one
  `alpn` finding compares the two with both measured hello sizes: `ALPN makes no
  difference (1495 B against 1513 B)`, or `the same client connects without ALPN
  and is refused with h2,http/1.1`. Eighteen bytes is nothing unless the peer has
  a threshold in between — and then every browser and every CDN fails while a
  bare probe keeps calling the endpoint healthy, which without the pair reads as
  a flap.

  The two profiles are identical apart from the ALPN list, and a test keeps them
  that way. The first version of the probe pinned TLS 1.3 while its pair allows
  1.2, so it offered fewer cipher suites and sent a *smaller* hello — a
  comparison of two variables, which is a comparison of nothing. The offline
  test caught it.

## [0.10.0] - 2026-09-02

### Added

- **ClientHello size sweep** (PQ-11) — `--size-sweep` grows the hybrid hello
  through 2048, 3072, 4096, 6144, 8192 and 12288 bytes, stops at the first size
  the peer will not answer, and reports the bracket in one `size-limit` finding:
  `answered up to 3080 B and stopped answering at 4100 B`. Both numbers are
  measured on the wire, because a number taken to a vendor has to be the one
  that was actually sent. `example.com` answers 12261 B; the sweep says so
  rather than guessing.

  The padding is ALPN entries — the only field Go lets a client grow, since
  there is no padding extension and the TLS 1.3 cipher list is fixed — and the
  finding states that, because a peer that inspects ALPN may treat such a hello
  differently from one made large by a key share. Asserted offline against a
  listener that serves TLS below a size limit and vanishes above it. The sweep
  never touches the class: a padded hello asks how big is too big, which is not
  whether a realistic client can connect.

## [0.9.0] - 2026-09-02

### Added

- **HelloRetryRequest, and the ClientHello size** (PQ-9) — every successful
  handshake now reports the size of the hello it sent, measured on the wire:
  `hello 272 B` for the classical profile against `hello 1495 B` for the hybrid
  one, on real endpoints. That gap is the reason this tool exists, and it is now
  a number rather than a claim. A handshake that says `after a hello retry` cost
  an extra round trip.

  It needed neither `KeyLogWriter` nor a hand-parsed ServerHello, which is what
  the item assumed: an HRR is precisely the case where *pqprobe* sends a second
  ClientHello, so a small wrapper that reads the record header of our own
  outgoing bytes counts them, and measures the first one for free. The test's
  first run also corrected what the finding means — Go sends key shares for the
  hybrid group **and** X25519, so falling back to X25519 costs no retry; an HRR
  means the only group in common was a third one, usually P-256 or P-384 on an
  older or policy-restricted stack.

## [0.8.1] - 2026-09-02

### Changed

- **Planned work, not shipped work**: `PQ-34` (an ad-hoc `--groups` capability
  class) and `PQ-35` (egress through SOCKS5 only — HTTP `CONNECT` is a request
  and stays out) are now in [BACKLOG.md](BACKLOG.md), and `PQ-9` says that the
  cost of going hybrid belongs with the HelloRetryRequest work rather than in an
  item of its own: a finding that graded latency alone would be a performance
  check, which is a different tool. No behaviour changed — this section exists
  because a commit here is a version, and the dated history of what got planned
  is worth as much as the history of what got built.

## [0.8.0] - 2026-09-02

### Added

- **Baseline diff** (PQ-24) — `--baseline yesterday.json` compares this run
  against a stored `--json` run and reports the **transitions**: a regression
  graded by the class it fell to (`pq-ready → pq-intolerant`), an improvement
  stated quietly, and an endpoint that appeared or vanished named. An endpoint
  that has not changed produces nothing at all — an endpoint broken yesterday is
  not today's news, and a diff that always has something in it is a diff nobody
  reads. A baseline that is not a pqprobe `--json` document is an error, not an
  empty comparison: one that silently parsed as nothing would report "no
  changes" for ever. Running it also showed that a transition for a *vanished*
  endpoint has no report of its own to be printed under, so it names itself
  rather than reading as a statement about whichever endpoint it was filed with.

## [0.7.0] - 2026-09-02

### Added

- **Probe every address behind a name** (PQ-12) — `--per-address` resolves each
  name and dials every A/AAAA record by address, with the name still travelling
  as the SNI (the `1.2.3.4=origin.example` form, applied automatically). One
  `addresses` finding per name says whether the pool agrees and names the node
  that does not: `7 addresses disagree: 6 pq-ready, 1 unreachable`. One bad
  stack out of six is invisible to a name-only probe, which hits whichever
  address the resolver felt like handing over. A name that does not resolve
  keeps its target, so no endpoint silently disappears from a fleet report.

### Fixed

- **An address with no route was reported as a broken endpoint** (PQ-12) —
  found by running `--per-address` from a host without IPv6 egress: the AAAA
  records were classified `other`, which the verdict read as `tls-broken`, "the
  port answered but no client profile completed a handshake". The port never
  answered. There is now a `unroutable` kind that grades as `unreachable`, and
  the hints on both the verdict and the pool finding offer the local route as
  the first explanation instead of advising somebody to drain a node they simply
  cannot reach.

## [0.6.0] - 2026-09-02

### Added

- **Mutual TLS is told apart from a refusal** (PQ-26) — the peer's
  `CertificateRequest` is recorded during the handshake (via
  `GetClientCertificate`, which changes nothing about it and still holds no key
  material), and reported as a `client-auth` finding. A new `mtls-required`
  class covers the case where the certificate request is what broke every
  profile: the endpoint refused *pqprobe*, not post-quantum clients, so it gets
  an ERROR and no capability verdict.

  The item's premise turned out to be wrong, and the tests are what showed it:
  on **TLS 1.3** a mutual-TLS origin does not fail at all — the objection
  arrives after the client's Finished and pqprobe never reads — so the class was
  never mistaken there. What was missing was the note that keeps `pq-ready` from
  being read as "usable". On **TLS 1.2**, where client auth happens inside the
  handshake, the alert is indistinguishable from "no mutually supported group"
  by its text alone, and the recorded request is the only thing that tells them
  apart.

## [0.5.0] - 2026-09-02

### Added

- **Confirm before condemning** (PQ-23) — an abrupt failure is now dialled a
  second time before the class is assigned, because `pq-intolerant` is the
  finding somebody takes to a CDN vendor and one reset is also what a stale
  connection-tracking entry, a load balancer mid-reconfiguration or a node being
  drained looks like. Three outcomes, three different readings: both dials cut
  off is `no handshake (reset) — twice` with *reproduced on a second dial* in the
  verdict hint; cut off and then connected is a WARN saying *only on the second
  attempt* and names the state — **flapping, not walled** — while the class is
  still decided by the handshake that worked; and an alert is never re-dialled,
  because it is an answer the peer chose to give. So a healthy fleet pays no
  extra connections at all. `--confirm=false` dials once. The results carry
  `attempts`, `first_kind`, `reproduced` and `flapped` in `--json`.

## [0.4.0] - 2026-09-02

### Added

- **Homebrew** (PQ-33) — `brew tap allan-nava/pqprobe
  https://github.com/Allan-Nava/pqprobe && brew install pqprobe`. The tap is
  this repository: `Formula/pqprobe.rb` (removed in 0.27.0) is generated by
  `scripts/brew.sh` inside the release commit, so there is no second repository
  to keep in step and no token for a bot to push with — and no bot commit, which
  could not be a version. The formula clones the tag and builds from source, one
  formula for macOS and Linux on Intel and ARM, with Go as the only build
  dependency; a tarball would have needed a `sha256` that cannot exist while
  rendering the file the tag will point at. `scripts/brew.sh check` is a CI
  gate: `brew install` reads whatever the formula says, so one left at the
  previous version installs the old binary and looks like it worked.

### Fixed

- **The published image was documented nowhere** (PQ-33) — every release since
  0.2.0 pushes `ghcr.io/allan-nava/pqprobe` multi-arch with a provenance
  attestation and smoke-tests it after the push, while the install pages said
  `docker build` and never `docker pull`. README, `docs/install.md` and the site
  now give the pull, with a note to pin the version for anything scheduled.

## [0.3.0] - 2026-09-02

### Added

- **Per-group capability map** (PQ-22) — `--per-group` dials each key exchange
  group on its own (X25519MLKEM768, X25519, P-256, P-384, P-521, pinned to TLS
  1.3 because that is where `key_share` lives) and reports the accepted set in
  one `groups` finding: `accepted: X25519, P-256 · declined with an alert:
  X25519MLKEM768, P-384, P-521`. It answers *which* group a migration can be
  planned against instead of "some hybrid handshake worked". One handshake per
  group, in sequence, and no request — as ever.

  It is a **report, not a grade**: the single-group profiles are held out of the
  classification, because no real client offers one group and a peer that
  declines P-521 is not intolerant. They also emit one finding rather than five
  handshake findings, which would have buried the three that carry the answer.
  The alert-versus-cut-off distinction survives inside the map, where on the
  hybrid group it is a size symptom.

## [0.2.0] - 2026-09-02

### Added

- **Intent document** (PQ-21) — [INTENT.md](INTENT.md): why pqprobe exists, its
  goals in priority order, its non-goals as decisions rather than gaps, the
  invariants with their reasons, and where the boundary with `testssl.sh`,
  checkfleet and crowdsim runs.
- **Documentation site** (PQ-17) — [docs/](docs/index.html) published to GitHub
  Pages at <https://allan-nava.github.io/pqprobe/>: one committed static page
  covering the classes, the profiles, install, every flag, the exit codes, the
  findings reference and the scope, with no build step and no external request
  beyond the badges. `scripts/docs.sh check` is a POSIX-sh dead-link gate that
  runs in CI and again before each deploy; `scripts/docs_test.sh` tests the gate
  against a fixture.
- **Logo and social card** (PQ-29) — hand-written SVG in
  [docs/assets/](docs/assets): the mark shows what the tool measures, one client
  class arriving and the oversized hybrid hello cut off before the wall.
  `scripts/render-assets.sh` rasterises the Open Graph card and the iOS icon,
  the two places SVG is not accepted.
- **Every commit is a version** (PQ-32) — the house rule, now enforceable:
  a commit lands with its own dated `## [X.Y.Z]` section and a `vX.Y.Z` tag on
  it. `scripts/release.sh <X.Y.Z> --commit` is how you commit — it expects the
  dirty tree in front of you, runs every gate, dates the section, ticks the
  backlog, regenerates the roadmap and makes one commit plus an annotated tag.
  `scripts/version.sh check` is the gate: strict on a tag, warning-only on a
  branch push, because the branch and the tag are two pushes and a check that is
  red between them is a check people switch off.
- **Release pipeline** (PQ-16) — a tag is the only trigger: archives for six
  platforms, one `SHA256SUMS`, a provenance attestation, the multi-arch
  `ghcr.io/allan-nava/pqprobe` image smoke-tested after it is pushed, and
  release notes lifted from this file by `scripts/release-notes.sh`. No
  goreleaser and no release bot — the pipeline has as few dependencies as the
  binary. `scripts/release.sh <X.Y.Z>` runs every gate, turns `[Unreleased]`
  into a dated section, rewrites `ver=unreleased` in the backlog, regenerates
  the roadmap and tags; it never pushes.
- **The About box as data** (PQ-30) — the repository description, homepage and
  topics live in [.github/repo-meta](.github/repo-meta).
  `scripts/repo-meta.sh` lints them in CI (GitHub's 350-character limit, the
  topic charset, no repeated topic, and the homepage agreeing with the published
  page's canonical URL), `check` reports drift against GitHub and `apply` writes
  it. The topic list is read line by line: a topic containing a space is a
  finding, not two topics silently sent to GitHub. `scripts/repo-meta_test.sh`
  covers the gate against fixtures — it is what found both of those.
- **Backlog to issues, automatically** (PQ-31) — the existing planner now runs
  on a push that touches `BACKLOG.md`, one direction only.

### Fixed

- **`issues --apply` could not create the labels it needs** (PQ-31) —
  `ensure_labels` had been carried over from a sibling project and still offered
  `parser` and `check` while the linter enforced `probe`, `profile`, `verdict`
  and `inventory`. The first real sync created thirteen labels and a milestone,
  then died on `could not add label: 'probe' not found`. There is now **one**
  vocabulary, `labels=` in `scripts/backlog.sh`, read by the linter and by the
  label bootstrap alike; a label with no colour or description is a hard error;
  and `backlog_issues_test.sh` compares the two lists so they cannot drift
  again.
- **`repo-meta.sh apply` could not remove a topic** (PQ-30) — it used
  `gh repo edit --add-topic`, which only ever adds, so a topic dropped from
  `.github/repo-meta` stayed on GitHub: `check` would report drift for ever and,
  with a token in CI, the workflow would fail on every push with no way to make
  it pass. The topics are now **set** through `PUT /repos/{owner}/{repo}/topics`,
  and a new `plan` mode prints the commands `apply` would run so the whole-list
  behaviour is assertable without a network call.
- **The dispatch input reached the shell through `${{ }}`** (PQ-31) — the
  milestone filter of the Backlog issues workflow was interpolated straight into
  a `run:` block. It now travels in the environment and is validated (`M` and
  digits, comma-separated) before it is used as an argument. Only a maintainer
  can dispatch that workflow, but it holds a token that can write issues, and
  that is not a reason to paste a string into a command line.
- **The dead-link gate split a path containing a space into two links** (PQ-17)
  — `docs/release notes.md` would have been reported as two dead links, failing
  CI over a file that was right there. The link lists are now read line by line
  from a file rather than through a pipe, so the counters stay in the shell that
  reports them.
- **The Repo metadata workflow failed for a state it could not change** (PQ-30)
  — the default `GITHUB_TOKEN` cannot edit repository metadata
  (`administration` is not a grantable workflow permission), so a drift check on
  every push was permanently red. It now applies the file when a
  `REPO_META_TOKEN` secret exists and proves it converged; without one, drift is
  a warning with the fix in it. A job that is red for something it cannot fix is
  a job people learn to ignore — the same reason the tool exits 0 on a WARN.
- **A freshness gate for the rendered assets** (PQ-29) —
  `scripts/render-assets.sh --check` compares the SVGs against the checksums
  recorded when the PNGs were rendered, so an edited logo cannot ship with last
  month's social card. It needs no browser, which is what lets CI run it, and
  `scripts/assets_test.sh` asserts exactly that along with each way the check
  has to fail.
- **M5 — Make the verdict actionable** (PQ-22…PQ-28) planned in
  [BACKLOG.md](BACKLOG.md): a per-group capability map, a re-dial before an
  abrupt result is condemned, `--baseline` transitions, ALPN as a variable,
  mutual TLS told apart from a refusal, pull-request delivery and
  `explain <class>`.

## [0.1.0] - 2026-09-02

First release: the asymmetry between a classical client and a
post-quantum-capable one, from a single static binary.

### Added

- **Client profiles as capability classes** (PQ-1) — `classic`, `pq-preferred`,
  `pq-only`, `tls13-only`, `tls12`. Each pins its own key exchange group list
  and TLS version window, so a toolchain upgrade cannot change what a run
  proves, and each names the real clients it stands for.
- **Abrupt versus civil refusal** (PQ-2) — the classification everything rests
  on. A TLS alert means the peer parsed the ClientHello and declined the group;
  a reset, timeout, EOF or non-TLS record means it choked on the hello itself.
  Only the second is an outage waiting for a CDN to flip a default.
- **Handshake and certificate graded separately** (PQ-3) — the dialler never
  verifies; the chain is verified afterwards from the certificates the peer
  sent. An expired certificate is reported as an expiry, never as "this
  endpoint refuses post-quantum clients".
- **Verdicts against a baseline** (PQ-4) — `pq-ready`, `pq-capable`, `pq-blind`,
  `pq-refusing`, `pq-intolerant`, `no-tls13`, `unreachable`, `tls-broken`. Every
  post-quantum conclusion is conditional on the classical profile having
  connected; an endpoint that answered nothing gets an ERROR, not a grade.
- **A size-intolerant server in the test suite** (PQ-5) — a listener that serves
  TLS normally below a ClientHello size limit and drops the connection above it,
  reproducing the real production failure offline and deterministically.
- **Fleet input** (PQ-6) — targets from arguments, a flat list (`--list`) or an
  Ansible INI inventory (`--inventory`, `--group`), with `ansible_host=` winning
  over the alias and `[group:vars]` never read as hosts. `1.2.3.4=origin.example`
  dials an address while sending a server name, the way a CDN does.
- **Three renderers** (PQ-7) — text worst-first, `--json` with every
  per-profile result, `--findings` as the flat array the sibling tools speak
  (an empty array, never `null`). Certificate expiry and a leaf-only chain are
  reported alongside.
- **Exit 0 whenever the probe ran** (PQ-8) — findings are output, not an error.
  `--exit-on S` opts into exit 1; a usage error is exit 2.

[1.1.7]: https://github.com/Allan-Nava/pqprobe/releases/tag/v1.1.7
[1.1.6]: https://github.com/Allan-Nava/pqprobe/releases/tag/v1.1.6
[1.1.5]: https://github.com/Allan-Nava/pqprobe/releases/tag/v1.1.5
[1.1.4]: https://github.com/Allan-Nava/pqprobe/releases/tag/v1.1.4
[1.1.3]: https://github.com/Allan-Nava/pqprobe/releases/tag/v1.1.3
[1.1.2]: https://github.com/Allan-Nava/pqprobe/releases/tag/v1.1.2
[1.1.1]: https://github.com/Allan-Nava/pqprobe/releases/tag/v1.1.1
[1.1.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v1.1.0
[1.0.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v1.0.0
[0.52.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.52.0
[0.51.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.51.0
[0.50.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.50.0
[0.49.2]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.49.2
[0.49.1]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.49.1
[0.29.2]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.29.2
[0.29.1]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.29.1
[0.29.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.29.0
[0.28.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.28.0
[0.27.1]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.27.1
[0.27.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.27.0
[0.26.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.26.0
[0.25.1]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.25.1
[0.25.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.25.0
[0.24.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.24.0
[0.23.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.23.0
[0.22.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.22.0
[0.21.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.21.0
[0.20.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.20.0
[0.19.1]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.19.1
[0.19.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.19.0
[0.18.1]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.18.1
[0.18.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.18.0
[0.17.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.17.0
[0.16.1]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.16.1
[0.16.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.16.0
[0.15.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.15.0
[0.14.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.14.0
[0.13.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.13.0
[0.12.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.12.0
[0.11.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.11.0
[0.10.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.10.0
[0.9.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.9.0
[0.8.1]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.8.1
[0.8.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.8.0
[0.7.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.7.0
[0.6.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.6.0
[0.5.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.5.0
[0.4.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.4.0
[0.3.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.3.0
[0.2.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.2.0
[0.1.0]: https://github.com/Allan-Nava/pqprobe/releases/tag/v0.1.0
