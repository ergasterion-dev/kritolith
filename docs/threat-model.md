# Threat model

Kritolith reads security reports written by strangers. Some of those reports are written to waste a maintainer's time, and some will be written to attack the tool that triages them. This document says what Kritolith trusts, what it does with untrusted input at each stage, and where it is known to be weak.

It describes the code on `main`. The project is pre-alpha.

Found a hole in any of this? Please report it privately: see [SECURITY.md](../SECURITY.md).

## What Kritolith must never do

1. **Reject a real report.** A `GROUNDING_FAILED` or `LIKELY_DUPLICATE` on a genuine vulnerability hides it from the maintainer. When the evidence is unclear the answer is `INCONCLUSIVE` or `NEEDS_INFO`.
2. **Vouch for a fabricated report.** A claim marked verified must be true of the project's own code at the commit named.
3. **Leak an embargoed report.** Report text describes an unfixed vulnerability. It must not leave the machine unless the operator has opted in for that project.
4. **Be a way into the maintainer's machine.** Reporter code must not run anywhere but in the sandbox, and a report must not write outside Kritolith's own directories or hand the terminal to the reporter.

## Who controls what

| Input | Controlled by | Trusted? |
|---|---|---|
| Report text, title, PoC files | The reporter | No |
| The commit, tag or version the report names | The reporter | No |
| Pull requests and forks of the repository | Anyone with a GitHub account | No |
| A model's reply (when an LLM is configured) | The reporter, indirectly: the report text is in the prompt | No |
| Branches and tags of the repository | The project's maintainers | Yes, as "the project's code". Its contents are still parsed defensively |
| `--repo`, file paths on the command line, `kritolith.json`, the data directory | The operator | Yes |
| The OSV export | osv.dev | Used only as a lead, never to decide an outcome |
| The local `git` binary and the Go toolchain | The operator's machine | Yes |

## What happens to a report, stage by stage

### Intake (`kritolith check`)

- The report file must be a regular file of at most 1 MiB. It is opened non-blocking, so a FIFO or device cannot hang the run. Invalid UTF-8 is replaced.
- A PoC directory may hold at most 64 files and 8 MiB in total. Symlinks, devices, FIFOs and sockets anywhere in the tree are an error, not skipped. Files are opened through an `os.Root` on the directory, so a path swapped for a symlink mid-walk cannot lead outside it.
- A PoC is Go files or fuzz seeds (`testdata/fuzz/FuzzX/seed`). Any other file in the directory makes the sandbox refuse the whole PoC (`NEEDS_INFO`): nothing is filtered out and run. The reason names the refused files, escaped, and counts those past 2 KiB; for more than 64 files it gives only the count.
- **PoC files are never run on the host.** They run only inside the [sandbox](#sandbox-what-it-does-and-does-not-guarantee), when one is configured.
- `--repo` must match `owner/name` with a restricted character set. The ref must pass `report.ValidateRef`, which is stricter than git: no leading `-`, no `..`, `@`, `~`, `^`, `:` or whitespace, no path component starting with `.` or ending in `.lock`.

### Intake from GitHub (`kritolith check --ghsa`)

- One `GET` to the repository security advisories API, authenticated with the operator's token. The advisory ID must match GitHub's `GHSA-xxxx-xxxx-xxxx` format before it is placed in the URL, and the answer must be for the ID that was asked for.
- The token is read from `GITHUB_TOKEN` or `GH_TOKEN`, never from a flag, and is never printed or logged. The API URL must be `https` (plain `http` only to loopback).
- Redirects are refused: a redirect would send the token to whatever host the answer names. The request has a 30 second timeout and the answer is capped at 4 MiB.
- Error messages never include the response body. For a private advisory even an error page is not something to print.
- The advisory's summary, description and "affected" fields are all written by the reporter. They are laid out as report text and go through the same extraction as a file. Each structured field is collapsed to one line, so a package name cannot start a new heading or list item.
- Nothing is written back to GitHub.

### Intake from email (`kritolith ingest --eml`)

- One message, at most 16 MiB raw, parsed with `net/mail` and `mime/multipart`. At most 200 MIME parts, nested at most 8 deep.
- The report text is the plain-text parts, at most 1 MiB; a message over that is refused, not truncated. HTML is used only when there is no plain text, with tags, comments, `script` and `style` removed. That is a reader for text, not a sanitizer: the result is never rendered as HTML.
- Go files and fuzz seeds among the attachments are kept as PoC files, at most 64 files and 8 MiB decoded, and are run only inside the sandbox. An attachment's name is reduced to its last path element with leading dots removed, so `../../.ssh/authorized_keys` is stored as `authorized_keys`; clashing names get a numeric prefix.
- The message cannot choose the repository. `--repo` comes from the operator, or from a config that names exactly one project.
- The subject and Message-ID pass through `Printable` and are cut to a fixed length. The sender's address is not stored.
- Mail headers are not authenticated. Kritolith does not check SPF, DKIM or who sent a message, and nothing it does depends on the sender.

### The webhook server (`kritolith serve`)

- The endpoint is on the network, so the signature is everything. The raw body is checked against `X-Hub-Signature-256` (HMAC-SHA256, constant-time comparison) before any of it is parsed. A delivery that fails gets a 401 with no detail. The server will not start with a secret shorter than 16 characters.
- A verified delivery contributes two values: the repository name and the advisory ID, both validated. The report itself is then fetched from GitHub's API. Nothing else in a webhook body is used.
- A repository that is not a configured project is ignored, even with a valid signature.
- The server listens on loopback by default and has read, write and header timeouts and a 5 MiB body cap. It serves the webhook path and a health check and nothing else. It does not terminate TLS.
- Deliveries are idempotent: one job per repository and advisory ID, however often GitHub redelivers.
- Jobs are processed one at a time, retried with backoff, and given back to the queue on shutdown. Error text stored with a job is made printable and cut to 500 bytes.
- Logs carry job, repository, advisory ID and outcome. They never carry report text, the token or the webhook secret.
- Anyone who learns the webhook secret can make the server fetch and process reports for the configured projects; they cannot make it process anything else, and they cannot supply a report's content.

### Extract

- The deterministic extractor is regular expressions over the report text (Go's `regexp`, which runs in linear time). Fenced code blocks are removed first, so code in a PoC is not read as a claim. Links are removed before files and functions are read, so `pkg.go.dev` is not a file called `pkg.go`. Output is capped at 50 claims per kind.
- With an LLM configured, the model receives the report text and nothing else. It has no tools. Its reply is decoded as JSON with unknown fields rejected; any claim with an unknown kind, an empty value or a value over 500 bytes is dropped, and at most 50 are kept.
- **A model's file, function, line or version claim is kept only if its value appears verbatim in the report.** The model can point at what the report says. It cannot add a name the reporter never wrote, so a hallucinated function cannot get a real report rejected.
- No claim leaves extraction marked as verified. Only grounding sets that.

### Ground

- Kritolith clones `https://github.com/<repo>.git` into a bare mirror under the data directory and never checks out a working tree. No repository hooks, build scripts or Go code from the repository are run. Files are read with `git cat-file` and parsed with `go/parser` and `go/scanner`.
- Every git process is started with an argument list (no shell). `GIT_DIR`, `GIT_WORK_TREE` and related variables are removed from its environment, `GIT_CONFIG_NOSYSTEM=1` and `GIT_TERMINAL_PROMPT=0` are set, and refs are passed after `--end-of-options`. Clones and fetches have a 30 minute cap and abort a stalled transfer after two minutes.
- **The named commit must be reachable from a branch or tag.** A mirror also holds every pull request's head (`refs/pull/N/head`), and anyone can open a pull request. A commit that only a pull request leads to is treated as not found, so a reporter cannot add an invented function in a pull request and cite that commit as proof.
- Claimed file paths with a `.` or `..` component, or a leading `/`, never reach git.
- A file is marked missing only if the report names it with a directory that exists in the repository. A bare `foo.go` may be a file in the standard library, a dependency or an upstream project, so "not found" for it is shown as evidence and never counts against the report.
- Limits: 5,000 Go files per commit, a size cap per file checked before any content is read, and 20 fallback version candidates per report.
- A claim is marked false only when its absence is proven: the scan covered the whole tree, the name is bound to this repository (a method on a type declared here with a closed method set, or an unexported name in a package declared here), and the name appears nowhere in the repository's tracked text. Anything else stays `unknown`. A git failure is an error, never "not found".
- A package is checked only when the report calls an import path a package ("the `github.com/owner/name/internal/auth` package") and that path is under the module path in the repository's own `go.mod`. Then the directory either holds Go files or it doesn't. A path under another module, another major version (`/v2/`), or a web page (`/issues/12`) is never counted against a report.
- A wrong line number alone never fails a report.
- If the named ref does not resolve and grounding falls back to a version mentioned in the text, a missing file or function gives `INCONCLUSIVE`, not `GROUNDING_FAILED`.

### Dedupe

- Only an exact fingerprint match against an earlier report can set `LIKELY_DUPLICATE`. The fingerprint uses the declaration grounding resolved, and only when that declaration is unique in the repository.
- An earlier report whose own outcome was `GROUNDING_FAILED`, `NEEDS_INFO` or `LIKELY_DUPLICATE` cannot be the thing a new report is a duplicate of. Otherwise a fabricated report filed first could mark the real one that follows as a duplicate.
- OSV matches and embedding similarity are shown as leads and never change the outcome.

### Verdict and output

- Every value that came from a report, a repository or a model passes through `report.Printable` before it is printed: control characters (including ESC and newlines), invalid UTF-8 and Unicode bidirectional overrides become `U+FFFD`. A report cannot move the cursor, recolor the terminal or reorder text in a verdict. Error messages get the same treatment.
- The outcome is chosen by fixed rules in `internal/verdict`. No model output is consulted.

### Signing and bundles

- `kritolith keygen` writes an ed25519 key under `keys/` in the data directory, mode `0600`, apart from the database and the mirrors. It never replaces an existing key and refuses a symlink at the path. A key file that is readable by group or others, is a symlink, or does not parse is an error; Kritolith does not fall back to unsigned verdicts.
- What is signed is a document holding the verdict and the report it is about: ID, repository, claimed ref, title and a SHA-256 of the report text. A signature over the verdict alone could be attached to a different report. A fixed context string is signed with it, so the key's signature on anything else is not a valid verdict signature.
- A bundle holds the signed bytes and a detached signature, and never the report text.
- `verify-bundle` treats a bundle as hostile: exactly two regular files with fixed names, size-capped, read in memory and never extracted to disk. The public key comes from the operator, never from the bundle. The signature is checked over the bytes as received, before any of them are parsed, and nothing from a bundle that fails is printed.
- A signature proves who issued a verdict and that it is unchanged. It says nothing about whether the verdict is correct, and a stolen key signs anything.

### Email delivery (`--notify`)

- Nothing is emailed unless `--notify` is given. Recipients come only from the project's `notify` list in the config; a report cannot add one.
- A verdict describes an unfixed vulnerability. To any server that is not on the same machine, Kritolith sends only over verified TLS (STARTTLS, or TLS from the first byte on port 465). A server that offers no TLS, or a certificate that does not verify, is a failure; there is no fallback to cleartext. The password is never sent without TLS.
- The SMTP password is read from an environment variable named in the config, never from the config file.
- The report's title is the only report text in a header. It passes through `Printable`, which removes line breaks, so it cannot add a header. The body is base64, so no line of report text is ever read by a mail server as an SMTP command or a header.
- Email is only as private as the mailboxes it lands in. The verdict contains the claims the report makes.

### Storage and logs

- The data directory must be owned by the current user and closed to group and others; Kritolith refuses to start otherwise. The SQLite file is created `0600` and is never opened through a symlink.
- All SQL uses bound parameters.
- Logs above debug level carry report IDs and repository names, not report text. There is no telemetry.
- Sandbox phase logs hold output the PoC controls. They are kept `0600` under `sandbox-logs/` in the data directory, forever unless `sandbox.log_retention_days` is set, and are not put in bundles or email.

### LLM providers

- Kritolith works with no LLM, and that is the default.
- A provider counts as local only if its configured host is loopback, a private or link-local address, `localhost` or a `.local` name. This is computed from the URL, not from a flag the operator sets. Anthropic and Gemini adapters always count as cloud.
- A cloud provider is skipped unless that project has `allow_cloud: true`, and every cloud call logs a warning with the report ID.
- HTTP clients refuse all redirects, have a 60 second timeout and read at most 1 MiB of response. Local providers ignore proxy environment variables.

## Threats and what answers them

| Threat | Answer |
|---|---|
| Report invents a function or file | Grounding checks the project's code at the named commit and names the closest real symbol |
| Reporter plants the invented code in a pull request and cites that commit | Commits not on a branch or tag do not resolve |
| Report names an option-like or path-like ref (`--upload-pack=…`, `a/../../x`) | `ValidateRef` and `ValidateClaimPath` reject it before git sees it |
| Prompt injection in the report text | The model has no tools; its reply is schema-checked data; claims must be quotes from the report; the verdict rules ignore the model |
| Model hallucinates a symbol on a real report | The claim is not a quote from the report, so it is dropped |
| Terminal escape sequences or bidi overrides in a title, claim or file name | `Printable` on every printed value |
| Oversized or endless input (huge report, FIFO, giant blob, repository with 100,000 files) | Size and count caps at each stage, checked before reading |
| Symlink in a PoC directory pointing at `~/.ssh` | Rejected; files are opened beneath an `os.Root` |
| Fabricated report filed first so the real one is marked a duplicate | Rejected and unresolved reports cannot anchor a duplicate match |
| "Local" model endpoint that redirects or proxies to the internet | Redirects refused; no proxy for local hosts; locality computed from the host |
| Hostile PoC tries to escape, reach the network or exhaust the host | gVisor, no network in build and run, unprivileged user with no capabilities, time, memory, CPU, process and output limits |
| PoC fails to build, times out or breaks the sandbox | `INCONCLUSIVE`, never a rejection |
| Another local user reads the report database | Data directory `0700`, database `0600`, ownership checked |

## Known gaps

These are real and not yet fixed.

- **Fabrications that stay under the bar.** A report that invents a package-level function, or cites an invented file by bare name, gets `INCONCLUSIVE` with "not found" in the evidence, not `GROUNDING_FAILED`. On the eval corpus 9 of 15 fabricated reports are rejected outright.
- **No import resolution.** Grounding cannot tell a type declared in this repository from a same-named type in the standard library or a dependency. A report about the external type's method can, in a narrow case, be judged against the local type. This is the one known route to a wrong `GROUNDING_FAILED`; the eval corpus has no instance of it.
- **A stale mirror plus a force-push.** A commit that was on a branch when the mirror last fetched, and has since been removed upstream, still resolves.
- **Tags are trusted.** Anyone who can push a tag to the repository can make a commit count as the project's code.
- **The git and Go parsers are attack surface.** Kritolith passes repository content to `git` and to `go/parser`. A bug in either is a bug in Kritolith. Keep both up to date.
- **Git reads the user's own `~/.gitconfig`.** Only the system config is disabled. A credential helper or URL rewrite configured there applies to Kritolith's clones.
- **Model prompts contain the whole report.** With `allow_cloud: true` the report text goes to that provider. This is the documented meaning of the setting, and it is why it is off by default.
- **`kritolith osv sync` indexes one Go package per advisory.** An advisory that affects several modules is found only under the first.
- **A hostile PoC can forge `REPRODUCED`.** See the sandbox section below.
- **The sandbox tests are manual.** They need a real `runsc` and are not part of `make ci`. The recorded runs are on Ubuntu 24.04, arm64 and x86_64.
- **Sandbox builds switch off the linker's linkname check** when the rootfs Go is 1.23 or newer, so that old refs still link. No verdict note records it.
- **`check --ghsa` and `serve` never run a PoC.** An advisory carries no attachments, and code blocks in a report are not run.
- **Fuzzing is not continuous.** The fuzz targets below run as ordinary tests on their seed inputs in CI. Longer runs are manual.

## Sandbox: what it does and does not guarantee

The sandbox is off until `sandbox.rootfs` is set, and needs Linux, root and `runsc` (gVisor). `check`, `ingest` and `eval` use it for a report with a PoC that passed grounding. Each run has three phases in fresh containers: fetch, build and run, repeated at the default branch's HEAD after a reproduction. The setup and the full list of limits are in [sandbox.md](sandbox.md).

What it does:

- PoC code is built and run under gVisor, as an unprivileged user with no capabilities and a fixed environment. The host environment is not passed in.
- Build and run have no network. The root filesystem is read-only, and in the run phase so is the source tree. Time, memory, CPU, process count and output size are limited (with `ignore_cgroups` set, the cgroup limits are not enforced).
- The data directory, which holds the signing key and the database, is refused as a mount source. So are `/etc`, `/run`, `/var/run`, `/proc`, `/sys`, `/dev`, `/boot`, `/var/lib/docker`, any directory containing one of them, and a Docker socket.
- Only `go mod download` has a network, over a private link to a forwarder inside Kritolith that relays to the configured Go proxy and `https://sum.golang.org`. The PoC is not in the container then. A `go.mod` with a `toolchain` line, or a `replace` to a path outside the module, is refused first.
- Any sandbox failure is `INCONCLUSIVE`. The sandbox never produces `GROUNDING_FAILED`.

What it does not do:

- **A hostile PoC controls its own output.** It can print a fake panic or race report naming the claimed function, write a fake coverage profile, or behave differently at the claimed commit than at HEAD. The result can be a false `REPRODUCED` or `REPRODUCED_FIXED_AT_HEAD`, never a rejection. Read the PoC before trusting a reproduction.
- **`Outcome` is authoritative.** An `INCONCLUSIVE` verdict can still carry `Repro.Reproduced: true`; read the outcome, not that field.
- **gVisor is not a microVM.** It still uses a small set of host syscalls, so a gVisor bug is a host bug. Kritolith and `runsc` run as root.
- **The forwarder is attack surface.** It parses requests made from inside the fetch container. A hostile `go.mod` can also make the fetch download arbitrary modules from the proxy.
- **Some failures cannot be told apart.** A memory-limit kill is not reported as such, and a `runsc` start failure looks like a contained `exit 128`. Both end `INCONCLUSIVE`.
- **`/root` and `/home` are not on the deny list**, since a rootfs or work directory may live there. Kritolith mounts only the rootfs and its own per-run scratch directories.

## Fuzz targets

Each target checks a property, not only "does not crash".

| Target | Property |
|---|---|
| `report.FuzzPrintable` | Output is valid UTF-8 with no control or bidi characters; idempotent |
| `report.FuzzValidateRef`, `FuzzValidateRepo` | Nothing accepted can be read as a git option, revision expression or path escape |
| `deterministic.FuzzExtractInvariants` | Bounded output, printable values, nothing pre-verified, no duplicates, deterministic |
| `llmextract.FuzzModelResponse` | Any model reply yields only bounded, well-formed, unverified claims of a known kind |
| `ground.FuzzParseDeclarations` | Arbitrary bytes as a Go file never panic or give an impossible position |
| `ground.FuzzFunctionClaim` | Arbitrary claim values never panic the declaration lookups |
| `ground.FuzzValidateClaimPath` | Accepted paths stay inside the tree |
| `ground.FuzzReadBatch` | Arbitrary `git cat-file --batch` output is answered in order, within the size cap, with an error if any path goes unanswered |
| `file.FuzzTitle` | The title is one printable line of bounded length |
| `verdict.FuzzReadBundle` | Arbitrary bytes are accepted as a bundle only if they are the signed document |
| `eml.FuzzLoad` | Any bytes as a message give a bounded, valid-UTF-8 body and safe, distinct attachment names within the size caps |
| `github.FuzzParseWebhook` | A webhook body yields only a valid repository name and advisory ID |
| `github.FuzzBody` | Advisory fields cannot add lines of their own to the report text |

Run one with:

```sh
go test ./internal/ground -run '^$' -fuzz '^FuzzReadBatch$' -fuzztime 60s
```
