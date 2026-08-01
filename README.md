# diff-monitoring

An AGHAST-inspired, AI-assisted CVE hunting pipeline. Instead of scanning a
whole repository at once, this monitors **commit diffs** on a watchlist of
GitHub repos, cheaply filters out the noise with pattern matching, and asks
Claude to generate structured **hypotheses** — never verdicts — for a human
researcher to triage.

## Why hypotheses, not verdicts

Asking a model "is this vulnerable, yes or no?" produces confident-sounding
answers that are often wrong in both directions — it'll pattern-match a
dangerous function call as "vulnerable" even when it's sanitized upstream, or
see any sanitizer and default to "safe" without checking if it's the right
one for the sink. This pipeline forces the model to separately state what
looks like the source, what looks like the sink, what sanitization (if any)
is present, and how confident it is that a human should spend time looking —
never that a bug is confirmed. The output is a triage queue, not a report.

## Pipeline

```
watchlist repos
      │
      ▼
┌─────────────┐   pull every commit + per-file patch
│   Stage 1    │   over a time window (default: 6 months)
└─────────────┘
      │
      ▼
┌─────────────┐   cheap regex/heuristic filter: known-dangerous
│   Stage 2    │   sinks, unescaped template output, edits to
└─────────────┘   security-relevant functions
      │
      ▼
┌─────────────┐   dedupe identical hunks across commits (cherry-
│   Stage 3    │   picks/backports), send each unique hunk to Claude
└─────────────┘   for a structured JSON hypothesis
      │
      ▼
triage_queue.jsonl → you read it, decide what's worth verifying
```

Stage 2 exists specifically so Stage 3 doesn't burn API calls on every
commit — only the ones that touch a pattern worth a second look.

## Setup

```bash
git clone <this repo>
cd diff-monitoring
pip install requests anthropic --break-system-packages

export GITHUB_TOKEN=ghp_xxx          # strongly recommended, see below
export ANTHROPIC_API_KEY=sk-ant-xxx  # only needed for stage 3
```

`GITHUB_TOKEN` isn't optional in practice: unauthenticated requests are
capped at 60/hour, and Stage 1 makes one request per commit on top of the
listing calls. A free personal access token with no special scopes raises
this to 5,000/hour.

## Usage

```bash
# Stage 1 — pull commits + patches for the last N months
python stage1_pull_commits.py --repos owner/repo --months 6

# Stage 2 — filter down to hunks worth a closer look
mkdir -p stage2_output
python stage2_flag_hunks.py \
    --in stage1_output/owner__repo.jsonl \
    --out stage2_output/owner__repo_flagged.jsonl

# Stage 3 — dedupe + generate structured hypotheses
python stage3_get_hypotheses.py \
    --in stage2_output/owner__repo_flagged.jsonl \
    --out triage_queue.jsonl
```

Each stage writes its own JSONL file, so you can inspect the output at any
point in the chain before spending API credits on the next one. Stage 2 also
supports `--sha <prefix>` to run against a single known commit — useful for
validating the filter against a commit you already know is a real fix.

## What Stage 2 actually filters on

- **Known-dangerous calls** — `unserialize()`, `eval()`, `os.system()`,
  `.innerHTML =`, `pickle.loads()`, etc., per language, matched only against
  *added* lines.
- **Unescaped template output** — Smarty `{$var}` used inside what looks like
  an HTML attribute or tag with no escaping modifier chained after it. Common
  internal-looking variable names (`id`, `date`, `count`, etc.) are
  allowlisted to cut noise, since these are rarely attacker-controlled.
- **Edits to security-relevant functions** — any diff touching a function
  named like `sanitize_*`, `validate_*`, `ensure_*`, etc., even if the change
  itself doesn't match a known-dangerous pattern. This exists to catch
  validation-logic bugs (e.g. an insufficiently strict regex), which have no
  distinctive "dangerous token" to grep for.

## Known limitations

- **Added-lines-only.** The filter only looks at new code, on the assumption
  that new bugs are introduced going forward. It will not find a
  vulnerability by looking at what a fix *removed* — if you want to mine
  history for when a bug was introduced, you'd need to also check removed
  lines in context.
- **No cross-file/call-graph awareness.** Each hunk is judged in isolation.
  A sanitizer defined in another file is invisible to both Stage 2 and
  Stage 3 — this shows up in Stage 3 output as `sanitization_observed:
  "unclear"` and `missing_context` explaining what's not visible.
- **Regex can't detect an absence in general** — it works for "no escaping
  modifier present" because Smarty's syntax makes that checkable, but
  something like "this endpoint is missing an authorization check" has no
  reliable token to match on. Confirmed on this project's own test data:
  the filter caught a stored-XSS fix but missed an access-control fix in the
  same repo, in the same time window.
- **`git`'s hunk-header function name is a heuristic, not ground truth.** It
  reports the nearest function it can detect, which may not be the exact
  function your added lines are inside if the hunk spans more than one.
  Good enough to route to Stage 3, not precise enough to trust as a literal
  attribution in a report.

## Validation

Stage 2's filter was checked against two known real fixes in `flatpress`
(a project with a confirmed CVE from prior research): a stored XSS fix
(caught) and an access-control/IDOR fix (missed, as expected — see
limitations above). Re-validate against a project you know well before
trusting this against unknown repos.
