#!/usr/bin/env python3
"""
stage3_get_hypotheses.py -- Stage 3 of the CVE hunting pipeline.

Reads the JSONL output of stage2_flag_hunks.py (--out), deduplicates hunks
that are byte-identical across commits (cherry-picks / backports), and sends
each unique hunk to Claude for a structured JSON HYPOTHESIS -- never a
verdict. Writes a triage queue you read yourself.

Usage:
    export ANTHROPIC_API_KEY=sk-ant-xxx
    python stage3_get_hypotheses.py --in stage2_output/flatpress_flagged.jsonl
"""

import os
import json
import time
import hashlib
import argparse

from anthropic import Anthropic

# Cheap, high-volume first pass. See NOTES at the bottom for how to add a
# second, more expensive claude-opus-4-8 pass on top of this later.
TRIAGE_MODEL = "claude-sonnet-5"

SYSTEM_PROMPT = """You are a triage assistant for a security researcher hunting for \
vulnerabilities in open-source commit diffs. You are NOT a scanner and you NEVER issue \
a verdict. Your only job is to produce a calibrated HYPOTHESIS that helps a human decide \
whether a manual review is worth their time.

Rules:
- Never claim a vulnerability is "confirmed", "exploitable", or "safe".
- If the diff hunk shows nothing security-relevant, say so plainly and set
  "worth_reviewing" to false -- do not invent a hypothesis to fill the field.
- Ground every claim in the specific lines shown to you. Do not speculate about
  code you cannot see; instead say what additional context you'd need.
- Output ONLY valid JSON matching the schema below. No prose, no markdown fences.

Schema:
{
  "worth_reviewing": bool,
  "vulnerability_class": string or null,   // e.g. "Stored XSS", "SSRF", "IDOR"
  "hypothesis": string,                    // 1-3 sentences, plain language
  "source_indicator": string or null,      // what suggests attacker-controlled input
  "sink_indicator": string or null,        // the dangerous operation, if any
  "sanitization_observed": "none" | "partial" | "unclear" | "not_applicable",
  "confidence": "low" | "medium" | "high", // confidence the HYPOTHESIS is worth a look, not that a bug exists
  "recommended_verification": string,      // concrete next step for the human
  "missing_context": string or null        // what you'd need to see to say more
}"""


def load_flagged_hunks(in_path: str) -> list:
    hunks = []
    with open(in_path) as f:
        for line in f:
            hunks.append(json.loads(line))
    return hunks


def dedupe_hunks(hunks: list) -> list:
    """Collapse hunks that are identical (file, patch content) across commits
    -- these are cherry-picks/backports, not independent findings. Keeps the
    first occurrence and records which other commits share it."""
    seen = {}
    for h in hunks:
        key = hashlib.sha256((h["file"] + "\n" + h["patch_hunk"]).encode()).hexdigest()
        if key not in seen:
            h["_also_seen_in"] = []
            seen[key] = h
        else:
            seen[key]["_also_seen_in"].append(h["commit_sha"])
    return list(seen.values())


def build_user_prompt(h: dict) -> str:
    return f"""Repo: {h['repo']}
Commit: {h['commit_sha']}
File: {h['file']}
Flagged because: {h['reasons']}

Diff hunk:
```
{h['patch_hunk']}
```"""


def get_hypothesis(client: Anthropic, h: dict) -> dict:
    resp = client.messages.create(
        model=TRIAGE_MODEL,
        max_tokens=800,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": build_user_prompt(h)}],
    )
    raw = resp.content[0].text.strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"worth_reviewing": None, "hypothesis": f"PARSE_ERROR: {raw[:300]}"}


def run(in_path: str, out_path: str):
    hunks = load_flagged_hunks(in_path)
    unique = dedupe_hunks(hunks)
    print(f"[i] {len(hunks)} flagged hunks -> {len(unique)} unique after dedup "
          f"({len(hunks) - len(unique)} were duplicates across commits)")

    client = Anthropic()  # reads ANTHROPIC_API_KEY from env
    results = []

    for i, h in enumerate(unique, 1):
        print(f"[{i}/{len(unique)}] {h['file']} @ {h['commit_sha'][:10]}")
        hyp = get_hypothesis(client, h)
        hyp["repo"] = h["repo"]
        hyp["primary_commit_sha"] = h["commit_sha"]
        hyp["also_seen_in_commits"] = h["_also_seen_in"]
        hyp["file"] = h["file"]
        hyp["commit_url"] = f"https://github.com/{h['repo']}/commit/{h['commit_sha']}"
        hyp["flagged_reasons"] = h["reasons"]
        results.append(hyp)
        time.sleep(0.3)

    worth_it = [r for r in results if r.get("worth_reviewing")]
    with open(out_path, "w") as f:
        for r in results:
            f.write(json.dumps(r) + "\n")

    print(f"\n[+] {len(results)} hypotheses generated, "
          f"{len(worth_it)} marked worth_reviewing=True")
    print(f"[+] Triage queue written to {out_path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="in_path", required=True, help="path to stage2 --out .jsonl")
    ap.add_argument("--out", default="triage_queue.jsonl")
    args = ap.parse_args()
    run(args.in_path, args.out)

# ---------------------------------------------------------------------------
# NOTES for where this goes next:
# - Second pass: after reading triage_queue.jsonl, hand-pick the SHAs where
#   confidence=="high" and re-run just those through claude-opus-4-8 with a
#   richer prompt (e.g. include the full file, not just the hunk) for a
#   deeper second opinion, before you spend real manual verification time.
# - Persistence: this treats every run as one-shot. For continuous
#   monitoring, track which commit SHAs have already been through Stage 3
#   (e.g. a simple sqlite table) so re-runs don't re-spend credits.
# - False-negative check: periodically re-run Stage 2 with looser filters
#   against a small sample of un-flagged commits, to estimate what you're
#   missing -- a pipeline that only ever reports its own hits can't tell you
#   its recall.
# ---------------------------------------------------------------------------
