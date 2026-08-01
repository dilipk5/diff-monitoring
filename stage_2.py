#!/usr/bin/env python3
"""
stage2_flag_hunks.py -- Stage 2 of the CVE hunting pipeline.

Reads the JSONL output of stage1_pull_commits.py and applies a pattern filter
to decide which diff hunks are worth sending to the AI in Stage 3. No API
calls here -- this is deliberately a dry run so you can check the filter's
hit rate against known ground truth before spending any credits.

Usage:
    python stage2_flag_hunks.py --in stage1_output/flatpressblog__flatpress.jsonl
    python stage2_flag_hunks.py --in stage1_output/flatpressblog__flatpress.jsonl --sha 10be83cbaa
"""

import re
import json
import argparse
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Category 1: known-dangerous function/token calls (positive match).
# ---------------------------------------------------------------------------
SINK_PATTERNS = {
    "php": [
        r"\bECHO\b.*\$_(GET|POST|REQUEST|COOKIE)",
        r"ENT_NOQUOTES",
        r"\bunserialize\s*\(",
        r"\bmysqli?_query\s*\(",
        r"\binclude(_once)?\s*\(\s*\$",
    ],
    "python": [
        r"\bpickle\.loads?\s*\(",
        r"\byaml\.load\s*\((?!.*SafeLoader)",
        r"\bos\.system\s*\(",
        r"subprocess\.\w+\(.*shell\s*=\s*True",
        r"\beval\s*\(",
    ],
    "javascript": [
        r"\.innerHTML\s*=",
        r"dangerouslySetInnerHTML",
        r"\bnew Function\s*\(",
        r"child_process\.\w*exec",
    ],
    "generic": [
        r"(?i)disable.*(csrf|cors|verify)",
        r"(?i)Access-Control-Allow-Origin.*\*",
    ],
}

# ---------------------------------------------------------------------------
# Category 2: negative match -- a Smarty variable used with NO escaping
# modifier at all. This is what caught PR #866's actual root cause.
#
# Known limitation: this can't see where a variable's value actually comes
# from. A var named $id or $date is almost always an internal integer/
# timestamp, not attacker-controlled text -- flagging those as "unescaped"
# is technically true but not a useful signal, so we allowlist common
# internal-looking names by pattern. This is a heuristic, not a guarantee:
# it will occasionally suppress a real finding if a project genuinely names
# a user-controlled string variable "id". Traded off deliberately to cut
# noise reaching Stage 3.
# ---------------------------------------------------------------------------
SMARTY_VAR_PATTERN = re.compile(r"\{\$(\w+)((?:\|\w+(?::[^}]*)?)*)\}")
ESCAPING_MODIFIERS = {"escape", "wp_specialchars", "strip_tags", "htmlentities"}
LIKELY_SAFE_VAR_NAME = re.compile(r"^(id|.*_id|date|.*_date|count|.*_count|num|.*_num|ip_address|timestamp)$", re.IGNORECASE)


def find_unescaped_smarty_vars(added_lines: str) -> list:
    hits = []
    for line in added_lines.splitlines():
        # only care about lines that look like HTML (contain a tag or attribute)
        if "<" not in line and "href=" not in line and "src=" not in line:
            continue
        for m in SMARTY_VAR_PATTERN.finditer(line):
            var, modifiers = m.group(1), m.group(2)
            if LIKELY_SAFE_VAR_NAME.match(var):
                continue
            mod_names = re.findall(r"\|(\w+)", modifiers)
            if not any(mod in ESCAPING_MODIFIERS for mod in mod_names):
                hits.append(f"unescaped ${var} in template output: {line.strip()[:100]}")
    return hits


# ---------------------------------------------------------------------------
# Category 3: "security-relevant function touched" -- not a vulnerability
# pattern, a *signal that the change deserves a hypothesis regardless of
# what the diff contains*. This is what would have caught ensure_https_url().
# ---------------------------------------------------------------------------
SECURITY_FUNCTION_NAME_PATTERN = re.compile(
    r"function\s+(sanitize_|validate_|ensure_|clean_|escape_|filter_|verify_|check_perm|auth)\w*\s*\("
)


def touches_security_function(patch: str) -> list:
    hits = []
    for line in patch.splitlines():
        # Case A: the function signature itself was added/removed/changed.
        if line.startswith(("+", "-")) and not line.startswith(("+++", "---")):
            if SECURITY_FUNCTION_NAME_PATTERN.search(line):
                hits.append(f"modifies security-relevant function: {line.strip()[:100]}")
        # Case B: the signature wasn't touched, but git's hunk header (@@ ... @@)
        # names the enclosing function -- this is how you catch edits to the
        # BODY of a function like ensure_https_url() whose def line is unchanged.
        elif line.startswith("@@"):
            # Text after the second @@ -- git shows the nearest enclosing
            # function it can detect, which may not be the exact function
            # your added lines are inside (git's heuristic, not perfect).
            # Treat this as "this hunk lives near security-relevant code" --
            # true enough to route to Stage 3, not precise enough to trust
            # as the literal function name in a triage report.
            header_tail = line.split("@@")[-1]
            if re.search(r"\b(sanitize_|validate_|ensure_|clean_|escape_|filter_|verify_|check_perm|auth)\w*\s*\(", header_tail):
                hits.append(f"hunk header suggests security-relevant context: {header_tail.strip()[:100]}")
    return hits


LANG_BY_EXT = {
    ".php": "php", ".py": "python",
    ".js": "javascript", ".ts": "javascript", ".jsx": "javascript", ".tsx": "javascript",
    ".tpl": "smarty_template",
}


@dataclass
class FlaggedHunk:
    repo: str
    commit_sha: str
    commit_message: str
    file: str
    reasons: list
    patch_hunk: str


def added_lines_of(patch: str) -> str:
    return "\n".join(
        l for l in patch.splitlines() if l.startswith("+") and not l.startswith("+++")
    )


def flag_file(repo, sha, msg, filename, patch):
    if not patch:
        return None

    ext = "." + filename.rsplit(".", 1)[-1] if "." in filename else ""
    lang = LANG_BY_EXT.get(ext, "generic")
    added = added_lines_of(patch)

    reasons = []

    # Category 1: keyword sink patterns for this language + generic
    for p in SINK_PATTERNS.get(lang, []) + SINK_PATTERNS["generic"]:
        if re.search(p, added):
            reasons.append(f"matched pattern: {p}")

    # Category 2: template files (or php/html touching templating-style output)
    if lang == "smarty_template" or ext in (".tpl", ".html"):
        reasons.extend(find_unescaped_smarty_vars(added))

    # Category 3: any language -- security-relevant function touched
    reasons.extend(touches_security_function(patch))

    if not reasons:
        return None
    return FlaggedHunk(repo, sha, msg, filename, reasons, patch)


def run(in_path, sha_filter, out_path=None):
    total_files = 0
    flagged_total = 0
    flagged_hunks = []

    with open(in_path) as f:
        for line in f:
            rec = json.loads(line)
            if sha_filter and not rec["sha"].startswith(sha_filter):
                continue
            for file_entry in rec["files"]:
                total_files += 1
                fh = flag_file(
                    rec["repo"], rec["sha"], rec["message"],
                    file_entry["filename"], file_entry["patch"],
                )
                if fh:
                    flagged_total += 1
                    flagged_hunks.append(fh)

    print(f"[i] Scanned {total_files} file-changes, flagged {flagged_total}\n")
    for fh in flagged_hunks:
        print(f'=== {fh.file}  ({fh.commit_sha[:10]}  "{fh.commit_message[:60]}") ===')
        for r in fh.reasons:
            print(f"    - {r}")

    if out_path:
        with open(out_path, "w") as out_f:
            for fh in flagged_hunks:
                out_f.write(json.dumps({
                    "repo": fh.repo, "commit_sha": fh.commit_sha,
                    "commit_message": fh.commit_message, "file": fh.file,
                    "reasons": fh.reasons, "patch_hunk": fh.patch_hunk,
                }) + "\n")
        print(f"\n[+] Flagged hunks written to {out_path}")

    return flagged_hunks


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="in_path", required=True, help="path to stage1 .jsonl output")
    ap.add_argument("--sha", default=None, help="only check commits whose sha starts with this (for ground-truth testing)")
    ap.add_argument("--out", default=None, help="write flagged hunks to this .jsonl file for stage 3 to consume")
    args = ap.parse_args()
    run(args.in_path, args.sha, args.out)