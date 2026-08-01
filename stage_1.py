#!/usr/bin/env python3
"""
stage1_pull_commits.py -- Stage 1 of the CVE hunting pipeline.

Just proves the fetching works: given --repos, pull every commit from the
last N months and save each commit's metadata + per-file patch to disk.
No sink filtering, no AI calls yet -- that's Stage 2 and 3.

Usage:
    export GITHUB_TOKEN=ghp_xxx   # optional, but you'll hit rate limits fast without it
    python stage1_pull_commits.py --repos flatpress/flatpress --months 6
    python stage1_pull_commits.py --repos flatpress/flatpress --since 2026-01-15T00:00:00Z
"""

import os
import json
import argparse
import time
from datetime import datetime, timedelta, timezone

import requests

GITHUB_API = "https://api.github.com"
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")


def _headers():
    h = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        h["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return h


def _check_rate_limit():
    r = requests.get(f"{GITHUB_API}/rate_limit", headers=_headers(), timeout=15)
    r.raise_for_status()
    core = r.json()["resources"]["core"]
    print(f"[i] GitHub API rate limit: {core['remaining']}/{core['limit']} remaining"
          + ("" if GITHUB_TOKEN else "  (no GITHUB_TOKEN set -- this will be 60/hr and you WILL run out)"))


def get_commits_paginated(repo: str, since_iso: str):
    """Yields commit summaries (sha + basic info) across all pages since the given date."""
    url = f"{GITHUB_API}/repos/{repo}/commits"
    params = {"since": since_iso, "per_page": 100}
    page = 1
    while True:
        params["page"] = page
        r = requests.get(url, headers=_headers(), params=params, timeout=30)
        if r.status_code == 409:
            print(f"[!] {repo}: empty repository or no commits in range, stopping.")
            return
        r.raise_for_status()
        batch = r.json()
        if not batch:
            return
        for c in batch:
            yield c
        page += 1


def get_commit_detail(repo: str, sha: str):
    """Fetch full commit detail including per-file patches."""
    url = f"{GITHUB_API}/repos/{repo}/commits/{sha}"
    r = requests.get(url, headers=_headers(), timeout=30)
    r.raise_for_status()
    return r.json()


def run(repos: list, since_iso: str, out_dir: str):
    os.makedirs(out_dir, exist_ok=True)
    _check_rate_limit()

    for repo in repos:
        safe_name = repo.replace("/", "__")
        out_path = os.path.join(out_dir, f"{safe_name}.jsonl")
        print(f"\n[*] {repo}: fetching commits since {since_iso}")

        total_commits = 0
        total_files_with_patch = 0
        total_files_without_patch = 0

        with open(out_path, "w") as out_f:
            for commit_summary in get_commits_paginated(repo, since_iso):
                sha = commit_summary["sha"]
                detail = get_commit_detail(repo, sha)

                record = {
                    "repo": repo,
                    "sha": sha,
                    "author": (detail.get("commit", {}).get("author") or {}).get("name"),
                    "date": (detail.get("commit", {}).get("author") or {}).get("date"),
                    "message": detail.get("commit", {}).get("message", "").splitlines()[0]
                               if detail.get("commit", {}).get("message") else "",
                    "url": detail.get("html_url"),
                    "files": [],
                }

                for f in detail.get("files", []):
                    has_patch = "patch" in f
                    if has_patch:
                        total_files_with_patch += 1
                    else:
                        total_files_without_patch += 1
                    record["files"].append({
                        "filename": f.get("filename"),
                        "status": f.get("status"),       # added / modified / removed / renamed
                        "additions": f.get("additions"),
                        "deletions": f.get("deletions"),
                        "patch": f.get("patch"),          # None for binary/too-large diffs
                    })

                out_f.write(json.dumps(record) + "\n")
                total_commits += 1

                if total_commits % 20 == 0:
                    print(f"    ... {total_commits} commits pulled")
                time.sleep(0.1)  # stay polite, avoid secondary rate limits

        print(f"[+] {repo}: {total_commits} commits saved to {out_path}")
        print(f"    files with patch data: {total_files_with_patch}, "
              f"without (binary/too large): {total_files_without_patch}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", nargs="+", required=True, help="owner/repo, space separated")
    ap.add_argument("--months", type=int, default=6, help="how many months back to pull (default 6)")
    ap.add_argument("--since", default=None, help="explicit ISO8601 date, overrides --months")
    ap.add_argument("--out", default="stage1_output", help="output directory")
    args = ap.parse_args()

    since = args.since or (datetime.now(timezone.utc) - timedelta(days=30 * args.months)).strftime("%Y-%m-%dT%H:%M:%SZ")
    run(args.repos, since, args.out)
