#!/usr/bin/env python3
"""Deterministic upstream intake for hyperliquid-run: what changed outside the repo.

Run by ~/scripts/run_hyperliquid_sdk.sh before omp starts; the model reads the JSON
manifest it writes ($HYPERLIQUID_UPSTREAM_MANIFEST).  Two sections, each fail-soft
(an error is recorded and the run continues):

``gem_audit``  bundler-audit (ruby-advisory-db) over the repo's Gemfile.lock, through
               security_watch.rubysec.  Dependabot only sees GitHub's database: httpx
               CVE-2026-129784 (high) sat in the lockfile unseen until 2026-12-03.
``docs``       the Hyperliquid API docs pages (GitBook ``for-developers/api/*.md``, listed
               in ``llms.txt``), hashed and diffed against the snapshot the agent accepted
               last.  The reference SDKs had been quiet for months and the last full docs
               scan was 2026-10-01, so a testnet API change surfaced only as an
               integration failure (run #94).

``--accept-docs MANIFEST`` stores that manifest's pages as the new snapshot once the
agent has scanned them (never automatically: an interrupted run must see them again).
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.request import Request, urlopen

SCRIPTS_DIR = Path(__file__).resolve().parent
DOCS_BASE = "https://hyperliquid.gitbook.io/hyperliquid-docs/"
INDEX_URL = DOCS_BASE + "llms.txt"
API_PAGE_RE = re.compile(r"https://hyperliquid\.gitbook\.io/hyperliquid-docs/for-developers/api/[^\s)\]\"'<>]+?\.md")
USER_AGENT = "homelab-hyperliquid-intake/1"
FETCH_TIMEOUT = 20
MAX_PAGE_BYTES = 4 << 20
SCHEMA = 1

Fetch = Callable[[str], str]


def fetch_text(url: str) -> str:
    request = Request(url, headers={"User-Agent": USER_AGENT})
    with urlopen(request, timeout=FETCH_TIMEOUT) as response:  # noqa: S310 - fixed https host
        body = response.read(MAX_PAGE_BYTES + 1)
    if len(body) > MAX_PAGE_BYTES:
        raise ValueError(f"{url} exceeds {MAX_PAGE_BYTES} bytes")
    return body.decode("utf-8")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def slug(url: str) -> str:
    """Snapshot file name for a docs page URL."""
    return url[len(DOCS_BASE):].replace("/", "__")


# --- gem audit ---------------------------------------------------------------------

def _default_audit(lockfile_text: str) -> list[dict]:
    sys.path.insert(0, str(SCRIPTS_DIR))
    from security_watch import inventory, rubysec  # noqa: PLC0415 - shared, tested matcher
    return rubysec.audit(inventory.parse_gemfile_lock(lockfile_text), run=inventory.default_run)


def gem_audit(repo: Path, audit: Callable[[str], list[dict]] = _default_audit) -> dict[str, Any]:
    try:
        results = audit((repo / "Gemfile.lock").read_text())
    except Exception as exc:  # noqa: BLE001 - recorded, never fatal
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:300], "advisories": []}
    advisories = []
    for result in results:
        gem, adv = result.get("gem") or {}, result.get("advisory") or {}
        advisories.append({
            "gem": str(gem.get("name") or ""), "version": str(gem.get("version") or ""),
            "id": str(adv.get("id") or ""), "cve": f"CVE-{adv['cve']}" if adv.get("cve") else "",
            "ghsa": f"GHSA-{adv['ghsa']}" if adv.get("ghsa") else "",
            "criticality": str(adv.get("criticality") or ""),
            "patched_versions": [str(p) for p in adv.get("patched_versions") or []],
            "title": str(adv.get("title") or ""), "url": str(adv.get("url") or ""),
        })
    advisories.sort(key=lambda a: (a["gem"], a["id"]))
    return {"status": "ok", "advisories": advisories}


# --- docs --------------------------------------------------------------------------

def docs_intake(snapshot_dir: Path, pages_dir: Path, fetch: Fetch = fetch_text) -> dict[str, Any]:
    try:
        urls = sorted(set(API_PAGE_RE.findall(fetch(INDEX_URL))))
        if not urls:
            raise ValueError(f"{INDEX_URL} lists no for-developers/api pages")
        pages_dir.mkdir(parents=True, exist_ok=True)
        current: dict[str, str] = {}
        for url in urls:
            text = fetch(url)
            (pages_dir / slug(url)).write_text(text, encoding="utf-8")
            current[url] = _sha256(text)
    except Exception as exc:  # noqa: BLE001 - recorded, never fatal
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:300]}
    index = snapshot_dir / "index.json"
    baseline = json.loads(index.read_text()) if index.is_file() else None
    changed = []
    if baseline is None:
        added, removed = list(urls), []
    else:
        added = [u for u in urls if u not in baseline]
        removed = sorted(u for u in baseline if u not in current)
        for url in urls:
            if url in baseline and baseline[url] != current[url]:
                old_path = snapshot_dir / slug(url)
                old = old_path.read_text(encoding="utf-8").splitlines() if old_path.is_file() else []
                new = (pages_dir / slug(url)).read_text(encoding="utf-8").splitlines()
                diff = list(difflib.unified_diff(old, new, f"accepted/{slug(url)}", f"current/{slug(url)}",
                                                 lineterm=""))
                diff_path = pages_dir / (slug(url) + ".diff")
                diff_path.write_text("\n".join(diff) + "\n", encoding="utf-8")
                changed.append({"url": url, "diff_path": str(diff_path), "diff_lines": len(diff)})
    return {"status": "ok", "baseline_present": baseline is not None, "pages_dir": str(pages_dir),
            "pages": current, "added": added, "changed": changed, "removed": removed}


def accept_docs(manifest_path: Path, snapshot_dir: Path) -> str:
    """Make a manifest's pages the accepted snapshot; returns a one-line summary."""
    docs = json.loads(manifest_path.read_text()).get("docs") or {}
    if docs.get("status") != "ok":
        raise SystemExit(f"refusing to accept: docs section is {docs.get('status')!r} ({docs.get('error', '')})")
    pages_dir, pages = Path(docs["pages_dir"]), dict(docs["pages"])
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    for url, digest in pages.items():
        text = (pages_dir / slug(url)).read_text(encoding="utf-8")
        if _sha256(text) != digest:
            raise SystemExit(f"refusing to accept: {slug(url)} changed after the intake")
        (snapshot_dir / slug(url)).write_text(text, encoding="utf-8")
    for url in docs.get("removed") or []:
        (snapshot_dir / slug(url)).unlink(missing_ok=True)
    (snapshot_dir / "index.json").write_text(json.dumps(pages, indent=1, sort_keys=True) + "\n")
    return f"accepted {len(pages)} API docs pages into {snapshot_dir}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--repo", type=Path, default=Path.home() / "dev" / "hyperliquid")
    parser.add_argument("--snapshot-dir", type=Path, default=Path.home() / "agent-state" / "hyperliquid-docs")
    parser.add_argument("--output", type=Path, help="manifest to write (pages go to <output>.pages/)")
    parser.add_argument("--accept-docs", type=Path, metavar="MANIFEST")
    args = parser.parse_args(argv)
    if args.accept_docs:
        print(accept_docs(args.accept_docs, args.snapshot_dir))
        return 0
    if not args.output:
        parser.error("--output is required")
    manifest = {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "gem_audit": gem_audit(args.repo),
        "docs": docs_intake(args.snapshot_dir, Path(str(args.output) + ".pages")),
    }
    args.output.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    audit, docs = manifest["gem_audit"], manifest["docs"]
    print(f"upstream intake: gem audit {audit['status']} ({len(audit['advisories'])} advisories); "
          f"docs {docs['status']}" + (f" (added {len(docs['added'])}, changed {len(docs['changed'])}, "
                                     f"removed {len(docs['removed'])})" if docs["status"] == "ok" else
                                     f": {docs.get('error', '')}"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
