#!/usr/bin/env python3
"""Record @mlosap's daily cybersecurity-advice posts in the notes vault.

Mike L (@mlosap, CISO at Palantir) began a 30-day series of daily security tips on
2026-12-29.  X shows profile timelines only to signed-in users, so new posts are found
through FxTwitter's RSS feed, and each post's full text (long posts included) comes from
the FxTwitter status API.  Every original post by the account from the series intro on is
appended to the note once: a post whose status URL already appears there is skipped,
reposts are skipped, and posts without a "Day N" label are kept so an unlabelled tip is
not missed.  Existing entries are never rewritten, so Carter can edit them.  Only the note
is then committed to ~/notes and pushed.  Run daily by mlosap-advice.timer; any failure
exits non-zero so notify-failure mails it.

FxTwitter's profile timelines, which back the feed, have failed most of the time since
2026-12-10 with an empty 404 or 500 (FxEmbed issue #2850), but they mostly work from about
30 seconds to three minutes past each quarter hour (measured 2026-12-30: failed at
22:00:21, worked 22:00:33-22:02:17), so failed fetches are retried inside those windows
for up to two hours.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

HANDLE = "mlosap"
SERIES_START_ID = 2137968822795550999  # "I'm going to post daily cybersecurity advice ... 1/2"
FEED_URL = f"https://fxtwitter.com/{HANDLE}/feed.xml?count=40"
STATUS_API = "https://api.fxtwitter.com/2/status/{}"
USER_AGENT = "carter2099-homelab-notes/1"
FEED_RETRY_SECONDS = 2 * 60 * 60
WINDOW_START, WINDOW_END = 30, 180  # seconds past each quarter hour when lookups usually work
RETRY_PAUSE_SECONDS = 30
NOTES = Path.home() / "notes"
NOTE = NOTES / "journal" / "mlosap-daily-cyber-advice.md"
NOTE_REL = NOTE.relative_to(NOTES).as_posix()

POST_URL = re.compile(rf"https://(?:x|twitter)\.com/{HANDLE}/status/(\d+)", re.IGNORECASE)
THREAD_MARK = re.compile(r"\d+/\d+")

# No status URL in the header: every status URL in the note counts as recorded.
HEADER = """\
# @mlosap daily cybersecurity advice

Mike L (@mlosap, CISO at Palantir) started posting one security tip a day on
2026-12-29, for 30 days, aimed at enterprises of any size. Kept here for a later
decision on what to adopt in the homelab; his account normally deletes posts after
90 days.

`mlosap-advice.timer` (daily, 21:00 America/New_York) runs `~/scripts/mlosap_advice.py`,
which appends each new original post by the account since the series intro (reposts
skipped, posts without a "Day N" label kept) and commits this file. It only appends,
so edit the "Homelab decision" lines freely. Retire the timer after the series ends
(about 2027-01-28).
"""


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def retry_delay(now: float) -> float:
    """Seconds until the next try: soon while inside a window, else the next window's start."""
    into_quarter = now % 900
    if WINDOW_START <= into_quarter < WINDOW_END - RETRY_PAUSE_SECONDS:
        return RETRY_PAUSE_SECONDS
    return (WINDOW_START - into_quarter) % 900


def fetch_feed() -> bytes:
    deadline = time.monotonic() + FEED_RETRY_SECONDS
    while True:
        try:
            return fetch(FEED_URL)
        except urllib.error.HTTPError as error:
            if error.code not in (404, 500):
                raise
            delay = retry_delay(time.time())
            if time.monotonic() + delay > deadline:
                raise
            print(f"feed: HTTP {error.code}; retrying in {delay:.0f} s", flush=True)
        time.sleep(delay)


def feed_post_ids() -> list[int]:
    """The account's own post IDs in the feed from the series start on, oldest first."""
    items = ET.fromstring(fetch_feed()).findall("./channel/item")
    if not items:
        raise RuntimeError(f"{FEED_URL} returned no items; the feed is broken")
    ids = set()
    for item in items:
        match = POST_URL.fullmatch((item.findtext("guid") or "").strip())
        if match and int(match.group(1)) >= SERIES_START_ID:
            ids.add(int(match.group(1)))
    return sorted(ids)


def fetch_status(post_id: int) -> dict:
    body = json.loads(fetch(STATUS_API.format(post_id)))
    status = body.get("status")
    if body.get("code") != 200 or not status:
        raise RuntimeError(f"status {post_id}: FxTwitter API returned code {body.get('code')}")
    author = status["author"]["screen_name"]
    if author.lower() != HANDLE:
        raise RuntimeError(f"status {post_id} is by @{author}, not @{HANDLE}")
    return status


def render(status: dict) -> str:
    text = re.sub(r"\n{3,}", "\n\n", status["text"].strip())
    title = next(
        (line.strip() for line in text.splitlines()
         if line.strip() and not THREAD_MARK.fullmatch(line.strip())),
        "(no text)",
    )
    if len(title) > 100:
        title = title[:99].rstrip() + "…"
    posted = datetime.fromtimestamp(status["created_timestamp"], timezone.utc)
    lines = [
        f"## {posted:%Y-%m-%d} — {title}",
        "",
        f"https://x.com/{HANDLE}/status/{status['id']} · posted {posted:%Y-%m-%d %H:%M} UTC",
        "",
        "\n".join(f"> {line}".rstrip() for line in text.splitlines()),
        "",
    ]
    if status.get("quote"):
        lines += [f"Quotes {status['quote']['url']}", ""]
    media = (status.get("media") or {}).get("all") or []
    if media:
        lines += [f"Media: {len(media)} attachment(s); see the post.", ""]
    lines += ["Homelab decision: undecided", ""]
    return "\n".join(lines)


def git(*args: str) -> None:
    subprocess.run(["git", "-C", str(NOTES), *args], check=True, timeout=120)


def main() -> None:
    existing = NOTE.read_text(encoding="utf-8") if NOTE.exists() else None
    recorded = {int(post_id) for post_id in POST_URL.findall(existing or "")}
    new_ids = [post_id for post_id in feed_post_ids() if post_id not in recorded]
    if not new_ids:
        print(f"no new posts by @{HANDLE}")
        return
    entries = [render(fetch_status(post_id)) for post_id in new_ids]
    if existing is None:
        prefix = HEADER + "\n"
    else:
        prefix = "\n" if existing.endswith("\n") else "\n\n"
    with NOTE.open("a", encoding="utf-8") as note:
        note.write(prefix + "\n".join(entries))
    git("add", "--", NOTE_REL)
    git("commit", "--quiet", "-m", f"mlosap advice: record {len(entries)} post(s)", "--", NOTE_REL)
    git("push", "--quiet")
    for entry in entries:
        print("recorded:", entry.splitlines()[0].removeprefix("## "))


if __name__ == "__main__":
    main()
