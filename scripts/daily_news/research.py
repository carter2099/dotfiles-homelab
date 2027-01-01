"""Daily News research phases 1 through 5."""
from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jev as jev_api

from . import attention, attention_match, attention_sources
from .attention import (
    SCHEMA_VERSION as ATTENTION_SCHEMA_VERSION,
    canonicalize_publisher_url,
    priority_sort_key,
)
from .catalog import *
from .contracts import *
from .runtime import *
from . import runtime
from .contracts import _same_event_evidence_keys

_UPSTREAM_OUTAGE: bool = False
_RESEARCH_FAILURES: list[str] = []
_RESEARCH_SUCCESSES: int = 0

_MONTH_ONLY_DATE = re.compile(r"^\d{4}-\d{2}$")

# Cross-day text-level same-event dedup (Phase 3). news_publish._same_event's
# 0.25 token overlap separates one day's front-page sections; across days a
# continuing topic shares headline words with genuinely new events (10-20
# World: AP's DOJ charges were rejected as the 10-15 DOJ threats story). The
# re-publications this path exists for (10-17 World ChatGPT Chrome extension,
# 10-18 AI & Tech Replit/Anthropic after a TechCrunch slug move) share at least
# half their title/event vocabulary and run within two days of the original.
CROSS_DAY_EVENT_MIN_TOKEN_OVERLAP = 0.45
CROSS_DAY_EVENT_MAX_DATE_GAP_DAYS = 2
# A candidate below that overlap still repeats a published story when every
# one of its (at least this many) distinctive event terms appears in the
# story's title, event or summary (10-22/23 AI & Tech: the AI-found PHP
# vulnerabilities ran twice; the headlines differed but the earlier summary
# named the same fix, researchers and model). That match names the published
# incident itself, so the date gap does not clear it (10-28/11-02 Gaming: the
# Warhorse cyberattack re-ran five days later on an unverified delay rumor).
CROSS_DAY_EVENT_MIN_TERMS = 2
# A re-report worded too differently for either test above still repeats a
# published story when both cite at least this many of the same precise
# decimal figures (four or more digits, e.g. "165.6", "331.6") and share a
# headline word (10-26/27 AI Hardware: the RTX 20/30/40 tensor-throttle
# unlock ran twice; both reports gave the RTX 4090 165.6 -> 331.6 TFLOPS).
CROSS_DAY_EVENT_MIN_SHARED_FIGURES = 2
# A re-report also matches at any date gap within the dedup window when its
# title/event wording is largely restated by the published story's reported
# text and the restated words include distinctive (corpus-rare) actors
# (11-08/11-12 AI Hardware: the midterm data-center ballot results ran twice,
# four days apart, from TechCrunch and then qz under different headlines).
CROSS_DAY_EVENT_STRONG_COVERAGE = 0.6
CROSS_DAY_EVENT_STRONG_MIN_RARE = 2
# A re-report of a security incident matches within CROSS_DAY_EVENT_MAX_DATE_GAP_DAYS
# when both reports describe an incident (breach, hack, intrusion, ransomware,
# cyberattack, compromise) and both headlines name the same corpus-rare entity,
# even when its wording and event terms add new detail (11-26/28 AI & Tech: the
# 1Password breach re-ran as "1Password says it was hacked but users' vaults are safe").
# It matches at any date gap within the dedup window when the two records' titles
# and events together name at least CROSS_DAY_SECURITY_MIN_SHARED_RARE of the same
# corpus-rare entities (12-05/07 AI & Tech: the NYT report of China-linked hackers
# breaching the CIA, the FBI and the Agriculture Department re-ran three days later
# as TNW's write-up naming the tool, Artex, in a headline the original lacked).
CROSS_DAY_SECURITY_MIN_SHARED_RARE = 2
# A re-report from another outlet can share too little wording for every test
# above while both name the event's calendar date and one corpus-rare event word
# (12-23/24 Gaming: Pure Xbox's "Xbox CTO Explains What Caused The December 22nd
# Server Outage" re-ran as GamesRadar's "Xbox outage is now over for 'most
# players'", event "Xbox network outage on December 22, 2026"). Two records whose
# titles/events name the same past day, share a named entity and share a
# corpus-rare title/event word (not a month or number) report one event, at any
# date gap within the dedup window (_names_same_dated_event).
# Dotted acronyms ("C.I.A.", "F.B.I.") collapse to their letters before entity
# extraction so NYT house style matches other outlets' "CIA"/"FBI".
_DOTTED_ACRONYM = re.compile(r"\b(?:[A-Za-z]\.){2,}")
_SECURITY_INCIDENT = re.compile(
    r"\b(?:breach(?:es|ed)?|hack(?:s|ed|ers?)?|intrusions?|ransomware|cyber-?attacks?"
    r"|compromised|broke\s+into|break-?ins?)\b",
    re.IGNORECASE,
)
_DISTINCTIVE_FIGURE = re.compile(r"(?<![\d.])\d+\.\d+(?!\.?\d)")
# A product launch re-reported by another outlet can share neither a rare
# headline word nor much wording with the published story: each word of the
# product's name is common in the corpus ("Gemini", "agent") while the name as
# a phrase is not (12-15/16: Google's Gemini agent launch ran in AI & Tech and
# again as the Agents lead under "'Gemini agent' in the Gemini app is a new
# continuous chat"). Within CROSS_DAY_EVENT_MAX_DATE_GAP_DAYS, two launch reports
# whose headlines both name the same corpus-rare two-word product phrase (one
# word written as a name) are one event (_launches_same_rare_product).
_LAUNCH_VERB = re.compile(
    r"\b(?:launch(?:es|ed|ing)?|releas(?:e|es|ed|ing)|roll(?:s|ed|ing)?\s+out|rollouts?"
    r"|introduc(?:e|es|ed|ing)|debut(?:s|ed|ing)?|unveil(?:s|ed|ing)?|ship(?:s|ped|ping)?"
    r"|arriv(?:e|es|ed|ing)|available)\b",
    re.IGNORECASE,
)


def _distinctive_figures(record: dict) -> set[str]:
    """Decimal figures with at least four digits in a record's title/event/summary."""
    text = " ".join(str(record.get(key) or "") for key in ("title", "event", "summary"))
    return {figure for figure in _DISTINCTIVE_FIGURE.findall(text)
            if sum(char.isdigit() for char in figure) >= 4}


def _shares_distinctive_figures(story: dict, item: dict) -> bool:
    """Same precise figures plus a shared headline word identify one event."""
    from news_publish import _event_tokens

    if len(_distinctive_figures(story) & _distinctive_figures(item)) < CROSS_DAY_EVENT_MIN_SHARED_FIGURES:
        return False
    return bool(_event_tokens(story.get("title")) & _event_tokens(item.get("title")))


# Event terms and story text spell one quantity many ways ("457 megawatts",
# "457 MW", "457MW"; "$1.5 billion", "$1.5bn"). The cross-day event-terms test
# compares both after collapsing a number directly followed by a recognised
# unit to "<number> <canonical unit>" (11-17/18: TensorWave's 457 MW OpenAI
# deal re-ran in AI Hardware under the event term "457 megawatts" after AI &
# Tech wrote "457 MW"/"457MW"). Bare numbers stay as written, so a year or an
# unrelated figure never matches a quantity term on its own.
_QUANTITY_UNITS = {
    "gwh": r"gwh|gigawatt[\s-]?hours?",
    "mwh": r"mwh|megawatt[\s-]?hours?",
    "kwh": r"kwh|kilowatt[\s-]?hours?",
    "gw": r"gw|gigawatts?",
    "mw": r"mw|megawatts?",
    "kw": r"kw|kilowatts?",
    "trillion": r"trillions?|trn|tn",
    "billion": r"billions?|bn",
    "million": r"millions?|mln|mn",
    "thousand": r"thousands?",
    "percent": r"percent|per\s?cent|pct|%",
}
# One-letter abbreviations count only when written against the number ("$1.5B",
# "$20m", "5k"); trillion's "T" only in upper case ("5t" is tonnes).
_QUANTITY_LETTERS = {"b": "billion", "m": "million", "k": "thousand", "t": "trillion"}
_QUANTITY = re.compile(
    r"(?<![\w.,])(?P<number>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?:[\s-]?(?:" + "|".join(f"(?P<{unit}>{spelling})" for unit, spelling in _QUANTITY_UNITS.items())
    + r")|(?P<letter>[bmk]|(?-i:T)))(?![a-z0-9])",
    re.IGNORECASE,
)


def _normalize_quantities(text: str) -> str:
    """``text`` with each number-plus-unit spelling as "<number> <canonical unit>"."""
    def canonical(match: re.Match) -> str:
        number = match["number"].replace(",", "")
        if match["letter"]:
            return f"{number} {_QUANTITY_LETTERS[match['letter'].lower()]}"
        return f"{number} {next(unit for unit in _QUANTITY_UNITS if match[unit])}"

    return _QUANTITY.sub(canonical, text)


def _event_terms_present(terms: Any, story_text: str) -> bool:
    """attention_match.terms_all_present over quantity-normalized terms and text."""
    if isinstance(terms, list):
        terms = [_normalize_quantities(term) if isinstance(term, str) else term for term in terms]
    return attention_match.terms_all_present(
        terms, _normalize_quantities(story_text), CROSS_DAY_EVENT_MIN_TERMS)


def _restates_published_event(story: dict, item: dict, frequency: Any, story_text: str) -> bool:
    """``item``'s title/event wording is mostly in ``story_text``, including rare actors.

    Requires news_publish's minimum shared title/event wording, then
    CROSS_DAY_EVENT_STRONG_COVERAGE of ``item``'s title/event tokens present in
    the story's reported text, with at least CROSS_DAY_EVENT_STRONG_MIN_RARE of
    those tokens rare in the event corpus.
    """
    from news_publish import (EVENT_MIN_SHARED_TOKENS, EVENT_MIN_TOKEN_OVERLAP,
                              _event_tokens, _story_event_tokens)

    story_tokens = _story_event_tokens(story)
    item_tokens = _story_event_tokens(item)
    if not story_tokens or not item_tokens:
        return False
    shared = story_tokens & item_tokens
    if (len(shared) < EVENT_MIN_SHARED_TOKENS
            or len(shared) / min(len(story_tokens), len(item_tokens)) < EVENT_MIN_TOKEN_OVERLAP):
        return False
    covered = item_tokens & _event_tokens(story_text)
    if len(covered) / len(item_tokens) < CROSS_DAY_EVENT_STRONG_COVERAGE:
        return False
    counts, documents = frequency
    rare_limit = max(2, documents // 100)
    return sum(1 for token in covered if counts[token] <= rare_limit) >= CROSS_DAY_EVENT_STRONG_MIN_RARE


def _event_phrases(text: Any, entity_only: bool = False) -> set[tuple[str, str]]:
    """Adjacent word pairs of ``text``, normalized like news_publish._event_tokens.

    A stopword or a word shorter than three letters breaks adjacency. With
    ``entity_only``, a pair needs one word written as a name (capitalized,
    mixed-case or alphanumeric).
    """
    from news_publish import _EVENT_STOPWORDS, _clean_text

    pairs: set[tuple[str, str]] = set()
    previous: tuple[str, bool] | None = None
    for word in re.findall(r"[A-Za-z0-9]+", _clean_text(text)):
        token = word.casefold()
        if len(token) < 3 or token in _EVENT_STOPWORDS:
            previous = None
            continue
        if len(token) > 4 and token.endswith("s"):
            token = token[:-1]
        named = word[0].isupper() or any(char.isdigit() for char in word)
        if previous is not None and (not entity_only or previous[1] or named):
            pairs.add((previous[0], token))
        previous = (token, named)
    return pairs


def _event_phrase_frequency(records: list[dict]) -> Counter:
    """Number of ``records`` whose title or event contains each adjacent word pair."""
    counts: Counter = Counter()
    for record in records:
        counts.update(_event_phrases(record.get("title")) | _event_phrases(record.get("event")))
    return counts


def _launches_same_rare_product(story: dict, item: dict, frequency: Any,
                                phrase_frequency: Counter) -> bool:
    """Both report a launch and both headlines name one corpus-rare product phrase.

    Requires news_publish.EVENT_MIN_SHARED_TOKENS shared title/event words, a launch
    verb (_LAUNCH_VERB) in each record's title or event, and a word pair (see
    _event_phrases, one word written as a name) in both titles that at most
    ~1% of the event corpus uses in its title or event (the rare limit of
    news_publish._same_event).
    """
    from news_publish import EVENT_MIN_SHARED_TOKENS, _story_event_tokens

    if len(_story_event_tokens(story) & _story_event_tokens(item)) < EVENT_MIN_SHARED_TOKENS:
        return False
    for record in (story, item):
        if not _LAUNCH_VERB.search(f"{record.get('title') or ''} {record.get('event') or ''}"):
            return False
    _, documents = frequency
    rare_limit = max(2, documents // 100)
    shared = (_event_phrases(story.get("title"), entity_only=True)
              & _event_phrases(item.get("title"), entity_only=True))
    return any(phrase_frequency[phrase] <= rare_limit for phrase in shared)


def _security_incident_shared_rare(story: dict, item: dict, frequency: Any,
                                   fields: tuple[str, ...]) -> set[str]:
    """Corpus-rare entity tokens of ``fields`` shared by two security-incident records.

    Empty unless both records share news_publish's minimum title/event wording and
    each has an incident word (_SECURITY_INCIDENT) in its title or event. Entity
    tokens are capitalized or alphanumeric words (not themselves incident words),
    with dotted acronyms collapsed (_DOTTED_ACRONYM).
    """
    from news_publish import (EVENT_MIN_SHARED_TOKENS, EVENT_MIN_TOKEN_OVERLAP,
                              _event_tokens, _story_event_tokens)

    story_tokens = _story_event_tokens(story)
    item_tokens = _story_event_tokens(item)
    if not story_tokens or not item_tokens:
        return set()
    shared = story_tokens & item_tokens
    if (len(shared) < EVENT_MIN_SHARED_TOKENS
            or len(shared) / min(len(story_tokens), len(item_tokens)) < EVENT_MIN_TOKEN_OVERLAP):
        return set()
    for record in (story, item):
        if not _SECURITY_INCIDENT.search(f"{record.get('title') or ''} {record.get('event') or ''}"):
            return set()

    def entities(record: dict) -> set[str]:
        names: set[str] = set()
        for field in fields:
            text = _DOTTED_ACRONYM.sub(lambda match: match.group(0).replace(".", ""),
                                       str(record.get(field) or ""))
            names |= {token for token in attention_match.entity_tokens(text)
                      if not _SECURITY_INCIDENT.fullmatch(token)}
        return _event_tokens(" ".join(sorted(names)))

    counts, documents = frequency
    rare_limit = max(2, documents // 100)
    return {token for token in entities(story) & entities(item) if counts[token] <= rare_limit}


def _same_security_incident(story: dict, item: dict, frequency: Any) -> bool:
    """Both describe a security incident and both headlines name one rare entity.

    See _security_incident_shared_rare; the shared rare entity must be in both titles.
    """
    return bool(_security_incident_shared_rare(story, item, frequency, ("title",)))


def _names_same_security_incident(story: dict, item: dict, frequency: Any) -> bool:
    """Both describe a security incident naming the same rare entities in title or event.

    See _security_incident_shared_rare; at least CROSS_DAY_SECURITY_MIN_SHARED_RARE
    shared rare entities across each record's title and event.
    """
    return len(_security_incident_shared_rare(
        story, item, frequency, ("title", "event"))) >= CROSS_DAY_SECURITY_MIN_SHARED_RARE


def refetch_article_date(url: str, title: str) -> str | None:
    """Re-fetch an article to independently extract its publication date.

    Uses a lightweight omp -p call that only extracts the date from the page
    (no summary, no analysis). Returns date string (YYYY-MM-DD) or None on failure.
    """
    system = (
        "You are extracting a publication date from a news article. "
        "Fetch the page, find the visible publication date (article header, "
        "byline, or metadata), and output ONLY the date. Do not summarize. "
        "Be quick.\n\n"
        "Output a JSON object wrapped in ```json fences:\n"
        '{"date_confirmed": "YYYY-MM-DD"}\n\n'
        "If no publication date is visible anywhere on the page, use empty string."
    )
    prompt = (
        f"Fetch this article: {url}\n\n"
        "Extract ONLY the publication date from the page. Output the JSON."
    )
    try:
        raw = runtime._call_omp_p(prompt, model=runtime.MODEL, timeout=600,
                         append_system=system)
        result = runtime._extract_json(raw, f"date-refetch:{title[:40]}")
        dc = (result.get("date_confirmed") or "").strip()
        return dc if dc else None
    except Exception:
        return None

def batch(items: list[Any], size: int = BATCH_SIZE) -> list[list[Any]]:
    """Split items into batches of at most `size`."""
    return [items[i:i + size] for i in range(0, len(items), size)]

@runtime.track_phase_failure("research")
def phase_1_research(topic: dict, run_dir: Path) -> list[dict]:
    """Phase 1: Run broad discovery across the topic's research angles.

    Each research angle gets its own omp call and uses web search. Returns the
    merged findings with their originating angle preserved.
    """
    global _UPSTREAM_OUTAGE, _RESEARCH_FAILURES, _RESEARCH_SUCCESSES
    _RESEARCH_FAILURES = []
    _RESEARCH_SUCCESSES = 0
    _UPSTREAM_OUTAGE = False

    output_path = run_dir / "01-research-raw.json"
    phase_inputs = runtime.phase_inputs(
        "research", topic=topic,
        policy={"angles": topic.get("research_angles", []), "model": runtime._effective_model(runtime.MODEL)},
    )
    state, cached = runtime.begin_or_load_phase(
        run_dir, "research", inputs=phase_inputs, artifact_path=output_path,
        schema_version=1, validator=lambda value: isinstance(value, list),
    )
    if cached is not None:
        return cached

    rubric = editorial_significance_rubric_text(topic)
    angles = list(topic["research_angles"])

    system_prompt = (
        "You are a research assistant for a daily newspaper. Search the web for recent "
        "news events and report source-grounded findings in structured JSON. "
        "Write every finding, title, summary, and reason in English regardless of the "
        "source article's language. Translate non-English headlines into concise, idiomatic English.\n\n"
        "IMPORTANT: Do NOT use read to open articles during discovery. Only use "
        "web_search to find stories by their titles and URLs. The articles will be "
        "read later by a separate process. Your job is discovery, not deep reading.\n\n"
        "PREFER PRIMARY SOURCES: Link directly to the original article on the publisher's "
        "site (e.g. techcrunch.com, theverge.com, arstechnica.com, reuters.com). "
        "Avoid news aggregators, roundup sites, and link-blog posts — find the real "
        "source behind the story.\n\n"
        "HARD PAYWALLS: the article reader cannot open "
        f"{', '.join(sorted(HARD_PAYWALL_DOMAINS))}. When one of them reports a "
        "story, cite another outlet's article on the same event instead; if no "
        "other outlet has it, leave the story out.\n\n"
        "Use web_search with 2-3 different queries to find stories from the last 24 hours. "
        "After searching, output your findings as a JSON array wrapped in ```json fences. "
        "Each finding must have these fields:\n"
        '  {"title": "...", "url": "...", "source_domain": "...", '
        '"date_published": "YYYY-MM-DD or empty if unknown from search snippet", '
        '"summary": "1-sentence summary from search result", '
        '"category": "...", "editorial_significance": "high|medium|low", '
        '"significance_evidence": {"basis": "binding_policy_or_law|'
        'broad_public_consequence|major_conflict_or_disaster|major_financial_scale|'
        'major_product_or_platform_shift|security_or_safety_incident|'
        'widespread_mandatory_migration", "affected_scope": "broad|sector|niche", '
        '"impact": "source-grounded factual sentence"}, '
        '"event": "concise canonical statement of what happened", '
        '"event_terms": ["2-4 distinctive English names or phrases that must all identify '
        'this event"]}\n'
        "Event terms are for deterministic coverage measurement. Generate terms and aliases, "
        "but never estimate popularity, virality, audience interest, or an attention score.\n\n"
        "Never construct URLs — only use URLs that appeared in web_search results. "
        "Target 5-8 findings. Be quick — search, compile, output JSON.\n\n"
        f"{rubric}"
    )

    def _research_one(angle: dict) -> list[dict]:
        global _RESEARCH_SUCCESSES  # += below rebinds; must be global here too
        label = f"research:{angle['id']}"
        print(f"  [run ] {label}")
        t0 = time.time()
        def _attempt() -> list[dict]:
            raw = runtime._call_omp_p(angle["prompt"], model=runtime.MODEL, timeout=runtime.RESEARCH_TIMEOUT,
                             append_system=system_prompt)
            return runtime._extract_json(raw, f"{label} output")

        try:
            findings = _attempt()
            failure_msg = None
        except Exception as e:
            # Per-angle retry: a failed extraction must not silently drop this
            # angle — previously the whole section was lost whenever a sibling
            # angle produced findings (the run-level fallback retry at the
            # digest level only fires when ALL angles yield zero findings).
            # Retry once with the same model.
            print(f"  [retry] {label} — attempt 1 failed: {e}; retrying once")
            check_search_health(f"retry-{angle['id']}")
            try:
                findings = _attempt()
                failure_msg = None
            except Exception as e2:
                findings = []
                failure_msg = str(e2)

        if isinstance(findings, list):
            for finding in findings:
                if isinstance(finding, dict):
                    finding.setdefault("research_angle_id", angle["id"])

        elapsed = time.time() - t0
        if findings:
            print(f"  [done] {label} — {len(findings)} findings in {elapsed:.0f}s")
            _RESEARCH_SUCCESSES += 1
        else:
            if failure_msg is None:
                # HTTP 200 but empty discovery is degraded rather than a
                # trustworthy "nothing happened" result.
                failure_msg = "empty research results (LLM returned no findings)"
            print(f"  [FAIL] {label} — {failure_msg} ({elapsed:.0f}s)")
            check_search_health(f"fail-{angle['id']}")
            _RESEARCH_FAILURES.append(failure_msg)
        return findings

    with ThreadPoolExecutor(max_workers=runtime.MAX_PARALLEL_RESEARCH) as pool:
        per_angle = list(pool.map(_research_one, angles))
    findings = [finding for angle_findings in per_angle for finding in angle_findings]

    # Filter out non-dict artifacts (LLMs sometimes produce stray strings)
    artifacts = [f for f in findings if not isinstance(f, dict)]
    findings = [f for f in findings if isinstance(f, dict)]
    if artifacts:
        print(f"  Filtered {len(artifacts)} non-dict artifact(s): {artifacts}")

    # Detect upstream outage: all angles failed with connectivity errors,
    # OR all HTTP 200 calls returned empty findings (degraded LLM stage).
    if not findings and _RESEARCH_FAILURES and _RESEARCH_SUCCESSES == 0:
        err_msg = " ".join(_RESEARCH_FAILURES).lower()
        if any(kw in err_msg for kw in ["502", "503", "connection refused",
                                         "connection reset", "upstream",
                                         "timeout", "econnrefused",
                                         "empty research results"]):
            _UPSTREAM_OUTAGE = True
            print(f"  *** UPSTREAM OUTAGE: All {len(_RESEARCH_FAILURES)} research angle(s) "
                  f"failed (connectivity errors or empty LLM results)")

    research_outcome = (
        "degraded" if not findings and _UPSTREAM_OUTAGE
        else "empty" if not findings
        else "succeeded"
    )
    research_reason = (
        "all research angles failed with upstream errors"
        if research_outcome == "degraded"
        else "research returned no findings"
        if research_outcome == "empty"
        else None
    )
    runtime.complete_phase_json(
        state,
        "research",
        output_path,
        findings,
        outcome=research_outcome,
        reason=research_reason,
    )
    if not findings:
        runtime.write_phase_status(
            output_path, status="empty",
            reason="research returned no findings",
            inputs=phase_inputs,
        )
    print(f"  Phase 1 done: {len(findings)} total findings")
    return findings

LEADS_SCHEMA_VERSION = 1
# Strongest rows asked about per inventory, and leads one section may add (one judge batch).
LEAD_ROWS_PER_INVENTORY = 12
LEADS_PER_SECTION = 8
# A Hacker News story below this many points is too thin a signal to become a candidate.
LEAD_MIN_HN_POINTS = 100
# Jev Noul thresholds, the Jev docs' starting "yes" and "no": a lead must clearly belong
# in the section and clearly not be among the research findings.
LEAD_MIN_RELEVANCE = 0.7
LEAD_MAX_ALREADY_FOUND = 0.3
LEAD_JEV_BATCH = 8
LEAD_JEV_WORKERS = 6
LEAD_JEV_DEADLINE_SECONDS = 120.0
_HN_OLD_OR_META = re.compile(r"\(\d{4}\)\s*$|^(?:Ask|Tell) HN\b", re.IGNORECASE)
_KAGI_CITATION = re.compile(r"\s*\[[^\[\]]*#\d+\]")

def _inventory_rows(rows: list[dict], inventory: str) -> list[dict]:
    """Strongest rows of one lead inventory: "techmeme", "hn", or "kagi:<category>"."""
    if inventory == "techmeme":
        found = sorted((row for row in rows if row.get("src") == "techmeme"),
                       key=lambda row: row.get("rank") or 999)
    elif inventory == "hn":
        found = sorted(
            (row for row in rows
             if row.get("src") == "hn" and row.get("url")
             and (row.get("points") or 0) >= LEAD_MIN_HN_POINTS
             and not _HN_OLD_OR_META.search(str(row.get("title") or ""))),
            key=lambda row: -(row.get("points") or 0),
        )
    else:
        category = inventory.partition(":")[2]
        found = sorted(
            (row for row in rows if row.get("src") == "kagi" and row.get("category") == category),
            key=lambda row: row.get("rank") or 999,
        )
    return found[:LEAD_ROWS_PER_INVENTORY]

def _lead_strength(row: dict) -> float:
    """A row's prominence on its own inventory's attention scale (about 0 to 1)."""
    source = row["src"]
    measures = {
        "techmeme": {"techmeme_weight": 1.0, "techmeme_more": len(row.get("more") or [])},
        "hn": {"hn_points": row.get("points") or 0, "hn_comments": row.get("comments") or 0},
        "kagi": {"kagi_domains": row.get("unique_domains") or 0},
    }[source]
    return attention.source_magnitudes(measures)[source] / attention.DEFAULT_REFERENCE[source]

def _lead_url(row: dict) -> str:
    """The article a lead links.

    Techmeme's and Hacker News's own link when the reader can open it; else,
    and for a Kagi cluster (which carries only its sources), an established
    outlet's article among the row's sources, else the first usable one.
    """
    own = canonicalize_publisher_url(row.get("url") or "")
    usable = [
        url for url in map(canonicalize_publisher_url, ([own] if own else []) + list(row.get("more") or []))
        if attention_match._is_publisher_article(url, "") and is_event_url(url)
    ]
    if not usable:
        return ""
    if own and usable[0] == own:
        return own
    return next((url for url in usable if established_outlet(url)), usable[0])

def _lead_finding(row: dict, inventory: str, position: int, observed_day: date) -> dict | None:
    """A snapshot row in the shape of a research finding, or None without a usable link."""
    url = _lead_url(row)
    title = " ".join(str(row.get("title") or "").split())
    if not url or not title:
        return None
    summary = _KAGI_CITATION.sub("", str(row.get("text") or "")).strip() or title
    stamp = row.get("t")
    return {
        "title": title,
        "url": url,
        "source_domain": attention_match.registrable_domain(url),
        # A Techmeme or Kagi row was current news when collected, and Phase 5 still
        # checks the page's own date. A Hacker News link can be any age, so it stays
        # date-unverified until the fetch confirms it.
        "date_published": "" if inventory == "hn" else (
            datetime.fromtimestamp(stamp, timezone.utc).date() if stamp else observed_day
        ).isoformat(),
        "summary": summary[:400],
        "category": "",
        "editorial_significance": "medium",
        "event": title,
        "event_terms": [],
        "research_angle_id": f"lead:{inventory}",
        "lead": {"inventory": inventory, "position": position + 1,
                 "strength": round(_lead_strength(row), 3)},
    }

def _screen_leads(client: Any, topic: dict, leads: list[dict], have: list[str]) -> dict[int, tuple[float, float]]:
    """Jev's (belongs in the section, already among research findings) per lead index.

    A failed batch leaves its leads unanswered: unknown, so they add nothing.
    """
    def ask(start: int) -> list[tuple[int, float, float]]:
        chunk = leads[start:start + LEAD_JEV_BATCH]
        state = {
            "section": {"name": topic["web_title"], "covers": topic["beat"]},
            "have": have,
            "items": [
                {"headline": lead["title"],
                 "summary": "" if lead["summary"] == lead["title"] else lead["summary"][:300]}
                for lead in chunk
            ],
        }
        questions: dict[str, dict[str, Any]] = {}
        for i in range(len(chunk)):
            questions[f"fits_{i}"] = {
                "type": "noul",
                "instructions": f"Is `items[{i}]` a news story that belongs in the newspaper section "
                                "described by `section`?",
                "criteria": {
                    "true": "It reports a new development on a subject `section.covers` names.",
                    "false": "Its subject is outside `section.covers`, or it is not news: an essay, "
                             "tutorial, discussion thread, job post, or old article.",
                },
            }
            if have:
                questions[f"have_{i}"] = {
                    "type": "noul",
                    "instructions": f"Does any headline in `have` report the same news event as `items[{i}]`?",
                    "criteria": {
                        "true": "A headline in `have` is about the same specific event or announcement.",
                        "false": "No headline in `have` reports that event; sharing a company, person, "
                                 "or topic is not enough.",
                    },
                }
        try:
            answers = client.ask("news.leads", state, questions)
        except jev_api.JevUnavailable:
            return []
        return [
            (start + i, float(answers[f"fits_{i}"]["noul"]),
             float(answers[f"have_{i}"]["noul"]) if have else 0.0)
            for i in range(len(chunk))
        ]

    with ThreadPoolExecutor(LEAD_JEV_WORKERS) as pool:
        batches = list(pool.map(ask, range(0, len(leads), LEAD_JEV_BATCH)))
    return {index: (fits, found) for answered in batches for index, fits, found in answered}

@runtime.track_phase_failure("leads")
def phase_1b_leads(topic: dict, findings: list[dict], run_dir: Path) -> list[dict]:
    """Phase 1b: candidates from the day's most prominent stories on curated inventories.

    Research alone used to decide what an edition could contain, so a story its
    searches missed could not run however widely it was covered (2026-11-13:
    the Microsoft 365 outage, third on Techmeme, ran nowhere). The strongest
    Techmeme, Hacker News and Kagi News rows of the attention snapshot become
    candidates when Jev judges that they clearly belong in the section and
    clearly are not among the research findings; the strongest
    LEADS_PER_SECTION are returned. A lead then passes the same judge, fetch,
    date check and editor as a research finding. Offline, without a Jev key,
    or after a failed Jev batch, the affected rows add nothing.
    """
    output_path = run_dir / "01b-leads.json"
    issue_date = runtime.issue_date_for_run(run_dir)
    offline = os.environ.get("DAILY_NEWS_OFFLINE") == "1"
    snapshot = _attention_snapshot(issue_date, offline)
    phase_inputs = runtime.phase_inputs(
        "leads", topic=topic,
        upstream={
            "findings": runtime.canonical_fingerprint(findings),
            "snapshot": snapshot["id"],
        },
        policy={
            "leads_schema": LEADS_SCHEMA_VERSION,
            "inventories": list(topic["lead_inventories"]),
            "beat": topic["beat"],
            "rows_per_inventory": LEAD_ROWS_PER_INVENTORY,
            "leads_per_section": LEADS_PER_SECTION,
            "min_hn_points": LEAD_MIN_HN_POINTS,
            "min_relevance": LEAD_MIN_RELEVANCE,
            "max_already_found": LEAD_MAX_ALREADY_FOUND,
            "jev_model": jev_api.MODEL,
        },
    )
    state, cached = runtime.begin_or_load_phase(
        run_dir, "leads", inputs=phase_inputs, artifact_path=output_path,
        schema_version=LEADS_SCHEMA_VERSION, validator=lambda value: isinstance(value, dict),
    )
    if cached is not None:
        return cached.get("leads", [])

    started = time.time()
    curated = [row for row in snapshot["rows"] if row.get("src") in ("techmeme", "hn", "kagi")]
    observed_day = datetime.fromisoformat(snapshot["window_end"]).date()
    seen_keys = {coverage_key(f.get("url", "")) for f in findings if isinstance(f, dict)}
    headline_groups: list[dict[str, Any]] = []
    candidates: list[dict] = []
    for inventory in topic["lead_inventories"]:
        for position, row in enumerate(_inventory_rows(curated, inventory)):
            lead = _lead_finding(row, inventory, position, observed_day)
            if lead is None or coverage_key(lead["url"]) in seen_keys:
                continue
            # One story often sits on several inventories under near-identical headlines.
            tokens = set(attention_match.toks(lead["title"]))
            if tokens and attention_match._near_duplicate(tokens, headline_groups) is not None:
                continue
            headline_groups.append({"tokens": tokens})
            seen_keys.add(coverage_key(lead["url"]))
            candidates.append(lead)

    client = None
    if candidates and not offline:
        client = jev_api.load_client(deadline=time.monotonic() + LEAD_JEV_DEADLINE_SECONDS)
    have = [str(f.get("title") or "") for f in findings if isinstance(f, dict) and f.get("title")]
    answers = _screen_leads(client, topic, candidates, have) if client is not None else {}
    screened: list[dict] = []
    chosen: list[dict] = []
    for index, lead in enumerate(candidates):
        fits, found = answers.get(index, (None, None))
        screened.append({
            "title": lead["title"], "url": lead["url"], **lead["lead"],
            "relevance": fits, "already_found": found,
        })
        if fits is not None and fits >= LEAD_MIN_RELEVANCE and found <= LEAD_MAX_ALREADY_FOUND:
            lead["lead"].update(relevance=round(fits, 2), already_found=round(found, 2))
            chosen.append(lead)
    chosen.sort(key=lambda lead: lead["lead"]["strength"], reverse=True)
    leads = chosen[:LEADS_PER_SECTION]

    unanswered = len(candidates) - len(answers)
    if client is None:
        jev = {"status": "offline" if offline else "unconfigured" if candidates else "not_needed"}
    else:
        jev = {**client.usage(), "status": "degraded" if unanswered else "ok"}
    output = {
        "schema_version": LEADS_SCHEMA_VERSION,
        "snapshot": snapshot["id"],
        "considered": len(candidates),
        "unanswered": unanswered if client is not None else len(candidates),
        "jev": jev,
        "screened": screened,
        "leads": leads,
    }
    degraded = bool(candidates) and (client is None or unanswered > 0)
    runtime.complete_phase_json(
        state, "leads", output_path, output,
        outcome="degraded" if degraded else "succeeded" if leads else "empty",
        reason=(
            f"Jev left {output['unanswered']} of {len(candidates)} lead candidate(s) unanswered"
            if degraded else None if leads else "no lead cleared the section and novelty checks"
        ),
    )
    print(f"  [done] leads — {len(leads)} added from {len(candidates)} candidate row(s); "
          f"Jev {jev['status']} ({time.time() - started:.0f}s)")
    return leads

@runtime.track_phase_failure("judge-research")
def phase_2_judge_research(topic: dict, findings: list[dict], run_dir: Path) -> list[dict]:
    """Phase 2: Python date pre-tagging + batched LLM judge.

    1. Python parses date_published; findings published before the fresh
       window (FRESH_DAYS_BACK days before the issue date) are dropped as
       stale without touching the LLM. Findings without a full
       date (empty, month-only "2026-10", unparseable) go on to the judge
       marked ``date_unverified``; Phase 5 keeps them only when the fetched
       page confirms a publication date in the freshness window. The artifact's
       ``pre_filter`` counts and ``pre_filter_dropped`` list record every drop.
    2. Findings are split into batches of BATCH_SIZE.
    3. Each batch gets one LLM call with topic rules and editorial-significance rubric.
    4. Python resolves each approval to its source finding (keeping only the
       judge's editorial_significance), records unresolvable approvals, and
       enforces cross-batch dedup.

    Before any judging, the shared recent-coverage ledger removes findings any
    section covered in the previous CROSS_DAY_DEDUP_DAYS days (canonical story
    and referenced URLs).

    Returns the fresh findings.
    """
    output_path = run_dir / "02-research-judged.json"
    today = runtime.issue_date_for_run(run_dir)
    # run_dir is <digests root>/<category>/<run>; the ledger spans every category.
    recent_coverage = load_recent_coverage_ledger(
        run_dir.parent.parent, today, CROSS_DAY_DEDUP_DAYS
    )
    # Re-dated republications (/2026/10/16/<slug> -> /2026/10/17/<slug>) are
    # the same covered article (10-17/18 AI & Tech TechCrunch Replit story).
    recent_dateless = dateless_coverage_index(recent_coverage)
    phase_inputs = runtime.phase_inputs(
        "judge-research", topic=topic,
        upstream={
            "findings": runtime.canonical_fingerprint(findings),
            "covered_urls": sorted(recent_coverage),
        },
        policy={
            "issue_date": today.isoformat(),
            "fresh_days_back": FRESH_DAYS_BACK,
            "judgment_rules": topic.get("judgment_rules", ""),
            "model": runtime._effective_model(runtime.MODEL),
        },
    )
    state, cached = runtime.begin_or_load_phase(
        run_dir, "judge-research", inputs=phase_inputs, artifact_path=output_path,
        schema_version=2, validator=lambda value: isinstance(value, dict),
    )
    if cached is not None:
        return cached.get("fresh", [])

    print(f"  [run ] judge_research — {len(findings)} findings to evaluate")
    t0 = time.time()

    # ── Step 1: Python date pre-tagging ──
    for finding in findings:
        normalize_editorial_significance(finding)
        if finding.get("url"):
            finding["url"] = canonicalize_publisher_url(finding["url"])

    pre_tagged: list[dict] = []
    pre_filter = {
        "too_old": 0,
        "undated_forwarded": 0,
        "partial_date_forwarded": 0,
        "already_covered_previous_day": 0,
    }
    pre_filter_dropped: list[dict] = []
    ledger_rejected: list[dict] = []

    for f in findings:
        if recent_coverage_match(f.get("url", ""), recent_coverage, recent_dateless):
            ledger_rejected.append({"finding": f, "reason": "already_covered_previous_day"})
            pre_filter["already_covered_previous_day"] += 1
            continue
        published = str(f.get("date_published") or "").strip()
        # A month-only date names no day, so it never proves staleness either.
        pub_date = None if _MONTH_ONLY_DATE.match(published) else parse_date(published)
        if pub_date is None:
            # 10-18 gaming: 11 of 18 raw findings (VALORANT Champions final,
            # the official Steam Next Fest page) carried empty or month-only
            # dates and were silently dropped, leaving the section empty.
            f["date_tag"] = "unverified"
            f["date_unverified"] = True
            pre_filter["partial_date_forwarded" if published else "undated_forwarded"] += 1
            pre_tagged.append(f)
        elif date_freshness(pub_date.date(), today) != "stale":
            f["date_tag"] = "fresh"
            pre_tagged.append(f)
        else:
            pre_filter["too_old"] += 1
            pre_filter_dropped.append({
                "title": f.get("title", ""), "url": f.get("url", ""),
                "date_published": published, "reason": "too_old",
            })

    unverified = pre_filter["undated_forwarded"] + pre_filter["partial_date_forwarded"]
    print(f"  Date pre-tag: {len(pre_tagged) - unverified} fresh, {unverified} date-unverified "
          f"(forwarded for fetch confirmation), {pre_filter['too_old']} too_old, "
          f"{len(ledger_rejected)} covered by a section in the previous "
          f"{CROSS_DAY_DEDUP_DAYS} days (dropped)")

    if not pre_tagged:
        print(f"  [done] judge_research — all findings too old or already covered")
        output = {"fresh": [], "rejected": ledger_rejected,
                  "pre_filter": pre_filter, "pre_filter_dropped": pre_filter_dropped,
                  "status": "empty", "reason": "no date-valid research findings"}
        runtime.complete_phase_json(
            state,
            "judge-research",
            output_path,
            output,
            outcome="empty",
            reason=output["reason"],
        )
        runtime.write_phase_status(output_path, status="empty", reason=output["reason"], inputs=phase_inputs)
        return []

    # ── Step 2: Batch LLM calls ──
    # Each finding carries a run-local id through the judge so Step 3 restores
    # metadata from the finding itself, never from another finding that shares
    # its URL (digest-quality audit 2026-09-29: two ai-hardware 09-28 findings
    # shared a TechPowerUp archive URL and one's event metadata shipped on the
    # other when the restore was keyed by URL alone).
    for index, finding in enumerate(pre_tagged):
        finding["finding_id"] = f"f{index}"
    rubric = editorial_significance_rubric_text(topic)
    batches = batch(pre_tagged, BATCH_SIZE)
    print(f"  Batched into {len(batches)} LLM call(s) ({BATCH_SIZE}/batch)")

    all_approved: list[dict] = []
    all_rejected: list[dict] = []

    system = (
        "You are a strict newspaper editor filtering research findings against quality "
        "rules. Be harsh — a false positive is worse than a false negative.\n\n"
        "You will receive a JSON array of research findings and a set of rules. "
        "For each finding, evaluate every rule. Preserve source fields, especially "
        "`finding_id`, `research_angle_id`, `date_tag`, `event`, `event_terms`, "
        "URL, and publication date. You may adjust `editorial_significance` based only "
        "on consequence. Every `high` finding must include structured "
        "`significance_evidence` with an allowed basis, broad/sector affected scope, and "
        "a factual impact sentence grounded in the supplied title/summary. Routine "
        "deprecations, patches, renames, or migration notices are not high without "
        "documented widespread disruption or affected scale. Never estimate popularity "
        "or attention. A finding with `date_unverified: true` has no full publication "
        "date yet; a later article fetch confirms it, so never reject it for its date. "
        "A finding with a `lead` field came from a measured news inventory, not from "
        "research, and is judged by the same rules. For each lead you approve, set "
        "`category` to one of the section categories, `event` to a concise statement of "
        "what happened, and `event_terms` to 2-4 distinctive names or phrases that "
        "identify the event. A lead's summary may only restate its headline, because "
        "its article is fetched and checked later: never reject a lead for a thin "
        "summary.\n\n"
        "Output a JSON object with two arrays wrapped in ```json fences:\n"
        '  {\n'
        '    "approved": [<findings that pass all quality checks>],\n'
        '    "rejected": [{"finding": ..., "reason": "..."}, ...]\n'
        '  }\n'
    )

    for batch_idx, batch_items in enumerate(batches):
        batch_json = json.dumps(batch_items, indent=2)
        user = (
            f"## Rules\n\n{topic['judgment_rules']}\n\n"
            f"## Editorial Significance Rubric\n\n{rubric}\n\n"
            f"## Section categories\n\n{', '.join(topic.get('categories', []))}\n\n"
            f"## Findings to evaluate (batch {batch_idx + 1}/{len(batches)})\n\n"
            f"{batch_json}\n\n"
            "Evaluate each finding against every rule. Output the approved and "
            "rejected arrays in ```json fences. Include a clear reason for each rejection."
        )

        try:
            raw = runtime._call_llm_proxy(system, user, model=runtime.MODEL)
            result = runtime._extract_json(raw, f"judge_research batch {batch_idx + 1}")
            batch_approved = result.get("approved", [])
            batch_rejected = result.get("rejected", [])
            # Approvals may come back as bare finding_id strings; Step 3
            # resolves every shape to a source finding.
            batch_rejected = [r if isinstance(r, dict) else {"finding": {"title": str(r)}, "reason": "unknown"} for r in batch_rejected]
            all_approved.extend(batch_approved)
            all_rejected.extend(batch_rejected)
            print(f"  Batch {batch_idx + 1}: {len(batch_approved)} approved, {len(batch_rejected)} rejected")
        except Exception as e:
            print(f"  [FAIL] judge_research batch {batch_idx + 1} — {e}, treating all as approved")
            all_approved.extend(batch_items)

    # ── Step 3: Resolve approvals to source findings, then deterministic dedup ──
    # Every approval becomes a deep copy of exactly one source finding; the
    # judge's only kept change is editorial_significance. Resolution: a bare
    # string equal to a finding_id; a dict's known finding_id, unless its URL is
    # another source finding's URL (ambiguous); else a URL exactly one source
    # finding carries. A finding without a valid id on a URL several source
    # findings share cannot be told apart, so it is rejected rather than given
    # another finding's event or terms. Nothing approved disappears without a
    # recorded reason (agentic-platform 2026-10-05: three approvals with
    # judge-altered URLs and no date_tag vanished between the judge and `fresh`).
    seen_urls: set[str] = set()
    fresh: list[dict] = []
    dedup_rejected: list[dict] = []
    unresolved: list[dict] = []
    original_by_id = {f["finding_id"]: f for f in pre_tagged}
    originals_by_url: dict[str, list[dict]] = {}
    for f in pre_tagged:
        if normalize_url(f.get("url", "")):
            originals_by_url.setdefault(normalize_url(f.get("url", "")), []).append(f)

    for item in all_approved:
        judged = item if isinstance(item, dict) else {}
        source = None
        if isinstance(item, str):
            source = original_by_id.get(item.strip())
        elif judged:
            judged_url = normalize_url(str(judged.get("url") or ""))
            same_url = originals_by_url.get(judged_url, [])
            finding_id = judged.get("finding_id")
            source = original_by_id.get(finding_id) if isinstance(finding_id, str) else None
            if source is not None:
                if same_url and judged_url != normalize_url(source.get("url", "")):
                    unresolved.append({"finding": item, "reason": "ambiguous_judge_output"})
                    continue
            elif len(same_url) == 1:
                source = same_url[0]
            elif len(same_url) > 1:
                dedup_rejected.append({"finding": item, "reason": "unidentified_shared_url"})
                continue
        if source is None:
            unresolved.append({"finding": item, "reason": "unmatched_judge_output"})
            continue
        f = deepcopy(source)
        significance = judged.get("editorial_significance") or judged.get("importance")
        source_was_high = f["editorial_significance"] == "high"
        if significance:
            f["editorial_significance"] = significance
            normalize_editorial_significance(f)
        judged_evidence = judged.get("significance_evidence")
        if (
            f["editorial_significance"] == "high" and isinstance(judged_evidence, dict)
            and not (source_was_high and isinstance(f.get("significance_evidence"), dict))
        ):
            # The judge raised the label (or the finding is a lead with no evidence of
            # its own), so the evidence that justifies it is the judge's.
            f["significance_evidence"] = judged_evidence
        if f.get("lead"):
            category = " ".join(str(judged.get("category") or "").split())
            if category in topic.get("categories", []):
                f["category"] = category
            event = " ".join(str(judged.get("event") or "").split())
            if event:
                f["event"] = event[:300]
            terms = judged.get("event_terms")
            if isinstance(terms, list):
                f["event_terms"] = [
                    " ".join(term.split()) for term in terms if isinstance(term, str) and term.strip()
                ][:4]
        url = normalize_url(f.get("url", ""))
        if url and url in seen_urls:
            dedup_rejected.append({"finding": f, "reason": "crossbatch_duplicate"})
        elif recent_coverage_match(f.get("url", ""), recent_coverage, recent_dateless):
            dedup_rejected.append({"finding": f, "reason": "already_covered_previous_day"})
        else:
            if url:
                seen_urls.add(url)
            fresh.append(f)

    for f in pre_tagged + all_approved + fresh + [
        r.get("finding") for r in all_rejected + dedup_rejected + unresolved
        if isinstance(r, dict)
    ]:
        if isinstance(f, dict):
            f.pop("finding_id", None)

    if unresolved:
        print(f"  [WARN] judge_research — {len(unresolved)} approved item(s) could not be "
              "matched to a source finding")
    dedup_rejected = ledger_rejected + dedup_rejected
    if dedup_rejected:
        n_cross_day = sum(1 for r in dedup_rejected
                          if r.get("reason") == "already_covered_previous_day")
        nbatch = len(dedup_rejected) - n_cross_day
        if nbatch:
            print(f"  Cross-batch dedup: removed {nbatch} duplicates")
        if n_cross_day:
            print(f"  Recent-coverage dedup: removed {n_cross_day} stories any section "
                  "covered on previous days")
    dedup_rejected += unresolved

    elapsed = time.time() - t0
    print(f"  [done] judge_research — {len(fresh)} fresh, "
          f"{len(all_rejected) + len(dedup_rejected)} rejected ({elapsed:.0f}s)")
    for r in all_rejected[:5]:
        finding = r.get("finding", {}) if isinstance(r, dict) else {}
        reason = r.get("reason", "unspecified") if isinstance(r, dict) else "unknown"
        title = finding.get('title', '?') if isinstance(finding, dict) else str(finding)[:60]
        print(f"    ✗ {title[:60]}: {reason}")
    if len(all_rejected) > 5:
        print(f"    ... and {len(all_rejected) - 5} more rejected")

    output = {"fresh": fresh, "rejected": all_rejected + dedup_rejected,
              "pre_filter": pre_filter, "pre_filter_dropped": pre_filter_dropped,
              "status": "ok" if fresh else "empty",
              "reason": "" if fresh else "no findings passed research judgment"}
    runtime.complete_phase_json(
        state,
        "judge-research",
        output_path,
        output,
        outcome="succeeded" if fresh else "empty",
        reason=None if fresh else output["reason"],
    )
    if not fresh:
        runtime.write_phase_status(output_path, status="empty", reason=output["reason"], inputs=phase_inputs)
    return fresh

def _attention_snapshot(issue_date, offline: bool) -> dict:
    """The edition's shared inventory snapshot; offline runs and store failures stay explicit."""
    names = attention_sources.SOURCES
    if offline:
        reason = {"status": "skipped", "reason": "DAILY_NEWS_OFFLINE=1", "rows": 0}
        now = datetime.now(timezone.utc).isoformat()
        return {"id": "offline", "window_start": now, "window_end": now, "built_at": now,
                "elapsed_seconds": 0.0, "sources": {name: dict(reason) for name in names}, "rows": []}
    try:
        return attention_sources.load_or_build_snapshot(runtime.ATTENTION_SNAPSHOT_DIR, issue_date)
    except Exception as error:  # noqa: BLE001 - attention is optional; the phase continues
        now = datetime.now(timezone.utc).isoformat()
        failure = {"status": "unavailable", "rows": 0, "error": " ".join(str(error).split())[:240]}
        return {"id": "unavailable", "window_start": now, "window_end": now, "built_at": now,
                "elapsed_seconds": 0.0, "sources": {name: dict(failure) for name in names}, "rows": []}


@runtime.track_phase_failure("attention")
def phase_2b_attention(topic: dict, fresh: list[dict], run_dir: Path) -> list[dict]:
    """Measure observed attention and Jev importance without asking an LLM for popularity."""
    output_path = run_dir / "02b-attention.json"
    issue_date = runtime.issue_date_for_run(run_dir)
    section = topic["web_slug"]
    started = time.time()
    deadline = time.monotonic() + attention.ATTENTION_STAGE_BUDGET_SECONDS
    offline = os.environ.get("DAILY_NEWS_OFFLINE") == "1"
    snapshot = _attention_snapshot(issue_date, offline)
    phase_inputs = runtime.phase_inputs(
        "attention", topic=topic,
        upstream={
            "fresh": runtime.canonical_fingerprint(fresh),
            "snapshot": snapshot["id"],
        },
        policy={
            "attention_schema": ATTENTION_SCHEMA_VERSION,
            "attention_budget_seconds": attention.ATTENTION_STAGE_BUDGET_SECONDS,
            "jev_model": jev_api.MODEL,
            "snapshot_schema": attention_sources.SNAPSHOT_SCHEMA_VERSION,
        },
    )
    state, cached = runtime.begin_or_load_phase(
        run_dir, "attention", inputs=phase_inputs, artifact_path=output_path,
        schema_version=ATTENTION_SCHEMA_VERSION, validator=lambda value: isinstance(value, dict),
    )
    if cached is not None:
        return cached.get("fresh", [])

    print(
        f"  [run ] attention — {len(fresh)} fresh event(s); snapshot {snapshot['id']} "
        f"({'reused' if snapshot.get('reused') else 'collected'}, {len(snapshot['rows'])} rows)"
    )
    client = None if offline else jev_api.load_client(deadline=deadline)
    window_end = datetime.fromisoformat(snapshot["window_end"])
    # Only fully collected sources are scored; a failed or partial one is left out of every
    # story's blend, never read as zero attention for the stories it happened to miss.
    measured_sources = frozenset(
        name for name in attention.section_sources(section)
        if (snapshot["sources"].get(name) or {}).get("status") == "ok"
    )
    excluded_sources = {
        name: (snapshot["sources"].get(name) or {}).get("status", "unavailable")
        for name in attention.section_sources(section) if name not in measured_sources
    }
    section_reason = "offline" if offline else "jev_unavailable" if client is None else None
    evidence: list[dict] = [{"unavailable_reason": section_reason} for _ in fresh]
    adjudication_error = ""
    unadjudicated = 0
    if section_reason is None and fresh:
        index = attention_match.Index(snapshot["rows"])
        documents = [attention_match.retrieve(item, index) for item in fresh]
        adjudicator = attention_match.Adjudicator(client)
        failed = adjudicator.adjudicate(list(zip(fresh, documents)))
        adjudication_error, unadjudicated = adjudicator.error, len(failed)
        sample_fraction = (snapshot["sources"].get("jetstream") or {}).get("sample_fraction")
        evidence = [
            {"unavailable_reason": "adjudication_failed"} if position in failed
            else attention_match.measure(
                item, item_documents, index,
                window_end_s=int(window_end.timestamp()), sample_fraction=sample_fraction,
            )
            for position, (item, item_documents) in enumerate(zip(fresh, documents))
        ]
    references = attention.reference_scales(
        attention.load_reference_history(runtime.ATTENTION_ARCHIVE_DIR, section, issue_date)
    )
    importance, importance_failures = attention.assess_importance(
        fresh, client, section_label=topic["web_title"],
    )
    scored_fresh, observations = attention.score_attention(
        fresh, section=section, evidence=evidence, importance=importance,
        measured_sources=measured_sources, references=references, window_end=window_end,
    )

    if client is None:
        jev = {"status": "unconfigured" if not offline else "offline"}
    else:
        jev = {
            **client.usage(),
            "status": "degraded" if unadjudicated or importance_failures else "ok",
            "error": adjudication_error,
            "unadjudicated_stories": unadjudicated,
            "importance_failures": importance_failures,
        }
    statuses = [row["attention"]["status"] for row in observations]
    attention_artifact = {
        "schema_version": ATTENTION_SCHEMA_VERSION,
        "provider": attention.PROVIDER,
        "section": section,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "snapshot": {
            **{key: snapshot.get(key) for key in (
                "id", "window_start", "window_end", "built_at", "elapsed_seconds", "sources",
            )},
            "reused": bool(snapshot.get("reused")),
        },
        "budget_seconds": attention.ATTENTION_STAGE_BUDGET_SECONDS,
        "budget_scope": attention.ATTENTION_BUDGET_SCOPE,
        "elapsed_seconds": round(time.time() - started, 3),
        "references": references,
        "jev": jev,
        "excluded_sources": excluded_sources,
        "available": sum(status in {"ok", "no_matches"} for status in statuses),
        "unavailable": sum(status == "unavailable" for status in statuses),
        "matched": sum(status == "ok" for status in statuses),
        "observations": observations,
    }
    output = {
        **attention_artifact,
        "fresh": scored_fresh,
    }
    attention_unavailable = int(output.get("unavailable") or 0)
    attention_outcome = (
        "empty" if not fresh
        else "degraded" if attention_unavailable or jev.get("status") == "degraded"
        else "succeeded"
    )
    attention_reason = (
        "no candidates for attention"
        if attention_outcome == "empty"
        else f"{attention_unavailable} attention observation(s) unavailable; Jev {jev.get('status')}"
        if attention_outcome == "degraded"
        else None
    )
    runtime.complete_phase_json(
        state,
        "attention",
        output_path,
        output,
        outcome=attention_outcome,
        reason=attention_reason,
    )
    if not fresh:
        runtime.write_phase_status(output_path, status="empty", reason="no candidates for attention", inputs=phase_inputs)

    archive_path = runtime.ATTENTION_ARCHIVE_DIR / issue_date.isoformat() / f"{section}.json"
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    runtime.atomic_write_json(archive_path, attention_artifact)
    runtime.check_attention_health(attention_artifact, label=f"attention-{section}")
    print(
        f"  [done] attention — {attention_artifact['matched']} matched, "
        f"{attention_artifact['available'] - attention_artifact['matched']} measured zero, "
        f"{attention_artifact['unavailable']} unavailable"
        f"{f'; left out {sorted(excluded_sources)}' if excluded_sources else ''}; Jev {jev.get('status')} "
        f"({time.time() - started:.0f}s)"
    )
    return scored_fresh

# A research finding is the same story as a paywalled candidate when they share
# a normalized event term and their title+event wording overlaps this much.
# Calibrated on September 2026 01-research-raw.json pairs: at or above it every
# pair sharing a term described one event; below it pairs diverged.
PAYWALL_ALTERNATE_MIN_OVERLAP = 0.3

# Another outlet's version of a queued story Phase 4 may fetch when the
# primary URL fails (2026-10-01: AP and Axios 403'd on the day's top story
# while Guardian/SiliconANGLE versions were fetchable).
FETCH_ALTERNATE_LIMIT = 2

def _story_terms(finding: dict) -> set[str]:
    return {
        " ".join(attention_match.toks(term))
        for term in finding.get("event_terms") or []
        if attention_match.toks(term)
    }

def _story_tokens(finding: dict) -> set[str]:
    return set(attention_match.toks(
        f"{finding.get('title', '')} {finding.get('event') or ''}"
    ))

def _same_story_overlap(candidate: dict, other: dict) -> float:
    """Title+event token Jaccard when two findings share an event term, else 0."""
    if not _story_terms(candidate) & _story_terms(other):
        return 0.0
    left, right = _story_tokens(candidate), _story_tokens(other)
    union = left | right
    return len(left & right) / len(union) if union else 0.0

def _fetchable_alternate_url(url: str) -> str:
    """Canonical URL when it may replace a paywalled one, else empty."""
    url = canonicalize_publisher_url(url or "")
    if not url or hard_paywall_domain(url) or is_asset_cdn_url(url) or is_listing_url(url):
        return ""
    return url

def _research_alternates(research_findings: list[dict]) -> list[dict]:
    """Research findings whose canonical URL may stand in for another outlet's."""
    alternates = []
    for finding in research_findings:
        url = _fetchable_alternate_url(finding.get("url", "")) if isinstance(finding, dict) else ""
        if url:
            alternates.append({**finding, "url": url})
    return alternates

def _alternate_candidates(
    item: dict, research_alternates: list[dict], blocked_keys: set[str], repeats: Any,
) -> list[dict]:
    """Ordered other-outlet versions of ``item``'s story.

    Research findings for the same story come first (best overlap first, ties
    keep research order), then the item's Phase 2b ``same_event_urls`` in
    order. Every entry is fetchable, on another registrable domain than the
    item, outside ``blocked_keys`` and unique by coverage key. ``repeats``
    (alternate view -> rejection dict or None) drops an alternate whose
    headline repeats a story published on a previous day.
    """
    own_domain = attention_match.registrable_domain(item.get("url", ""))
    seen: set[str] = set()

    def usable(url: str) -> bool:
        if not url:
            return False
        key = coverage_key(url)
        if key in blocked_keys or key in seen:
            return False
        if own_domain and attention_match.registrable_domain(url) == own_domain:
            return False
        seen.add(key)
        return True

    scored = [(_same_story_overlap(item, alternate), alternate) for alternate in research_alternates]
    scored = sorted(
        (pair for pair in scored if pair[0] >= PAYWALL_ALTERNATE_MIN_OVERLAP),
        key=lambda pair: pair[0], reverse=True,
    )
    candidates: list[dict] = []
    for overlap, alternate in scored:
        url = alternate["url"]
        if not usable(url):
            continue
        entry = {
            "url": url,
            "title": alternate.get("title") or item.get("title", ""),
            "source_domain": alternate.get("source_domain") or attention_match.registrable_domain(url),
            "origin": "research",
            "overlap": round(overlap, 3),
        }
        for field in ("date_published", "summary"):
            if alternate.get(field):
                entry[field] = alternate[field]
        if repeats({**item, **entry}) is None:
            candidates.append(entry)
    same_event = ((item.get("attention") or {}).get("evidence") or {}).get("same_event_urls") or []
    for entry in same_event:
        url = _fetchable_alternate_url(entry.get("url", "")) if isinstance(entry, dict) else ""
        if not usable(url):
            continue
        alternate = {
            "url": url,
            "title": entry.get("title") or item.get("title", ""),
            "source_domain": entry.get("domain") or attention_match.registrable_domain(url),
            "origin": f"attention:{entry.get('source', '')}",
            "overlap": None,
        }
        if repeats({**item, **alternate}) is None:
            candidates.append(alternate)
    return candidates

def _with_alternate(item: dict, best: dict, marker: str) -> dict:
    """``item`` re-pointed at another outlet's article on its story; ``marker`` keeps the old URL."""
    replacement = {key: best[key] for key in ("url", "title", "source_domain")}
    if best["origin"] == "research":
        replacement["date_published"] = best.get("date_published") or item.get("date_published", "")
        replacement["summary"] = best.get("summary") or item.get("summary", "")
    return {**item, **replacement, marker: item.get("url", "")}

def resolve_hard_paywalls(
    candidates: list[dict],
    research_findings: list[dict],
    blocked_keys: set[str],
    repeats: Any,
) -> tuple[list[dict], list[dict], list[dict]]:
    """Keep hard-paywalled candidates away from Phase 4.

    Each candidate on HARD_PAYWALL_DOMAINS takes, in order: the research
    finding that best matches its story, else the first of its Phase 2b
    ``same_event_urls`` (publisher articles Jev judged to report the same
    event). Without either, the candidate is dropped. An alternate URL is
    fetchable, substitutes at most once, never duplicates a URL already ranked
    on its own, never has a blocked coverage key, and never repeats a story
    published on a previous day (``repeats``).
    Returns (kept, substituted, dropped); the last two are audit records.
    """
    taken = {coverage_key(item.get("url", "")) for item in candidates} | set(blocked_keys)
    alternates = _research_alternates(research_findings)

    kept: list[dict] = []
    substituted: list[dict] = []
    dropped: list[dict] = []
    for item in candidates:
        domain = hard_paywall_domain(item.get("url", ""))
        if domain is None:
            kept.append(item)
            continue
        options = _alternate_candidates(item, alternates, taken, repeats)
        if not options:
            dropped.append({
                **item,
                "rejection_reason": (
                    f"hard-paywalled source ({domain}); no fetchable research "
                    "finding or same-event attention URL for the story"
                ),
            })
            continue
        best = options[0]
        replacement = _with_alternate(item, best, "paywall_substituted_from")
        taken.add(coverage_key(replacement["url"]))
        kept.append(replacement)
        substituted.append({
            "paywall_domain": domain,
            "original_url": item.get("url", ""),
            "original_title": item.get("title", ""),
            "alternate_url": replacement["url"],
            "alternate_title": replacement["title"],
            "alternate_origin": best["origin"],
            "overlap": best["overlap"],
        })
    return kept, substituted, dropped

# Outlets whose own article is preferred when several report one story: the attention
# press panel's publishers, minus those the Phase 4 reader cannot open.
ESTABLISHED_OUTLETS = (
    frozenset(attention_sources.PANEL_SITEMAPS) | frozenset(attention_sources.PANEL_FEEDS)
) - HARD_PAYWALL_DOMAINS
# Jev's probability that a candidate's publisher is the original source of its news
# (attention.IMPORTANCE_QUESTIONS["original_source"]). At or below this it is clearly a
# third party's report (the Jev docs' starting "no"), which another outlet may replace.
# 2026-11-13 probe of 129 published stories: company newsrooms, official blogs and
# vendor research scored 0.80 or more, news outlets and aggregators 0.19 or less.
ORIGINAL_SOURCE_MAX_FOR_SWAP = 0.3

def established_outlet(url: str) -> str:
    """The established outlet serving ``url`` (any subdomain), else empty."""
    try:
        host = (urlsplit(url if "://" in (url or "") else f"https://{url or ''}").hostname or "").lower()
    except ValueError:
        return ""
    return next(
        (domain for domain in ESTABLISHED_OUTLETS if host == domain or host.endswith(f".{domain}")),
        "",
    )

def prefer_established_outlets(
    candidates: list[dict],
    research_findings: list[dict],
    blocked_keys: set[str],
    repeats: Any,
) -> tuple[list[dict], list[dict]]:
    """Link an established outlet's article instead of an unknown site's report of it.

    A candidate is re-pointed when its publisher is not an established outlet,
    Jev judged it clearly not the original source of the news, and one of its
    alternates (``_alternate_candidates``: research findings on the same story,
    then Jev-"same" attention URLs) is an established outlet's article. The
    2026-11-13 AI & Tech edition ran Jensen Huang's resignation from decrypt.co
    with TechCrunch and CNN versions in hand. An outlet already holding
    SOURCE_DOMAIN_CAP candidates takes no more, so the swap never costs a
    story at Phase 6's concentration cap. Without a Jev answer nothing moves.
    Returns (candidates, audit records).
    """
    taken = {coverage_key(item.get("url", "")) for item in candidates} | set(blocked_keys)
    alternates = _research_alternates(research_findings)
    held: dict[str, int] = {}
    for item in candidates:
        outlet = established_outlet(item.get("url", ""))
        if outlet:
            held[outlet] = held.get(outlet, 0) + 1

    def open_outlet(url: str) -> str:
        outlet = established_outlet(url)
        return outlet if outlet and held.get(outlet, 0) < SOURCE_DOMAIN_CAP else ""

    kept: list[dict] = []
    substituted: list[dict] = []
    for item in candidates:
        original = ((item.get("jev_importance") or {}).get("answers") or {}).get("original_source")
        if (
            established_outlet(item.get("url", ""))
            or not isinstance(original, (int, float))
            or original > ORIGINAL_SOURCE_MAX_FOR_SWAP
        ):
            kept.append(item)
            continue
        best = next(
            (option for option in _alternate_candidates(item, alternates, taken, repeats)
             if open_outlet(option["url"])),
            None,
        )
        if best is None:
            kept.append(item)
            continue
        outlet = open_outlet(best["url"])
        held[outlet] = held.get(outlet, 0) + 1
        taken.add(coverage_key(best["url"]))
        kept.append(_with_alternate(item, best, "outlet_substituted_from"))
        substituted.append({
            "original_url": item.get("url", ""),
            "original_title": item.get("title", ""),
            "original_source": original,
            "alternate_url": best["url"],
            "alternate_title": best["title"],
            "alternate_origin": best["origin"],
            "overlap": best["overlap"],
        })
    return kept, substituted

def assign_fetch_alternates(
    queue: list[dict],
    research_findings: list[dict],
    blocked_keys: set[str],
    repeats: Any,
) -> None:
    """Give each queue item up to FETCH_ALTERNATE_LIMIT ordered ``fetch_alternates``.

    Alternates follow the paywall-swap rules and never point at any queue
    item's own URL; Phase 4 tries them only when the primary fetch fails.
    """
    alternates = _research_alternates(research_findings)
    blocked = set(blocked_keys) | {coverage_key(item.get("url", "")) for item in queue}
    for item in queue:
        item["fetch_alternates"] = _alternate_candidates(
            item, alternates, blocked, repeats)[:FETCH_ALTERNATE_LIMIT]

def _recent_published_events(digests_root: Path, today: date) -> tuple[list[dict], Any]:
    """Published stories from the previous CROSS_DAY_DEDUP_DAYS plus a token corpus.

    Each recent story carries its ``edition_date``. The corpus spans
    news_publish.EVENT_CORPUS_DAYS of publications, the same window the front
    page calibrates same-event token rarity on.
    """
    # Lazy import: news_publish imports this package at module load.
    from news_publish import EVENT_CORPUS_DAYS, load_publications

    editions = load_publications(digests_root / "news" / "publications")
    recent: list[dict] = []
    corpus: list[dict] = []
    for day, date_editions in sorted(editions.items()):
        age = (today - date.fromisoformat(day)).days
        if not 0 < age <= EVENT_CORPUS_DAYS:
            continue
        for publication in date_editions.values():
            for story in publication.get("fresh", []):
                corpus.append(story)
                if age <= CROSS_DAY_DEDUP_DAYS:
                    recent.append({**story, "edition_date": day})
    return recent, corpus

# An earlier story's summary often previews the next development of its topic
# ("T1 face Bilibili Gaming in the semifinals on November 8"). Such a sentence
# names that development's teams and stage, so its later result would match
# every event term without being a repeat (11-09/10 Gaming dropped the Worlds
# 2026 BLG-T1 semifinal result against the 11-07 T1-Karmine quarterfinal).
_PREVIEW_MARKER = re.compile(
    r"\b(?:will|won't|set to|scheduled|upcoming|faces?|ahead of|later this)\b", re.IGNORECASE)
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_MONTH = (r"(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?"
          r"|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?")
_MONTH_DAY = re.compile(rf"\b{_MONTH}\s+(\d{{1,2}})(?:st|nd|rd|th)?\b(?:,?\s+(\d{{4}}))?")
_DAY_MONTH = re.compile(rf"\b(\d{{1,2}})(?:st|nd|rd|th)?\s+{_MONTH}(?:,?\s+(\d{{4}}))?")


def _named_dates(sentence: str, story_day: date) -> list[date]:
    found = [(month, day, year) for month, day, year in _MONTH_DAY.findall(sentence)]
    found += [(month, day, year) for day, month, year in _DAY_MONTH.findall(sentence)]
    named_dates = []
    for month, day, year in found:
        try:
            named = date(int(year) if year else story_day.year,
                         _MONTHS.index(month[:3]) + 1, int(day))
        except ValueError:
            continue
        if not year and named < story_day - timedelta(days=180):
            named = named.replace(year=named.year + 1)
        named_dates.append(named)
    return named_dates


def _reported_event_text(story: dict, story_day: date, item_day: date) -> str:
    """The story's title, event and summary without sentences previewing a development
    that could have happened by ``item_day``.

    A sentence with a future marker or a date after ``story_day`` is a preview,
    unless it names a date after ``item_day``: a development scheduled after the
    candidate's own date cannot be what the candidate reports, so the sentence
    stays part of what the story reported (11-25/27 Agents: Google's Workspace
    MCP mandate "from February 1, 2027" re-ran two days later from another outlet).
    """
    sentences = re.split(r"(?<=[.!?])\s+", str(story.get("summary") or ""))
    reported = []
    for sentence in sentences:
        later = [named for named in _named_dates(sentence, story_day) if named > story_day]
        if (all(named > item_day for named in later) if later
                else not _PREVIEW_MARKER.search(sentence)):
            reported.append(sentence)
    return " ".join([str(story.get("title") or ""), str(story.get("event") or ""), *reported])


def _headline_previews_event(story: dict, story_day: date, item_day: date) -> bool:
    """The story's title or event is itself a preview of a development by ``item_day``.

    It names a date after ``story_day`` that is on or before ``item_day``: the
    story put that development on the calendar, it did not report it (12-23/28
    AI & Tech: npcobserver's "NPCSC Session Watch", whose event placed China's
    draft AI Law on the Standing Committee agenda for December 28-31, rejected
    the draft's actual submission and first reading). A title/event naming only
    dates after ``item_day`` stays matchable, as in _reported_event_text.
    """
    text = f"{story.get('title') or ''} {story.get('event') or ''}"
    return any(story_day < named <= item_day for named in _named_dates(text, story_day))


def _distinctive_event_terms_match(story: dict, item: dict, frequency: Any, story_text: str) -> bool:
    """news_publish._same_event without its rare-headline-word gate: the two share
    its minimum title/event wording, every event term of ``item`` appears in
    ``story_text``, and one term names a rare entity that ``item``'s headline does not.

    Regression for 2026-11-02/03 Gaming: the Xbox Game Pass November additions
    (Gravhounds, Football Manager 27) re-ran from another outlet whose headline
    shared only words common across the gaming corpus (xbox, pass, november).
    """
    from news_publish import (EVENT_MIN_SHARED_TOKENS, EVENT_MIN_TOKEN_OVERLAP,
                              _event_tokens, _story_event_tokens)

    story_tokens = _story_event_tokens(story)
    item_tokens = _story_event_tokens(item)
    if not story_tokens or not item_tokens:
        return False
    shared = story_tokens & item_tokens
    if (len(shared) < EVENT_MIN_SHARED_TOKENS
            or len(shared) / min(len(story_tokens), len(item_tokens)) < EVENT_MIN_TOKEN_OVERLAP):
        return False
    terms = item.get("event_terms")
    if not _event_terms_present(terms, story_text):
        return False
    counts, documents = frequency
    rare_limit = max(2, documents // 100)
    headline = _event_tokens(item.get("title"))
    return any(
        token not in headline and counts[token] <= rare_limit
        for term in terms if isinstance(term, str)
        for token in _event_tokens(" ".join(sorted(attention_match.entity_tokens(term))))
    )


# Title-case headlines capitalize every word, so attention_match.entity_tokens
# also returns deal vocabulary and amounts ("Raises $100M Series B at $1B
# Valuation"). Those words name no company, product or person and never make
# two records one event on their own (12-08/09 AI & Tech: DatologyAI's $100M
# Series B was dropped as Viktor's $100M Series B).
_GENERIC_DEAL_WORDS = frozenset(
    "raise raised raising funding fund round serie seed valuation valued value "
    "investment invest investor led backed ipo acquire acquired acquisition "
    "merger deal startup unicorn stake".split()
)
_BARE_AMOUNT_WORD = re.compile(r"\d+[a-z]{0,2}")


def _shares_named_entity(item: dict, story_text: str) -> bool:
    """``item``'s title, event or event terms name an entity the story's reported text names.

    Entities are attention_match.entity_tokens (capitalized or alphanumeric
    words: companies, products, people), excluding deal vocabulary and bare
    amounts (_GENERIC_DEAL_WORDS, _BARE_AMOUNT_WORD). Shared category vocabulary alone
    ("open-weight", "frontier model") never makes two launches one event
    (12-02/05 AI & Tech: MiniMax M4 was dropped as Amazon's Ergo 1.0 launch).
    """
    from news_publish import _event_tokens

    terms = item.get("event_terms")
    item_text = " ".join([str(item.get("title") or ""), str(item.get("event") or ""),
                          *(term for term in (terms if isinstance(terms, list) else [])
                            if isinstance(term, str))])

    def entities(text: str) -> set[str]:
        return {word for word in _event_tokens(" ".join(sorted(attention_match.entity_tokens(text))))
                if word not in _GENERIC_DEAL_WORDS and not _BARE_AMOUNT_WORD.fullmatch(word)}

    return bool(entities(item_text) & entities(story_text))


_MONTH_TOKENS = frozenset(
    "january february march april may june july august september october november december "
    "jan feb mar apr jun jul aug sep sept oct nov dec".split()
)


def _names_same_dated_event(story: dict, item: dict, frequency: Any,
                            story_day: date, item_day: date) -> bool:
    """Both titles/events name one past calendar day, a shared entity and a rare event word.

    The shared day must be on or before each record's own date (a reported event,
    not a scheduled one). The shared word is a title/event token of both records
    that at most ~1% of the event corpus uses (the rare limit of
    news_publish._same_event), excluding month names and tokens with digits; the
    shared entity follows _shares_named_entity.
    """
    from news_publish import _story_event_tokens

    def named_days(record: dict, record_day: date) -> set[date]:
        text = f"{record.get('title') or ''} {record.get('event') or ''}"
        return {named for named in _named_dates(text, record_day) if named <= record_day}

    if not named_days(story, story_day) & named_days(item, item_day):
        return False
    if not _shares_named_entity(item, f"{story.get('title') or ''} {story.get('event') or ''}"):
        return False
    counts, documents = frequency
    rare_limit = max(2, documents // 100)
    return any(
        counts[token] <= rare_limit
        for token in _story_event_tokens(story) & _story_event_tokens(item)
        if token not in _MONTH_TOKENS and not any(char.isdigit() for char in token)
    )


def _cross_day_same_event(story: dict, item: dict, frequency: Any, issue_date: date,
                          phrase_frequency: Counter | None = None) -> bool:
    """True when ``item`` re-reports the event of ``story``, published on an earlier day.

    Beyond news_publish._same_event, the two must share
    CROSS_DAY_EVENT_MIN_TOKEN_OVERLAP of the smaller title/event vocabulary,
    or every one of ``item``'s (at least CROSS_DAY_EVENT_MIN_TERMS) event terms
    must appear in the story's title/event/summary (number-plus-unit spellings
    compared via _normalize_quantities). Independently of those
    wording tests, sharing CROSS_DAY_EVENT_MIN_SHARED_FIGURES precise decimal
    figures plus a headline word also counts. The event-terms match holds at any
    date gap within the caller's dedup window, as does a restatement:
    CROSS_DAY_EVENT_STRONG_COVERAGE of ``item``'s title/event words appear in the
    story's reported text, CROSS_DAY_EVENT_STRONG_MIN_RARE of them corpus-rare.
    The token-overlap and figures matches also require the two to be dated at most
    CROSS_DAY_EVENT_MAX_DATE_GAP_DAYS apart. An undated
    candidate counts as published the day before the issue date; an undated
    story as published on its edition date.
    When news_publish._same_event fails only on its rare-headline-word gate, a
    candidate whose event terms all appear in the story and name a rare entity
    outside its own headline still counts, within the same date gap, as does a
    re-report of the same security incident (_same_security_incident), as does,
    given the corpus ``phrase_frequency`` (_event_phrase_frequency), a launch whose
    headline names the same corpus-rare product phrase (_launches_same_rare_product).
    Titles/events naming the same past calendar day, a shared entity and a shared
    corpus-rare word (_names_same_dated_event) match at any date gap.
    A security
    incident whose titles and events share CROSS_DAY_SECURITY_MIN_SHARED_RARE rare
    entities (_names_same_security_incident) matches at any date gap.
    A story whose URL is a live blog or other multi-development page
    (contracts.is_non_article_page) matches a candidate dated after it only by
    shared URL key: wording shared with a continuing story's live page does not
    make a later development the same event (11-07 World dropped the 11-06
    newsroom bomb-threat wave against the 11-05 Guardian flight-threat live blog).
    Event terms never match a summary sentence that previews a later development
    (a future marker or a date after the story's day) unless every such date is
    also after the candidate's: the story set that event up, it did not report it.
    Likewise a story whose title or event itself previews a development dated after
    the story's day and on or before the candidate's (_headline_previews_event)
    matches the candidate only by shared URL key.
    The wording tests (news_publish._same_event, the event-terms match and the
    restatement) also require a shared named entity (_shares_named_entity).
    """
    from news_publish import _same_event, _story_event_tokens

    story_key = coverage_key(story.get("url", ""))
    if story_key and story_key == coverage_key(item.get("url", "")):
        return True
    story_date = (parse_date(str(story.get("date_confirmed") or "").strip())
                  or parse_date(str(story.get("date_published") or "").strip())
                  or parse_date(str(story.get("edition_date") or "")))
    item_date = parse_date(str(item.get("date_published") or "").strip())
    item_day = item_date.date() if item_date else issue_date - timedelta(days=1)
    story_day = story_date.date() if story_date else item_day
    if item_day > story_day and is_non_article_page(story.get("url", "")):
        return False
    if _headline_previews_event(story, story_day, item_day):
        return False
    if not _shares_distinctive_figures(story, item):
        story_text = _reported_event_text(story, story_day, item_day)
        if (_shares_named_entity(item, story_text)
                and _restates_published_event(story, item, frequency, story_text)):
            return True
        if (_same_security_incident(story, item, frequency)
                and abs((item_day - story_day).days) <= CROSS_DAY_EVENT_MAX_DATE_GAP_DAYS):
            return True
        if _names_same_security_incident(story, item, frequency):
            return True
        if _names_same_dated_event(story, item, frequency, story_day, item_day):
            return True
        if (phrase_frequency is not None
                and _launches_same_rare_product(story, item, frequency, phrase_frequency)
                and abs((item_day - story_day).days) <= CROSS_DAY_EVENT_MAX_DATE_GAP_DAYS):
            return True
        if not _shares_named_entity(item, story_text):
            return False
        if not _same_event(story, item, frequency):
            if not _distinctive_event_terms_match(story, item, frequency, story_text):
                return False
        elif _event_terms_present(item.get("event_terms"), story_text):
            return True
        else:
            story_tokens = _story_event_tokens(story)
            item_tokens = _story_event_tokens(item)
            shared = story_tokens & item_tokens
            if len(shared) / min(len(story_tokens), len(item_tokens)) < CROSS_DAY_EVENT_MIN_TOKEN_OVERLAP:
                return False
    return abs((item_day - story_day).days) <= CROSS_DAY_EVENT_MAX_DATE_GAP_DAYS

# World runs another day of an incident under new wording: a candidate Jev judges
# only the next step of a situation (attention's continuing/decisive Nouls, the
# thresholds that discount such a story's editorial points) repeats a story
# published within CROSS_DAY_DEDUP_DAYS when one of its event terms names
# a corpus-rare entity that story's title or event already named (11-23/25 World:
# the drone strike on the Russian cargo ship Sparta II ran again as Zelenskyy's
# confirmation of the attack). Limited to attention.CONTINUATION_SECTIONS, where
# those Nouls were evaluated.
def _continues_published_event(story: dict, item: dict, frequency: Any) -> bool:
    """``item`` is Jev's next step of the situation ``story`` reported, naming its rare entity.

    Requires news_publish's minimum shared title/event wording, Jev
    ``continuing`` >= attention.CONTINUING_MIN_PROBABILITY and ``decisive`` <=
    attention.DECISIVE_MAX_PROBABILITY, and an event term of ``item`` whose
    entity tokens are all corpus-rare and which appears in ``story``'s title or event.
    """
    from news_publish import EVENT_MIN_SHARED_TOKENS, EVENT_MIN_TOKEN_OVERLAP, _story_event_tokens

    answers = (item.get("jev_importance") or {}).get("answers") or {}
    continuing, decisive = answers.get("continuing"), answers.get("decisive")
    if not (isinstance(continuing, (int, float)) and isinstance(decisive, (int, float))
            and continuing >= attention.CONTINUING_MIN_PROBABILITY
            and decisive <= attention.DECISIVE_MAX_PROBABILITY):
        return False
    story_tokens = _story_event_tokens(story)
    item_tokens = _story_event_tokens(item)
    if not story_tokens or not item_tokens:
        return False
    shared = story_tokens & item_tokens
    if (len(shared) < EVENT_MIN_SHARED_TOKENS
            or len(shared) / min(len(story_tokens), len(item_tokens)) < EVENT_MIN_TOKEN_OVERLAP):
        return False
    return _names_rare_event_term(story, _rare_event_terms(item, frequency))


def _rare_event_terms(item: dict, frequency: Any) -> list[str]:
    """``item``'s quantity-normalized event terms whose entity tokens are all corpus-rare."""
    from news_publish import _event_tokens

    counts, documents = frequency
    rare_limit = max(2, documents // 100)
    rare: list[str] = []
    for term in item.get("event_terms") or []:
        if not isinstance(term, str):
            continue
        tokens = _event_tokens(" ".join(sorted(attention_match.entity_tokens(term))))
        if tokens and all(counts[token] <= rare_limit for token in tokens):
            rare.append(_normalize_quantities(term))
    return rare


def _names_rare_event_term(story: dict, rare_terms: list[str]) -> bool:
    """One of ``rare_terms`` appears in ``story``'s title or event."""
    story_text = _normalize_quantities(f"{story.get('title') or ''} {story.get('event') or ''}")
    return any(attention_match.terms_all_present([term], story_text, 1) for term in rare_terms)


# A roundup article (an awards-winners list, "everything announced") is Jev-"same"
# to every event it lists, so it can bridge two different events through the
# recent-coverage ledger (12-11/12 Gaming: an Economic Times Game Awards winners
# roundup, a same-event key of the 12-11 winners story, rejected the separate
# Witcher 4 reveal). A single ledger key that a published story holds only as
# same-event evidence (never as its own URL) does not make a candidate a repeat
# when the candidate has corpus-rare event terms, none of them appears in that
# story's title or event, and the story shares less than news_publish's minimum
# same-event title/event wording with the candidate. A re-report that restates
# the event and adds one new detail keeps the bridge (12-16/17 AI & Tech: Trump's
# G20 "globalist regime" AI remarks re-ran from Gizmodo with the declaration's
# "voluntary cooperation" wording, a rare term the Guardian story never named).
def _unsupported_evidence_bridge(
    item: dict, matched: list[str], evidence_owners: dict[str, list[dict]],
    published_keys: set[str], frequency: Any,
) -> bool:
    """``matched`` is one evidence-only ledger key whose owners neither name ``item``'s
    rare terms nor share the minimum same-event wording with it."""
    from news_publish import EVENT_MIN_SHARED_TOKENS, EVENT_MIN_TOKEN_OVERLAP, _story_event_tokens

    if len(matched) != 1 or matched[0] in published_keys:
        return False
    owners = evidence_owners.get(matched[0])
    if not owners:
        return False
    rare_terms = _rare_event_terms(item, frequency)
    if not rare_terms:
        return False
    if any(_names_rare_event_term(owner, rare_terms) for owner in owners):
        return False
    item_tokens = _story_event_tokens(item)
    for owner in owners:
        owner_tokens = _story_event_tokens(owner)
        if not item_tokens or not owner_tokens:
            continue
        shared = item_tokens & owner_tokens
        if (len(shared) >= EVENT_MIN_SHARED_TOKENS
                and len(shared) / min(len(item_tokens), len(owner_tokens)) >= EVENT_MIN_TOKEN_OVERLAP):
            return False
    return True


@runtime.track_phase_failure("rank")
def phase_3_rank(
    topic: dict,
    fresh: list[dict],
    run_dir: Path,
    research_findings: list[dict] | None = None,
) -> list[dict]:
    """Phase 3: Deterministic priority ranking with a cap.

    Pool A: Fresh findings
      - Sort by final product priority (editorial significance + observed attention)
      - Cap: FRESH_CAP (12)

    Before the cap, a candidate on a hard-paywalled domain takes the URL of a
    fetchable ``research_findings`` entry for the same story, else one of its
    Jev-judged same-event attention URLs, or is dropped; both outcomes are
    recorded in the artifact. After the cap, each queue item carries ordered
    ``fetch_alternates`` (same sources and rules) for Phase 4 fetch failures.

    Returns the Phase 4 queue (Pool A).
    """
    output_path = run_dir / "03-urls-ranked.json"
    other_topic_urls = load_cross_topic_urls(topic, run_dir)
    research_findings = research_findings or []
    # Paywall alternates come from raw research and the attention snapshot, so
    # they must clear the previous-days coverage ledger Phase 2 applied.
    issue_date = runtime.issue_date_for_run(run_dir)
    recent_coverage = load_recent_coverage_ledger(
        run_dir.parent.parent, issue_date, CROSS_DAY_DEDUP_DAYS,
    )
    # Text-level event dedup: another outlet's report of a published event can
    # share no URL key with it (10-16 AI & Tech / 10-17 World ChatGPT Chrome
    # extension tab control), so headline/event wording is compared too.
    recent_stories, event_corpus = _recent_published_events(run_dir.parent.parent, issue_date)
    phase_inputs = runtime.phase_inputs(
        "rank", topic=topic,
        upstream={
            "fresh": runtime.canonical_fingerprint(fresh),
            "cross_topic_urls": sorted(other_topic_urls),
            "research_findings": runtime.canonical_fingerprint(research_findings),
            "covered_urls": sorted(recent_coverage),
            "covered_stories": runtime.canonical_fingerprint([
                {**{key: story.get(key, "") for key in (
                    "url", "title", "event", "summary", "date_published", "date_confirmed",
                    "edition_date")},
                 "same_event_evidence": sorted(_same_event_evidence_keys(story))}
                for story in recent_stories
            ]),
            "issue_date": issue_date.isoformat(),
        },
        policy={
            "ranking_schema": RANKING_SCHEMA_VERSION,
            "hard_paywall_domains": sorted(HARD_PAYWALL_DOMAINS),
            "fetch_alternate_limit": FETCH_ALTERNATE_LIMIT,
            "cross_day_event_min_token_overlap": CROSS_DAY_EVENT_MIN_TOKEN_OVERLAP,
            "cross_day_event_min_terms": CROSS_DAY_EVENT_MIN_TERMS,
            "cross_day_event_max_date_gap_days": CROSS_DAY_EVENT_MAX_DATE_GAP_DAYS,
            "cross_day_event_min_shared_figures": CROSS_DAY_EVENT_MIN_SHARED_FIGURES,
            "established_outlets": sorted(ESTABLISHED_OUTLETS),
            "original_source_max_for_swap": ORIGINAL_SOURCE_MAX_FOR_SWAP,
            "source_domain_cap": SOURCE_DOMAIN_CAP,
            "fresh_days_back": FRESH_DAYS_BACK,
            "cross_day_event_strong_coverage": CROSS_DAY_EVENT_STRONG_COVERAGE,
            "cross_day_security_min_shared_rare": CROSS_DAY_SECURITY_MIN_SHARED_RARE,
            "cross_day_event_strong_min_rare": CROSS_DAY_EVENT_STRONG_MIN_RARE,
            "continuation_dedup_sections": sorted(attention.CONTINUATION_SECTIONS),
            "continuing_min_probability": attention.CONTINUING_MIN_PROBABILITY,
            "decisive_max_probability": attention.DECISIVE_MAX_PROBABILITY,
            "evidence_bridge_needs_rare_term": True,
            "evidence_bridge_kept_on_shared_wording": True,
            "cross_day_launch_rare_phrase": True,
            "cross_day_same_dated_event": True,
        },
    )
    state, cached = runtime.begin_or_load_phase(
        run_dir, "rank", inputs=phase_inputs, artifact_path=output_path,
        schema_version=RANKING_SCHEMA_VERSION, validator=lambda value: isinstance(value, dict),
    )
    if cached is not None:
        return cached.get("phase_4_queue", [])

    fresh = [normalize_editorial_significance(item) for item in fresh]

    # An alternate dated outside the fresh window would be dropped at Phase 5 and take
    # its story with it (2026-11-15 AI & Tech: the outlet swap re-pointed a fresh
    # ChatGPT Wallet report at CNBC's article from two days earlier, then outside the
    # window). A finding with a stale date is never an alternate.
    def _stale_dated(finding: dict) -> bool:
        parsed = parse_date(str(finding.get("date_published") or "").strip())
        return parsed is not None and date_freshness(parsed.date(), issue_date) == "stale"

    alternate_findings = [
        finding for finding in research_findings
        if isinstance(finding, dict) and not _stale_dated(finding)
    ]

    # Tag each finding with source_verdict for downstream phases
    for f in fresh:
        f["source_verdict"] = "fresh"

    # Remove stories already selected by an earlier topic before any article fetch.
    # The exact blocked set is part of the phase input fingerprint above.
    cross_topic_rejected = [
        {**item, "rejection_reason": "already selected by another digest today"}
        for item in fresh
        if coverage_key(item.get("url", "")) in other_topic_urls
    ]
    eligible_fresh = [
        item for item in fresh
        if coverage_key(item.get("url", "")) not in other_topic_urls
    ]
    # Event-level dedup: a new outlet's URL slips past the URL checks above, but
    # Phase 2b's Jev-"same" rows often carry an already-covered article's URL
    # (10-10 Agents repeated the 10-09 Gemini agent launch via dataconomy).
    # When no key overlaps, a stricter form of the front page's token
    # same-event test (_cross_day_same_event) runs against the stories
    # published in the previous CROSS_DAY_DEDUP_DAYS days.
    from news_publish import _frequency_of

    event_frequency = _frequency_of([{"fresh": event_corpus + eligible_fresh}])
    phrase_frequency = _event_phrase_frequency(event_corpus + eligible_fresh)
    # A publisher re-dating the same article's URL (/2026/10/16/<slug> ->
    # /2026/10/17/<slug>) defeats exact key matches and often the wording test.
    recent_dateless = dateless_coverage_index(recent_coverage)
    continuation_dedup = topic["web_slug"] in attention.CONTINUATION_SECTIONS
    published_keys = {coverage_key(story.get("url", "")) for story in recent_stories}
    evidence_owners: dict[str, list[dict]] = {}
    for story in recent_stories:
        for key in _same_event_evidence_keys(story):
            evidence_owners.setdefault(key, []).append(story)
    evidence_bridge_ignored: list[dict] = []

    def _repeat_of(item: dict) -> dict | None:
        """Rejection record when ``item`` repeats covered or already-selected coverage."""
        evidence = (item.get("attention") or {}).get("evidence") or {}
        keys = set(evidence.get("same_event_keys") or [])
        matched = sorted(keys & recent_coverage)
        if _unsupported_evidence_bridge(item, matched, evidence_owners, published_keys,
                                        event_frequency):
            evidence_bridge_ignored.append({
                "url": item.get("url", ""), "title": item.get("title", ""),
                "ignored_key": matched[0],
                "owner_urls": [owner.get("url", "") for owner in evidence_owners[matched[0]]],
            })
            print(f"  [Phase 3 event dedup] ignored evidence-only key {matched[0]} for "
                  f"{item.get('url', '')}: no rare event term in the covered story")
            matched = []
        reason = f"same event covered in the previous {CROSS_DAY_DEDUP_DAYS} days"
        if not matched:
            matched = sorted(keys & other_topic_urls)
            reason = "same event already selected by another digest today"
        matched_story = None
        if not matched:
            matched_story = next(
                (story for story in recent_stories
                 if _cross_day_same_event(story, item, event_frequency, issue_date,
                                          phrase_frequency)),
                None,
            )
            if matched_story is not None:
                matched = [coverage_key(matched_story.get("url", ""))]
                reason = (f"same event published in the previous {CROSS_DAY_DEDUP_DAYS} days "
                          "(headline/event wording)")
        if not matched and continuation_dedup:
            matched_story = next(
                (story for story in recent_stories
                 if not is_non_article_page(story.get("url", ""))
                 and _continues_published_event(story, item, event_frequency)),
                None,
            )
            if matched_story is not None:
                matched = [coverage_key(matched_story.get("url", ""))]
                reason = (f"continuation of an event published in the previous "
                          f"{CROSS_DAY_DEDUP_DAYS} days (Jev continuing, shared rare event term)")
        if not matched:
            redated = recent_coverage_match(item.get("url", ""), recent_coverage, recent_dateless)
            if redated:
                matched = [redated]
                reason = (f"same article re-dated under a new URL in the previous "
                          f"{CROSS_DAY_DEDUP_DAYS} days")
        if not matched:
            return None
        rejection = {
            "url": item.get("url", ""), "title": item.get("title", ""),
            "matched_keys": matched, "rejection_reason": reason,
        }
        if matched_story is not None:
            rejection["matched_story"] = {
                "url": matched_story.get("url", ""), "title": matched_story.get("title", ""),
                "event": matched_story.get("event", ""),
            }
        return rejection

    # A candidate whose own wording misses the ledger is still a repeat when a
    # wording-verified same-story alternate (another outlet's headline for its
    # event) repeats a covered story (12-18/19 World ran the 12-17 Iran tanker
    # attacks twice: two alternates were caught as repeats, the candidate was not).
    # Research alternates passed PAYWALL_ALTERNATE_MIN_OVERLAP on title+event;
    # an attention URL carries only a headline, so its headline must overlap the
    # candidate's as much. A Jev-"same" row alone is not enough (10-23 AI & Tech:
    # an unrelated PHP-flaws headline sat among the NSA advisory's rows).
    # An attention headline below that overlap (a candidate leading with a new
    # angle) still counts when the repeat is corroborated: the candidate's own
    # title+event wording overlaps the covered story's as much, or alternates
    # from at least two other publishers repeat the same covered story (12-27
    # World re-ran the 12-24 Farm Bill signing; 12-27 AI & Tech re-ran the 12-26
    # Agents EIM-1 report: their alternates were caught, the candidates were not).
    research_alternates = _research_alternates(alternate_findings)
    alternate_blocked = other_topic_urls | recent_coverage

    def _repeat_via_alternate(item: dict) -> dict | None:
        title_tokens = set(attention_match.toks(item.get("title", "")))
        found: list[dict] = []
        unverified: list[dict] = []

        def verified_repeat(view: dict) -> dict | None:
            if found:
                return found[0]
            if view.get("origin") != "research":
                other = set(attention_match.toks(view.get("title", "")))
                union = title_tokens | other
                if not union or len(title_tokens & other) / len(union) < PAYWALL_ALTERNATE_MIN_OVERLAP:
                    rejection = _repeat_of(view)
                    if rejection is not None:
                        unverified.append(rejection)
                    return rejection
            rejection = _repeat_of(view)
            if rejection is not None:
                found.append(rejection)
            return rejection

        _alternate_candidates(item, research_alternates, alternate_blocked, verified_repeat)
        corroboration = ""
        if not found:
            item_tokens = _story_tokens(item)
            publishers: dict[tuple[str, ...], dict[str, dict]] = {}
            for candidate in unverified:
                story = candidate.get("matched_story")
                if story is not None:
                    story_tokens = _story_tokens(story)
                    union = item_tokens | story_tokens
                    if union and len(item_tokens & story_tokens) / len(union) >= PAYWALL_ALTERNATE_MIN_OVERLAP:
                        found.append(candidate)
                        corroboration = "candidate wording matches the covered story"
                        break
                domain = attention_match.registrable_domain(candidate["url"])
                publishers.setdefault(tuple(candidate["matched_keys"]), {}).setdefault(domain, candidate)
            if not found:
                for by_domain in publishers.values():
                    if len(by_domain) >= 2:
                        found.append(next(iter(by_domain.values())))
                        corroboration = f"{len(by_domain)} publishers' alternates repeat it"
                        break
        if not found:
            return None
        via = found[0]
        reason = f"same-story alternate repeats coverage: {via['rejection_reason']}"
        if corroboration:
            reason += f" ({corroboration})"
        rejection = {
            "url": item.get("url", ""), "title": item.get("title", ""),
            "matched_keys": via["matched_keys"],
            "rejection_reason": reason,
            "matched_alternate": {"url": via["url"], "title": via["title"]},
        }
        if "matched_story" in via:
            rejection["matched_story"] = via["matched_story"]
        return rejection

    recent_coverage_rejected = []
    kept_fresh = []
    for item in eligible_fresh:
        rejection = _repeat_of(item) or _repeat_via_alternate(item)
        if rejection is None:
            kept_fresh.append(item)
            continue
        recent_coverage_rejected.append(rejection)
        print(f"  [Phase 3 event dedup] dropped {item.get('url', '')}: "
              f"{rejection['rejection_reason']} ({', '.join(rejection['matched_keys'][:3])})")
    eligible_fresh = kept_fresh
    # Paywall and fetch alternates carry another outlet's headline for the
    # candidate's event; an alternate repeating a published story is never
    # substituted (10-23 AI & Tech re-ran the 10-22 PHP vulnerability story
    # through a Phase 4 substitution from the NSA advisory).
    alternate_rejected: list[dict] = []

    def _alternate_repeat(view: dict) -> dict | None:
        rejection = _repeat_of(view)
        if rejection is not None:
            alternate_rejected.append(rejection)
            print(f"  [Phase 3 alternate dedup] skipped {view.get('url', '')}: "
                  f"{rejection['rejection_reason']}")
        return rejection

    # URL-host validation: a candidate whose URL sits on a publisher asset CDN
    # (e.g. assets.theregister.com) is not an article and must never reach
    # fetch or curation (digest-quality audit 2026-08-24: research invented
    # assets.theregister.com article links that 405'd).
    asset_cdn_rejected = [
        item for item in eligible_fresh
        if is_asset_cdn_url(item.get("url", ""))
    ]
    eligible_fresh = [
        item for item in eligible_fresh
        if not is_asset_cdn_url(item.get("url", ""))
    ]
    if asset_cdn_rejected:
        print(f"  [Phase 3 URL-host] rejected {len(asset_cdn_rejected)} "
              "asset-CDN URL(s) (not article hosts) before fetch")

    # Hard paywalls never reach Phase 4: swap in a fetchable same-story URL or
    # drop the story before the cap, so it frees its slot
    # (September 2026: 11 of 12 washingtonpost.com fetches failed).
    eligible_fresh, paywall_substituted, paywall_dropped = resolve_hard_paywalls(
        eligible_fresh,
        alternate_findings,
        other_topic_urls | recent_coverage,
        _alternate_repeat,
    )
    if paywall_substituted or paywall_dropped:
        print(f"  [Phase 3 paywall] {len(paywall_substituted)} story(s) moved to a "
              f"fetchable source, {len(paywall_dropped)} dropped before fetch")

    # Product priority combines editorial consequence with observed attention.
    # Date-unverified findings only fill the cap behind dated ones: they cost
    # a Phase 5 date confirmation and may still be dropped as unconfirmed.
    pool_a = sorted(
        eligible_fresh,
        key=lambda item: (not item.get("date_unverified"), priority_sort_key(item)),
        reverse=True,
    )[:FRESH_CAP]

    # An unknown site's report of a story gives way to an established outlet's article on it.
    pool_a, outlet_substituted = prefer_established_outlets(
        pool_a, alternate_findings, other_topic_urls | recent_coverage, _alternate_repeat,
    )
    if outlet_substituted:
        print(f"  [Phase 3 outlet] {len(outlet_substituted)} story(s) moved to an established outlet")

    phase_4_queue = pool_a
    for item in phase_4_queue:
        item["ranking_schema_version"] = RANKING_SCHEMA_VERSION
    # Phase 4 falls back to these when a primary fetch fails; they clear the
    # same blocked keys as the paywall swap.
    assign_fetch_alternates(
        phase_4_queue, alternate_findings, other_topic_urls | recent_coverage, _alternate_repeat,
    )

    output = {
        "ranking_schema_version": RANKING_SCHEMA_VERSION,
        "phase_4_queue": phase_4_queue,
        "pool_a": pool_a,
        "cross_topic_rejected": cross_topic_rejected,
        "recent_coverage_rejected": recent_coverage_rejected,
        "alternate_recent_coverage_rejected": alternate_rejected,
        "recent_coverage_bridge_ignored": evidence_bridge_ignored,
        "paywall_substituted": paywall_substituted,
        "paywall_dropped": paywall_dropped,
        "outlet_substituted": outlet_substituted,
        "status": "ok" if phase_4_queue else "empty",
        "reason": "" if phase_4_queue else "no eligible URLs",
    }
    runtime.complete_phase_json(
        state,
        "rank",
        output_path,
        output,
        outcome="succeeded" if phase_4_queue else "empty",
        reason=None if phase_4_queue else output["reason"],
    )
    if not phase_4_queue:
        runtime.write_phase_status(output_path, status="empty", reason=output["reason"], inputs=phase_inputs)
    print(f"  Phase 3 done: Pool A={len(pool_a)} fresh → {len(phase_4_queue)} total for fetch")
    return phase_4_queue

@runtime.track_phase_failure("fetch-summaries")
def phase_4_fetch(topic: dict, findings: list[dict], run_dir: Path) -> list[dict]:
    """Fetch and summarize articles with a shared cache and two-worker bound.

    A failed primary fetch falls back to the item's ``fetch_alternates`` (one
    attempt each, at most FETCH_ALTERNATE_LIMIT waves) unless another record
    already fetched the same story.
    """
    output_path = run_dir / "04-fetch-summaries.json"
    phase_inputs = runtime.phase_inputs(
        "fetch-summaries", topic=topic,
        upstream={"queue": runtime.canonical_fingerprint(findings)},
        policy={
            "ranking_schema": RANKING_SCHEMA_VERSION,
            "model": runtime._effective_model(runtime.MODEL),
            "fetch_alternate_limit": FETCH_ALTERNATE_LIMIT,
        },
    )
    state, cached = runtime.begin_or_load_phase(
        run_dir, "fetch-summaries", inputs=phase_inputs, artifact_path=output_path,
        schema_version=RANKING_SCHEMA_VERSION, validator=lambda value: isinstance(value, list),
    )
    if cached is not None:
        return cached
    if not findings:
        runtime.complete_phase_json(
            state,
            "fetch-summaries",
            output_path,
            [],
            outcome="empty",
            reason="rank phase produced no fetch queue",
        )
        runtime.write_phase_status(output_path, status="empty", reason="rank phase produced no fetch queue", inputs=phase_inputs)
        return []
    pruned_cache_entries = runtime._prune_article_cache()
    if pruned_cache_entries:
        print(f"  [cache] pruned {pruned_cache_entries} expired/invalid entry(s)")

    system_prompt = (
        "You are a research assistant. Read ONE article with the read tool and produce a "
        "topic-neutral, detailed factual summary. Do not search. Write the summary and "
        "key_details in English even when the article is in another language. Return "
        "`title` in English: keep an English headline verbatim, and faithfully translate "
        "a non-English headline without adding facts or commentary.\n\n"
        "Output one JSON object in ```json fences with these fields:\n"
        '  {"title": "English article title", "url": "the URL you read", '
        '"date_confirmed": "YYYY-MM-DD or empty if not found in article", '
        '"author": "author name or empty", '
        '"summary": "2-4 sentence detailed summary capturing the main points", '
        '"key_details": ["bullet point 1", "bullet point 2", ...], '
        '"fetch_success": true|false}\n\n'
        "If the page fails to load or is not an article, set fetch_success=false "
        "and explain briefly in the summary field."
    )

    def _summarize(url: str, title: str, label: str, extra: str = "") -> dict:
        prompt = (
            f"Fetch this article: {url}\n\n"
            f"Title from research: {title}\n\n"
            "Use read to open the article. Then output your summary as JSON "
            "wrapped in ```json fences."
            f"{extra}"
        )
        raw = runtime._call_omp_p(
            prompt, model=runtime.MODEL, timeout=runtime.FETCH_TIMEOUT,
            append_system=system_prompt,
        )
        result = runtime._extract_json(raw, f"{label} output")
        if not isinstance(result, dict):
            raise ValueError(
                f"fetch output is not a JSON object (got {type(result).__name__})")
        result["url"] = url
        return result

    def _save_cache(url: str, result: dict, label: str) -> None:
        try:
            runtime._save_article_cache(url, result, model=runtime.MODEL)
        except OSError as cache_error:
            print(f"  [cache warn] {label} — {cache_error}")

    def _fetch_one(finding: dict) -> dict:
        url = finding.get("url", "")
        title = finding.get("title", "unknown")
        label = f"fetch:{title[:50]}"
        source = finding.get("source_verdict", "?")
        cached = runtime._load_article_cache(url, model=runtime.MODEL)
        if cached is not None:
            print(f"  [cache] [{source}] {label}")
            return {**finding, **cached, "url": url, "cache_hit": True}

        print(f"  [run ] [{source}] {label}")
        started = time.time()
        try:
            result = _summarize(url, title, label)
        except Exception as first_error:
            # Retry once: model output sometimes truncates mid-JSON (no closing
            # fence) or comes back empty, which previously dropped the story
            # from the digest entirely. A fresh attempt with explicit brevity
            # instructions usually completes within the output limit.
            print(f"  [retry] {label} — attempt 1 failed: {first_error}; retrying once")
            try:
                result = _summarize(
                    url, title, label,
                    "\n\nIMPORTANT: your previous response was truncated or invalid. "
                    "Output ONLY the complete JSON object in ```json fences, closed "
                    "properly. Keep the summary to 2-3 sentences and key_details to "
                    "at most 4 short bullets so the response is short enough to finish."
                )
            except Exception as error:
                elapsed = time.time() - started
                print(f"  [FAIL] {label} — {error} ({elapsed:.0f}s)")
                return {
                    **finding,
                    "fetch_success": False,
                    "summary": f"Fetch failed: {str(error)[:100]}",
                    "key_details": [],
                    "date_confirmed": "",
                    "author": "",
                    "cache_hit": False,
                }
        _save_cache(url, result, label)
        elapsed = time.time() - started
        status = "✓" if result.get("fetch_success", True) else "✗"
        print(f"  [done] {label} — {status} ({elapsed:.0f}s)")
        return {**finding, **result, "url": url, "cache_hit": False}

    def _fetch_alternate(job: tuple[dict, dict]) -> tuple[dict | None, str]:
        """One attempt at another outlet's version: (record, "") or (None, reason)."""
        finding, alternate = job
        url = alternate["url"]
        label = f"fetch-alt:{alternate.get('title', '')[:50]}"
        result = runtime._load_article_cache(url, model=runtime.MODEL)
        cache_hit = result is not None
        if not cache_hit:
            try:
                result = _summarize(url, alternate.get("title") or "unknown", label)
            except Exception as error:
                return None, str(error)[:200]
            if not result.get("fetch_success", True):
                return None, str(result.get("summary") or "fetch_success=false")[:200]
            _save_cache(url, result, label)
        replacement = {key: alternate[key] for key in ("url", "title", "source_domain")}
        if alternate.get("date_published"):
            replacement["date_published"] = alternate["date_published"]
        return {
            **finding,
            **replacement,
            **result,
            "url": url,
            "cache_hit": cache_hit,
            "fetch_substituted_from": finding.get("url", ""),
            "fetch_alternate_origin": alternate.get("origin", ""),
        }, ""

    def _fetched(record: dict) -> bool:
        return bool(record.get("fetch_success", True))

    def _covered_by(record: dict, others: list[dict]) -> bool:
        return any(
            _same_story_overlap(record, other) >= PAYWALL_ALTERNATE_MIN_OVERLAP for other in others
        )

    workers = min(runtime.MAX_PARALLEL_FETCH, max(1, len(findings)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_fetch_one, findings))

        # Substitution pass: a failed primary tries another outlet's version of
        # its story, in queue order, without fetching one story twice.
        claimed = {coverage_key(finding.get("url", "")) for finding in findings}
        claimed |= {coverage_key(record.get("url", "")) for record in results if _fetched(record)}
        next_alternate = [0] * len(findings)
        tried: dict[int, list[dict]] = {}
        pending = [index for index, record in enumerate(results) if not _fetched(record)]

        # Story matching uses the queued finding: a failed fetch's title is
        # whatever the model echoed back.
        def _skip_if_covered(index: int) -> bool:
            if not _covered_by(findings[index], [other for other in results if _fetched(other)]):
                return False
            results[index]["fetch_alternate_skipped"] = "same story already fetched"
            print(f"  [alt skip] {findings[index].get('title', '')[:50]} — same story already fetched")
            return True

        for _wave in range(FETCH_ALTERNATE_LIMIT):
            jobs: list[tuple[int, dict]] = []
            deferred: list[int] = []
            for index in pending:
                if _skip_if_covered(index):
                    continue
                if _covered_by(findings[index], [findings[other] for other, _ in jobs]):
                    # A same-story item is trying an alternate this wave.
                    deferred.append(index)
                    continue
                alternates = findings[index].get("fetch_alternates") or []
                while next_alternate[index] < len(alternates):
                    alternate = alternates[next_alternate[index]]
                    next_alternate[index] += 1
                    key = coverage_key(alternate["url"])
                    if key not in claimed:
                        claimed.add(key)
                        jobs.append((index, alternate))
                        break
            if not jobs:
                pending = []
                break
            outcomes = list(pool.map(
                _fetch_alternate, [(findings[index], alternate) for index, alternate in jobs],
            ))
            pending = deferred
            for (index, alternate), (record, reason) in zip(jobs, outcomes):
                if record is not None:
                    results[index] = record
                    print(f"  [alt done] {findings[index].get('title', '')[:50]} — "
                          f"{findings[index].get('url', '')} → {alternate['url']} ({alternate.get('origin', '')})")
                else:
                    tried.setdefault(index, []).append({"url": alternate["url"], "reason": reason})
                    pending.append(index)
            pending.sort()
        # Items left after the last wave may now be covered by a substitution.
        for index in pending:
            _skip_if_covered(index)
        for index, attempts in tried.items():
            if not _fetched(results[index]):
                results[index]["fetch_alternates_tried"] = attempts
                print(f"  [alt FAIL] {findings[index].get('title', '')[:50]} — "
                      f"{len(attempts)} alternate(s) failed; story dropped")
    for record in results:
        record.pop("fetch_alternates", None)

    successful = sum(1 for result in results if result.get("fetch_success", True))
    fetch_outcome = (
        "empty" if not results
        else "degraded" if successful == 0
        else "succeeded"
    )
    fetch_reason = (
        "all fetches produced no summaries"
        if fetch_outcome == "empty"
        else "all article fetches failed"
        if fetch_outcome == "degraded"
        else None
    )
    runtime.complete_phase_json(
        state,
        "fetch-summaries",
        output_path,
        results,
        outcome=fetch_outcome,
        reason=fetch_reason,
    )
    if not results:
        runtime.write_phase_status(output_path, status="empty", reason="all fetches produced no summaries", inputs=phase_inputs)
    cache_hits = sum(1 for result in results if result.get("cache_hit"))
    print(f"  Phase 4 done: {successful}/{len(results)} fetches successful, "
          f"{cache_hits} cache hit(s), concurrency={workers}")
    return results

@runtime.track_phase_failure("judge-summaries")
def phase_5_judge_summaries(topic: dict, summaries: list[dict], run_dir: Path) -> list[dict]:
    """Phase 5: Python date validation + batched LLM judge of summary accuracy.

    1. Python validates date_confirmed against the edition date (the run directory):
       - inside the fresh window (FRESH_DAYS_BACK days before the issue date) → ok
       - older, up to 5 days → drop (Phase 1/2 misclassified it as fresh)
       - date >5 days old → auto-drop
       - date missing → targeted re-fetch for date extraction, then re-check
       - a ``date_unverified`` finding (no full research date) passes only
         when a fetched fresh date confirms it; otherwise it drops as
         ``date_unconfirmed``
    2. Surviving summaries go through batched LLM judge for faithfulness
       and completeness (date already verified, not re-checked).
    3. Python merges results.
    """
    output_path = run_dir / "05-summaries-judged.json"
    today = runtime.issue_date_for_run(run_dir)
    phase_inputs = runtime.phase_inputs(
        "judge-summaries", topic=topic,
        upstream={"summaries": runtime.canonical_fingerprint(summaries)},
        policy={
            "ranking_schema": RANKING_SCHEMA_VERSION,
            "model": runtime._effective_model(runtime.MODEL),
            "issue_date": today.isoformat(),
            "fresh_days_back": FRESH_DAYS_BACK,
        },
    )
    state, cached = runtime.begin_or_load_phase(
        run_dir, "judge-summaries", inputs=phase_inputs, artifact_path=output_path,
        schema_version=RANKING_SCHEMA_VERSION, validator=lambda value: isinstance(value, list),
    )
    if cached is not None:
        return cached

    to_judge = [s for s in summaries if s.get("fetch_success", True)]
    failed = [s for s in summaries if not s.get("fetch_success", True)]

    if not to_judge:
        print("  Phase 5: no successful fetches to judge")
        runtime.complete_phase_json(
            state,
            "judge-summaries",
            output_path,
            summaries,
            outcome="skipped",
            reason="no successful fetches to judge",
        )
        runtime.write_phase_status(output_path, status="empty", reason="no successful fetches to judge", inputs=phase_inputs)
        return summaries

    print(f"  [run ] judge_summaries — {len(to_judge)} summaries to evaluate")
    t0 = time.time()

    # ── Step 1: Python date validation ──
    # Uses date_confirmed from Phase 4's actual article fetch — an independent
    # source from Phase 1's date_published. Re-fetches only when
    # date_confirmed is missing.
    window_start = today - timedelta(days=FRESH_DAYS_BACK)
    stale_cutoff = today - timedelta(days=5)

    validated: list[dict] = []
    date_dropped: list[dict] = []
    need_refetch: list[dict] = []

    def _date_check(s: dict, confirmed: str) -> str | None:
        """Empty when ``confirmed`` is fresh, a drop issue when stale, None when unusable."""
        parsed = parse_date(confirmed)
        if parsed is None:
            return None
        d = parsed.date()
        if d > today and s.get("date_unverified"):
            # A future date is an event date, never the page's publication date.
            return None
        if date_freshness(d, today) != "stale":
            return ""
        age = (today - d).days
        if d >= stale_cutoff:
            # Phase 1/2 tagged it fresh but Phase 4's fetch shows it is older than the window
            return f"date_mismatch: tagged fresh but confirmed {confirmed} is {age}d old"
        return f"date_stale: confirmed {confirmed} is {age}d old (>5d cutoff)"

    def _drop(s: dict, issue: str) -> None:
        s["judge_verdict"] = "drop"
        s["judge_issues"] = [issue]
        date_dropped.append(s)

    def _unconfirmed(s: dict, label: str, outcome: str) -> None:
        """No usable fetched date: dated findings go to the LLM, undated ones drop."""
        if s.get("date_unverified"):
            _drop(s, "date_unconfirmed: research had no full publication date "
                     f"({s.get('date_published') or 'empty'}) and the fetched page "
                     f"confirmed none from {window_start} to {today}")
            print(f"  [done] {label} → {outcome}, date-unverified finding dropped")
        else:
            validated.append(s)
            print(f"  [done] {label} → {outcome}, passing to LLM")

    for s in to_judge:
        issue = _date_check(s, (s.get("date_confirmed") or "").strip())
        if issue is None:
            need_refetch.append(s)
        elif issue:
            _drop(s, issue)
        else:
            validated.append(s)

    # Re-fetch dates for articles where Phase 4 didn't extract one
    if need_refetch:
        print(f"  Date validation: {len(need_refetch)} article(s) need date re-fetch")
        for s in need_refetch:
            url = s.get("url", "")
            title = s.get("title", "unknown")
            label = f"date-refetch:{title[:40]}"
            print(f"  [run ] {label}")
            t_refetch = time.time()
            try:
                refetched = refetch_article_date(url, title)
            except Exception as e:
                _unconfirmed(s, label, f"failed ({e}, {time.time() - t_refetch:.0f}s)")
                continue
            elapsed = time.time() - t_refetch
            if not refetched:
                _unconfirmed(s, label, f"no date found ({elapsed:.0f}s)")
                continue
            s["date_confirmed"] = refetched
            issue = _date_check(s, refetched)
            if issue is None:
                _unconfirmed(s, label, f"{refetched} unusable ({elapsed:.0f}s)")
            elif issue:
                _drop(s, issue)
                print(f"  [done] {label} → {refetched} ({issue.split(':')[0]}, auto-dropped) ({elapsed:.0f}s)")
            else:
                validated.append(s)
                print(f"  [done] {label} → {refetched} (fresh) ({elapsed:.0f}s)")

    # Hygiene (digest-quality audit 2026-08-29): every surviving candidate must
    # carry a parseable date_confirmed. When neither Phase 4's fetch nor the
    # Phase 5 re-fetch confirms a publication date, fall back explicitly to
    # Phase 1's date_published instead of shipping null. ai-tech 08-29 shipped
    # Hunyuan Hy4 and GLM-5.3 with date_confirmed=null; priority_sort_key's
    # `date_confirmed or date_published` fallback kept ranking deterministic,
    # but the null field is a schema-hygiene gap. Date-unverified survivors
    # always carry a confirmed fresh date.
    for s in validated:
        dc = (s.get("date_confirmed") or "").strip()
        if not dc or parse_date(dc) is None:
            s["date_confirmed"] = (s.get("date_published") or "").strip()

    print(f"  Date validation: {len(validated)} pass, "
          f"{len(date_dropped)} auto-dropped (stale/mismatch/unconfirmed), "
          f"{len(need_refetch)} refetched")

    # ── Step 2: LLM judge (date pre-validated, no speculative DATE_CHECK) ──
    if validated:
        batches = batch(validated, BATCH_SIZE)
        print(f"  Batched into {len(batches)} LLM call(s) ({BATCH_SIZE}/batch)")
    else:
        batches = []

    system = (
        "You are a strict editor verifying AI-written summaries. You receive article "
        "summaries and judge whether each is accurate and faithful to what the article "
        "likely contains.\n\n"
        "NOTE: Publication dates have ALREADY been independently verified by fetching "
        "each article and extracting its visible publication date. Do NOT re-check dates.\n\n"
        "For each summary, evaluate:\n"
        "1. FAITHFULNESS: Does the summary contain plausible facts, or does it read "
        "like hallucinated/generic filler? Signs of hallucination: vague claims without "
        "specifics, details that seem wrong for the source, overly confident statements "
        "that sound made up.\n"
        "2. COMPLETENESS: Does the summary capture what the article is actually about? "
        "A summary that misses the main point is unhelpful.\n"
        "3. OVERALL: verdict = 'keep' | 'fix' (minor issues, note them) | 'drop' "
        "(unrecoverable — hallucinated, wrong, or empty)\n\n"
        "Output a JSON array of judgments wrapped in ```json fences, one per summary:\n"
        '  [{"url": "...", "verdict": "keep|fix|drop", "issues": ["issue 1", ...], '
        '"fixed_summary": "if fix, corrected summary, else empty"}, ...]\n\n'
        "Be suspicious. Summaries that sound too generic or lack specific names, "
        "numbers, or concrete claims are likely hallucinated — drop them."
    )

    all_judgments: list[dict] = []

    for batch_idx, batch_items in enumerate(batches):
        batch_json = json.dumps(batch_items, indent=2)
        user = (
            f"## Summaries to judge (batch {batch_idx + 1}/{len(batches)})\n\n"
            f"{batch_json}\n\n"
            "Judge each summary. Output a JSON array of judgments in ```json fences. "
            "Err on the side of dropping questionable summaries."
        )

        try:
            raw = runtime._call_llm_proxy(system, user, model=runtime.MODEL)
            judgments = runtime._extract_json(raw, f"judge_summaries batch {batch_idx + 1}")
            if not isinstance(judgments, list):
                judgments = [judgments]
            all_judgments.extend(judgments)
            print(f"  Batch {batch_idx + 1}: {len(judgments)} judgments received")
        except Exception as e:
            print(f"  [FAIL] judge_summaries batch {batch_idx + 1} — {e}, keeping all in batch")
            for summary in batch_items:
                all_judgments.append({"url": summary.get("url", ""), "verdict": "keep", "issues": [], "fixed_summary": ""})

    # ── Step 3: Apply judgments ──
    judged_map = {j.get("url", ""): j for j in all_judgments}
    results = []
    for s in summaries:
        url = s.get("url", "")
        # Preserve pre-set verdicts from date validation (already dropped)
        if s.get("judge_verdict"):
            results.append(s)
            continue
        j = judged_map.get(url, {})
        verdict = j.get("verdict", "keep")
        if s.get("fetch_success") is False:
            # A failed fetch is a hard drop, but record WHY so the drop is
            # auditable instead of silent (digest-quality audit 2026-08-19:
            # ai-tech shipped an empty Fresh section and 05-summaries-judged.json
            # showed fetch_success=false with empty judge_issues).
            verdict = "drop"
            issues = ["fetch_failed: article could not be fetched/summarized as confirmed"]
        else:
            issues = j.get("issues", [])
            if verdict == "fix" and j.get("fixed_summary"):
                s["summary"] = j["fixed_summary"]
        s["judge_verdict"] = verdict
        s["judge_issues"] = issues
        results.append(s)


    kept = sum(1 for r in results if r.get("judge_verdict") == "keep")
    fixed = sum(1 for r in results if r.get("judge_verdict") == "fix")
    dropped = sum(1 for r in results if r.get("judge_verdict") == "drop")
    elapsed = time.time() - t0
    print(f"  [done] judge_summaries — {kept} keep, {fixed} fix, {dropped} drop ({elapsed:.0f}s)")
    for r in results:
        if r.get("judge_verdict") in ("fix", "drop"):
            issues = "; ".join(r.get("judge_issues", ["unspecified"]))
            print(f"    {r['judge_verdict']} {r.get('title', '?')[:60]}: {issues[:120]}")

    runtime.complete_phase_json(
        state,
        "judge-summaries",
        output_path,
        results,
        outcome="empty" if not results else "succeeded",
        reason="summary judge returned no results" if not results else None,
    )
    if not results:
        runtime.write_phase_status(output_path, status="empty", reason="summary judge returned no results", inputs=phase_inputs)
    return results
