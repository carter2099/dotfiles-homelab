#!/usr/bin/env python3
"""Focused behavioral fixtures for digest dedup, cache, editorial, and rendering."""
from __future__ import annotations

import contextlib
import copy
import gzip
import io
import json
import os
import sys
import tempfile
import threading
import time
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

from daily_news import archive, attention, attention_sources, catalog, contracts, copy as copy_module, editorial, research, runtime, workflow  # noqa: E402
import jev  # noqa: E402
import digest_runner  # noqa: E402


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)

def validated_high_fields() -> dict:
    return {
        "editorial_significance": "high",
        "significance_evidence": {
            "basis": "binding_policy_or_law",
            "affected_scope": "sector",
            "impact": "A binding decision materially affects the documented sector.",
        },
        "significance_validation": {
            "status": "accepted",
            "reason": "binding_policy_or_law with sector affected scope",
        },
    }


def test_url_normalization() -> None:
    normalized = contracts.normalize_url(
        "HTTPS://www.Example.com/Case-Sensitive/?utm_source=x&b=2&a=1#fragment"
    )
    check(normalized == "example.com/Case-Sensitive?a=1&b=2", normalized)

def test_referenced_url_collection_uses_catalog_filters() -> None:
    class FakeResponse:
        text = """
        <a href="/same-site-story">same site</a>
        <a href="https://twitter.com/example/status/1">social</a>
        <a href="https://source.example/privacy">utility</a>
        <a href="https://source.example/news/verified-story?utm_source=page">source</a>
        """
        content = text.encode()

        def raise_for_status(self) -> None:
            return None

    with patch("daily_news.contracts.requests.get", return_value=FakeResponse()):
        referenced = contracts.collect_referenced_urls(
            "https://publisher.example/articles/primary"
        )

    check(
        referenced == ["source.example/news/verified-story"],
        f"referenced URLs were not filtered: {referenced!r}",
    )



def test_search_health_uses_fresh_news_path() -> None:
    """Health must exercise the time-filtered news path used for discovery."""
    class FakeResponse:
        def __init__(self, results: list[dict]) -> None:
            self._results = results

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {
                "results": self._results,
                "unresponsive_engines": [["startpage news", "Suspended: CAPTCHA"]],
            }

    class FakeCompleted:
        stdout = ""
        stderr = "ERROR:searx.engines one recent engine failure\n"

    request: dict = {}

    def fresh_get(url, params=None, timeout=None):
        request.update({"url": url, "params": params, "timeout": timeout})
        return FakeResponse([{"engines": ["bing news", "reuters"]}])

    with tempfile.TemporaryDirectory() as temporary, \
         patch("daily_news.runtime.requests.get", side_effect=fresh_get), \
         patch("daily_news.runtime.subprocess.run", return_value=FakeCompleted()), \
         patch("daily_news.runtime.HEALTH_LOG_PATH", Path(temporary) / "health.jsonl"):
        status = runtime.check_search_health("test-fresh")

    check(request["params"]["categories"] == "news", request)
    check(request["params"]["time_range"] == "day", request)
    check(request["params"]["language"] == "en", request)
    check(status["engines_working"] == ["bing news", "reuters"], status)
    check(status["recent_errors"] == 1, status)
    check(status["ok"], status)

    with tempfile.TemporaryDirectory() as temporary, \
         patch("daily_news.runtime.requests.get", return_value=FakeResponse([])), \
         patch("daily_news.runtime.subprocess.run", return_value=FakeCompleted()), \
         patch("daily_news.runtime.HEALTH_LOG_PATH", Path(temporary) / "health.jsonl"):
        empty_status = runtime.check_search_health("test-empty")

    check(empty_status["recommendation"] == "warn", empty_status)
    check(not empty_status["ok"], empty_status)


def test_tool_omp_uses_digest_specific_config() -> None:
    """Tool-using digest calls must not alter every headless OMP consumer."""
    class FakeCompleted:
        returncode = 0
        stdout = "ok"
        stderr = ""

    with patch("daily_news.runtime._effective_model", return_value="provider/model"), \
         patch("daily_news.runtime.subprocess.run", return_value=FakeCompleted()) as run:
        result = runtime._call_omp_p("search once", append_system="system")

    command = run.call_args.args[0]
    config_index = command.index("--config") + 1
    check(command[config_index] == str(runtime.DIGEST_OMP_CONFIG), command)
    check("headless-override.yml" not in command[config_index], command)
    check(result == "ok", result)


def test_research_prompts_do_not_request_article_reads() -> None:
    for topic_name, topic in catalog.TOPICS.items():
        for angle in topic["research_angles"]:
            prompt_text = angle["prompt"].lower()
            label = f"{topic_name}/{angle['id']}"
            check("web_fetch" not in prompt_text, f"{label} requests unavailable web_fetch")
            check("use read" not in prompt_text, f"{label} reads articles during discovery")


def test_test_mode_isolates_mutable_shared_state() -> None:
    with tempfile.TemporaryDirectory() as temporary, patch.multiple(
        runtime,
        TEST_MODE=False,
        ARTICLE_CACHE_DIR=Path("/production/article-cache"),
        ATTENTION_SNAPSHOT_DIR=Path("/production/attention-snapshot"),
        ATTENTION_ARCHIVE_DIR=Path("/production/attention"),
        HEALTH_LOG_PATH=Path("/production/search-health.log"),
        ATTENTION_HEALTH_LOG_PATH=Path("/production/attention-health.log"),
    ):
        root = Path(temporary)
        runtime.configure_test_mode(root)
        check(runtime.TEST_MODE, "test mode was not enabled")
        check(
            runtime.ARTICLE_CACHE_DIR == root / ".article-cache",
            "test article cache escaped the test root",
        )
        check(
            runtime.ATTENTION_SNAPSHOT_DIR == root / ".attention-snapshot",
            "test attention snapshot escaped the test root",
        )
        check(
            runtime.ATTENTION_ARCHIVE_DIR == root / "news" / "attention",
            "test attention archive escaped the test root",
        )
        check(
            runtime.HEALTH_LOG_PATH == root / ".search-health.log",
            "test health log escaped the test root",
        )
        check(
            runtime.ATTENTION_HEALTH_LOG_PATH == root / ".attention-health.log",
            "test attention health log escaped the test root",
        )


def test_attention_health_monitors_source_availability_and_jev() -> None:
    """Attention health records snapshot source availability, match rate, and Jev status."""
    artifact = {
        "schema_version": 7,
        "provider": "Daily News attention snapshot",
        "snapshot": {"id": "abc", "sources": {
            "gkg": {"status": "ok"}, "hn": {"status": "ok"}, "panel": {"status": "ok"},
            "jetstream": {"status": "unavailable"}, "techmeme": {"status": "skipped"},
        }},
        "jev": {"status": "ok", "requests": 4, "input_tokens": 900, "failures": 0},
        "observations": [
            {"title": "loud", "attention": {"status": "ok"}},
            {"title": "quiet", "attention": {"status": "no_matches"}},
        ],
    }
    with tempfile.TemporaryDirectory() as temporary, patch(
        "daily_news.runtime.ATTENTION_HEALTH_LOG_PATH",
        Path(temporary) / "attention-health.log",
    ) as log_path:
        status = runtime.check_attention_health(artifact, label="test")
        check(status["ok"] and status["recommendation"] == "ok", status)
        check(status["source_availability"] == 0.75, status)
        check(status["matched"] == 1 and status["no_matches"] == 1 and status["match_rate"] == 0.5, status)
        check(status["window_availability"] == 0.75, status)
        lines = log_path.read_text().splitlines()
        check(len(lines) == 1 and json.loads(lines[0])["kind"] == "attention", lines)

    degraded = {**artifact, "snapshot": {"id": "def", "sources": {
        "gkg": {"status": "unavailable"}, "hn": {"status": "unavailable"}, "panel": {"status": "ok"},
    }}}
    prior = {"kind": "attention", "timestamp": "2026-09-24T06:00:00+00:00", "source_availability": 0.2,
             "recommendation": "warn", "ok": False}
    with tempfile.TemporaryDirectory() as temporary, patch(
        "daily_news.runtime.ATTENTION_HEALTH_LOG_PATH",
        Path(temporary) / "attention-health.log",
    ) as log_path:
        log_path.write_text(json.dumps(prior) + "\n")
        status = runtime.check_attention_health(degraded, label="degraded")
        check(not status["ok"] and status["recommendation"] == "warn", status)
        check(status["window_availability"] == round((1 / 3 + 0.2) / 2, 3), status)
        check(status["degradation"] == {"sources": True, "persistent_sources": [], "jev": False}, status)
        jev_down = runtime.check_attention_health(
            {**artifact, "jev": {"status": "degraded"}}, label="jev")
        check(jev_down["degradation"]["jev"], jev_down)

    # One source incomplete in every run of the window is flagged even though availability stays high.
    panel_down = {**artifact, "snapshot": {"id": "p", "sources": {
        "gkg": {"status": "ok"}, "hn": {"status": "ok"}, "jetstream": {"status": "ok"},
        "mastodon": {"status": "ok"}, "panel": {"status": "partial"},
    }}}
    with tempfile.TemporaryDirectory() as temporary, patch(
        "daily_news.runtime.ATTENTION_HEALTH_LOG_PATH",
        Path(temporary) / "attention-health.log",
    ):
        for run in range(runtime.ATTENTION_HEALTH_WINDOW_RUNS):
            status = runtime.check_attention_health(panel_down, label=f"run-{run}")
            last = run == runtime.ATTENTION_HEALTH_WINDOW_RUNS - 1
            check(status["persistent_source_failures"] == (["panel"] if last else []), (run, status))
        check(status["recommendation"] == "warn" and status["window_availability"] == 0.8, status)


def test_article_cache_contract() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        cache_dir = Path(temporary)
        now = datetime(2026, 8, 10, 12, tzinfo=timezone.utc)
        result = {
            "title": "Cached title",
            "url": "https://example.com/story",
            "summary": "Cached factual summary.",
            "fetch_success": True,
        }
        runtime._save_article_cache(
            "https://example.com/story?utm_source=test",
            result,
            model=runtime.MODEL,
            cache_dir=cache_dir,
            now=now,
        )
        hit = runtime._load_article_cache(
            "https://www.example.com/story",
            model=runtime.MODEL,
            cache_dir=cache_dir,
            now=now + timedelta(hours=1),
        )
        check(hit == result, f"cache hit={hit!r}")
        wrong_model = runtime._load_article_cache(
            "https://example.com/story",
            model=runtime.MODEL_FALLBACK,
            cache_dir=cache_dir,
            now=now + timedelta(hours=1),
        )
        check(wrong_model is None, "cache crossed model contract")
        stale = runtime._load_article_cache(
            "https://example.com/story",
            model=runtime.MODEL,
            cache_dir=cache_dir,
            now=now + timedelta(hours=25),
        )
        check(stale is None, "stale cache entry was reused")
        removed = runtime._prune_article_cache(
            cache_dir=cache_dir, now=now + timedelta(hours=25)
        )
        check(removed == 1, f"expired cache entries removed={removed}")
        check(not list(cache_dir.glob("*.json")), "expired cache file remained")


def test_cross_topic_dedup_precedes_fetch_queue() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "ai-tech" / "2026-08-10"
        run_dir.mkdir(parents=True)
        other_category = catalog.TOPICS["gaming"]["category"]
        other_dir = root / other_category / "2026-08-10"
        other_dir.mkdir(parents=True)
        duplicate = "https://example.com/shared?utm_source=gaming"
        (other_dir / "06-curated.json").write_text(json.dumps({
            "fresh": [{"url": duplicate}],
        }))
        fresh = [
            {
                "title": "Duplicate",
                "url": "https://www.example.com/shared",
                "editorial_significance": "high",
                "date_published": "2026-08-10",
            },
            {
                "title": "Unique",
                "url": "https://example.com/unique",
                "editorial_significance": "medium",
                "date_published": "2026-08-10",
            },
        ]
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["ai-tech"], fresh, run_dir)
        check([item["title"] for item in queue] == ["Unique"], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        check(len(artifact["cross_topic_rejected"]) == 1, "skip was not audited")


def test_cross_topic_same_event_referenced_url_dedup() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "ai-tech" / "2026-08-26"
        run_dir.mkdir(parents=True)
        other = root / catalog.TOPICS["gaming"]["category"] / "2026-08-26"
        other.mkdir(parents=True)
        (other / "06-curated.json").write_text(json.dumps({
            "fresh": [{
                "url": "https://techcrunch.com/2026/08/25/openai-jalapeno-chip",
            }],
        }))
        (other / "referenced-urls.json").write_text(json.dumps({
            "schema_version": catalog.REFERENCED_URLS_SCHEMA_VERSION,
            "generated_at": "2026-08-27T00:00:00+00:00",
            "stories": [{
                "url": "https://techcrunch.com/2026/08/25/openai-jalapeno-chip",
                "referenced_urls": [
                    "https://openai.com/index/jalapeno-inference-chip/",
                ],
            }],
        }))
        fresh = [
            {
                "title": "Same event via source page",
                "url": "https://openai.com/index/jalapeno-inference-chip/",
                "editorial_significance": "high",
                "date_published": "2026-08-25",
            },
            {
                "title": "Unique story",
                "url": "https://example.com/unique",
                "editorial_significance": "medium",
                "date_published": "2026-08-25",
            },
        ]
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["ai-tech"], fresh, run_dir)
        check(
            [item["title"] for item in queue] == ["Unique story"],
            f"queue={queue!r}",
        )
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        check(
            len(artifact["cross_topic_rejected"]) == 1,
            "same-event source-page URL not blocked",
        )


def test_rank_resume_fingerprint_includes_cross_topic_urls() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / catalog.TOPICS["ai-tech"]["category"] / "2026-08-26"
        run_dir.mkdir(parents=True)
        candidate = {
            "title": "Shared event",
            "url": "https://example.com/shared-event",
            "editorial_significance": "medium",
            "date_published": "2026-08-26",
        }
        with patch.object(runtime, "DIGESTS_DIR", root):
            first = research.phase_3_rank(
                catalog.TOPICS["ai-tech"], [copy.deepcopy(candidate)], run_dir,
            )
            check(len(first) == 1, first)

            other_dir = (
                root
                / catalog.TOPICS["gaming"]["category"]
                / run_dir.name
            )
            other_dir.mkdir(parents=True)
            (other_dir / "06-curated.json").write_text(json.dumps({
                "fresh": [{"url": candidate["url"]}],
            }))
            second = research.phase_3_rank(
                catalog.TOPICS["ai-tech"], [copy.deepcopy(candidate)], run_dir,
            )
        check(not second, "rank reused cache after cross-topic URL set changed")


def test_phase_two_cross_day_dedup_window_contract() -> None:
    """Fresh-window findings reach the judge; older findings are stale.

    A finding published before yesterday (here three days ago) never reaches
    the LLM judge and never comes back as a story.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        today_date = datetime.now(timezone.utc).date()
        today = today_date.isoformat()
        run_dir = root / "ai-tech" / today
        run_dir.mkdir(parents=True)
        finding = {
            "title": "Fresh verified event",
            "url": "https://example.com/fresh-event",
            "source_domain": "example.com",
            "date_published": today,
            "summary": "A source-grounded event occurred today.",
            "category": "Research",
            "editorial_significance": "medium",
            "event": "Fresh verified event occurs",
            "event_terms": ["Fresh verified", "event occurs"],
        }
        older = {
            **finding,
            "title": "Three-day-old event",
            "url": "https://example.com/older-event",
            "date_published": (today_date - timedelta(days=3)).isoformat(),
            "event": "Three-day-old event occurs",
            "event_terms": ["Three-day-old", "older event"],
        }
        judged = {
            "approved": [finding],
            "rejected": [],
        }
        with patch(
            "daily_news.runtime._call_llm_proxy",
            return_value=json.dumps(judged),
        ) as call:
            fresh = research.phase_2_judge_research(
                catalog.TOPICS["ai-tech"],
                [copy.deepcopy(finding), copy.deepcopy(older)],
                run_dir,
            )
        check(catalog.CROSS_DAY_DEDUP_DAYS == 5, catalog.CROSS_DAY_DEDUP_DAYS)
        check([item["title"] for item in fresh] == ["Fresh verified event"], fresh)
        check(
            not any(older["url"] in str(args) for args in call.call_args_list),
            "a finding published before the fresh window reached the judge",
        )

        stale_dir = root / "stale" / "ai-tech" / today
        stale_dir.mkdir(parents=True)
        with patch("daily_news.runtime._call_llm_proxy") as call:
            stale_only = research.phase_2_judge_research(
                catalog.TOPICS["ai-tech"], [copy.deepcopy(older)], stale_dir,
            )
        check(stale_only == [], stale_only)
        check(not call.called, "a stale-only batch reached the LLM judge")
        artifact = json.loads((stale_dir / "02-research-judged.json").read_text())
        check(artifact["fresh"] == [] and artifact["status"] == "empty", artifact)
        check(artifact["pre_filter"]["too_old"] == 1, artifact["pre_filter"])
        check([entry["url"] for entry in artifact["pre_filter_dropped"]] == [older["url"]],
              artifact["pre_filter_dropped"])


def test_phase_two_forwards_undated_findings_for_confirmation() -> None:
    """Empty and month-only research dates reach the judge as date-unverified.

    Regression for 2026-10-18 gaming: 11 of 18 raw findings (VALORANT
    Champions final, the official Steam Next Fest page) had empty or "2026-10"
    dates and were silently dropped as too old, leaving the section empty.
    """
    with tempfile.TemporaryDirectory() as temporary:
        today_date = datetime.now(timezone.utc).date()
        run_dir = Path(temporary) / "gaming-digest" / today_date.isoformat()
        run_dir.mkdir(parents=True)
        base = {
            "source_domain": "example.com", "summary": "A source-grounded event.",
            "category": "Esports", "editorial_significance": "high",
        }
        undated = {**base, "title": "VALORANT Champions final", "url": "https://example.com/vct-final",
                   "date_published": "", "event": "VALORANT Champions final decided"}
        month_only = {**base, "title": "Steam Next Fest opens", "url": "https://example.com/next-fest",
                      "date_published": today_date.strftime("%Y-%m"), "event": "Steam Next Fest opens"}
        older = {**base, "title": "Old studio news", "url": "https://example.com/old",
                 "date_published": (today_date - timedelta(days=3)).isoformat(), "event": "Old news"}

        def approve_all(system: str, user: str, model: str | None = None) -> str:
            start = user.index("## Findings to evaluate")
            items = json.loads(user[user.index("[", start):user.index("\n\nEvaluate each finding")])
            return json.dumps({"approved": items, "rejected": []})

        with patch("daily_news.runtime._call_llm_proxy", side_effect=approve_all) as call:
            fresh = research.phase_2_judge_research(
                catalog.TOPICS["gaming"], copy.deepcopy([undated, month_only, older]), run_dir,
            )
        check(sorted(item["url"] for item in fresh) == sorted([undated["url"], month_only["url"]]), fresh)
        check(all(item.get("date_unverified") is True and item.get("date_tag") == "unverified"
                  for item in fresh), fresh)
        check(not any(older["url"] in str(args) for args in call.call_args_list),
              "a finding published before the fresh window reached the judge")
        artifact = json.loads((run_dir / "02-research-judged.json").read_text())
        check(artifact["pre_filter"] == {
            "too_old": 1, "undated_forwarded": 1, "partial_date_forwarded": 1,
            "already_covered_previous_day": 0,
        }, artifact["pre_filter"])
        check([(entry["url"], entry["reason"]) for entry in artifact["pre_filter_dropped"]]
              == [(older["url"], "too_old")], artifact["pre_filter_dropped"])


def test_recent_coverage_ledger_blocks_other_section_repeats() -> None:
    """A story any section covered recently cannot re-enter another section.

    Regression for 2026-09-16/17: Salesforce's AIforce release ran in AI & Tech
    and again the next day in Agents because each section only read its own
    history. Canonical story URLs and recorded referenced URLs both count.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        today = "2026-09-17"
        run_dir = root / catalog.TOPICS["agentic-platform"]["category"] / today
        run_dir.mkdir(parents=True)
        prior = root / catalog.TOPICS["ai-tech"]["category"] / "2026-09-16"
        prior.mkdir(parents=True)
        aiforce = (
            "https://www.salesforce.com/ap/news/press-releases/2026/09/16/"
            "sg-salesforce-unveils-aiforce/?bc=OTH&utm_source=newsletter"
        )
        (prior / "06-curated.json").write_text(json.dumps({
            "fresh": [{"url": aiforce}],
        }))
        (prior / "referenced-urls.json").write_text(json.dumps({
            "schema_version": catalog.REFERENCED_URLS_SCHEMA_VERSION,
            "generated_at": "2026-09-16T08:00:00+00:00",
            "stories": [{
                "url": aiforce,
                "referenced_urls": ["https://investor.salesforce.com/aiforce-release"],
            }],
        }))
        # A category whose run directory was already cleaned still counts
        # through its archived Markdown summary.
        world_dir = root / catalog.TOPICS["world"]["category"]
        world_dir.mkdir(parents=True)
        (world_dir / "2026-09-14.md").write_text(
            "## Fresh\n- [Older world story](https://example.org/world/older-story/)\n"
        )
        # Coverage outside the window is not blocked.
        stale = root / catalog.TOPICS["gaming"]["category"] / "2026-09-10"
        stale.mkdir(parents=True)
        (stale / "06-curated.json").write_text(json.dumps({
            "fresh": [{"url": "https://example.net/outside-window"}],
        }))

        def finding(title: str, url: str) -> dict:
            return {
                "title": title,
                "url": url,
                "source_domain": "example.com",
                "date_published": today,
                "summary": f"{title} summary.",
                "category": "Platforms",
                "editorial_significance": "medium",
                "event": title,
                "event_terms": [title, "event"],
            }

        findings = [
            finding(
                "Salesforce unveils AIforce",
                "https://salesforce.com/ap/news/press-releases/2026/09/16/"
                "sg-salesforce-unveils-aiforce?bc=OTH",
            ),
            finding("AIforce investor release", "https://investor.salesforce.com/aiforce-release/"),
            finding("Older world story", "https://www.example.org/world/older-story"),
            finding("Outside window story", "https://example.net/outside-window"),
            finding("Genuinely new agent story", "https://example.com/new-agent-story"),
        ]
        with patch(
            "daily_news.runtime._call_llm_proxy",
            return_value=json.dumps({"approved": copy.deepcopy(findings), "rejected": []}),
        ):
            fresh = research.phase_2_judge_research(
                catalog.TOPICS["agentic-platform"], copy.deepcopy(findings), run_dir,
            )
        check(
            sorted(item["title"] for item in fresh)
            == ["Genuinely new agent story", "Outside window story"],
            f"recently covered stories re-entered another section: {fresh!r}",
        )


def test_recent_coverage_blocks_same_event_from_new_outlet() -> None:
    """Another outlet's report of a recently covered event cannot re-enter.

    Regression for 2026-10-09/10: AI & Tech ran Google's Gemini agent launch
    (TechCrunch); the next day Agents led with it via dataconomy, a URL no
    artifact held. Phase 2b's Jev-"same" rows for it carried covered URLs.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        today = "2026-10-10"
        run_dir = root / catalog.TOPICS["agentic-platform"]["category"] / today
        run_dir.mkdir(parents=True)
        prior = root / catalog.TOPICS["ai-tech"]["category"] / "2026-10-09"
        prior.mkdir(parents=True)
        techcrunch = "https://techcrunch.com/2026/10/08/google-brings-agentic-ai-to-gemini-starting-with-businesses/"
        sibling = "https://9to5google.com/2026/10/08/gemini-agent-google-cloud/"
        blog = "https://cloud.google.com/blog/products/ai-machine-learning/welcome-to-gemini-at-work-2026"
        (prior / "06-curated.json").write_text(json.dumps({"fresh": [{
            "url": techcrunch,
            "attention": {"status": "ok", "evidence": {
                "same_event_urls": [{"url": sibling, "domain": "9to5google.com",
                                     "title": "Gemini agent", "source": "panel"}],
                "same_event_keys": ["neowin.net/news/google-gemini-agent-for-work"],
            }},
        }]}))
        (prior / "referenced-urls.json").write_text(json.dumps({
            "schema_version": catalog.REFERENCED_URLS_SCHEMA_VERSION,
            "generated_at": "2026-10-09T08:00:00+00:00",
            "stories": [{"url": techcrunch, "referenced_urls": [blog]}],
        }))
        # Today, World already selected a story another candidate's evidence names.
        world_today = root / catalog.TOPICS["world"]["category"] / today
        world_today.mkdir(parents=True)
        (world_today / "06-curated.json").write_text(json.dumps({
            "fresh": [{"url": "https://www.cnbc.com/2026/10/10/trump-putin-russian-diesel.html"}],
        }))

        ledger = contracts.load_recent_coverage_ledger(root, date(2026, 10, 10), research.CROSS_DAY_DEDUP_DAYS)
        check(contracts.coverage_key(sibling) in ledger, sorted(ledger))
        check("neowin.net/news/google-gemini-agent-for-work" in ledger, sorted(ledger))

        def candidate(title: str, url: str, keys: list[str]) -> dict:
            return {
                "title": title, "url": url, "editorial_significance": "high", "date_published": "2026-10-09",
                "attention": {"status": "ok", "evidence": {"same_event_keys": keys}},
            }

        dataconomy = "https://dataconomy.com/2026/10/09/google-unveils-unified-gemini-ai-agent"
        fresh = [
            candidate("Google unveils unified Gemini AI agent", dataconomy, [
                contracts.coverage_key(dataconomy), contracts.coverage_key(blog),
            ]),
            candidate("Diesel deal reaction", "https://example.com/2026/10/10/diesel-deal-reaction",
                      ["cnbc.com/2026/10/10/trump-putin-russian-diesel.html"]),
            candidate("Genuinely new agent story", "https://example.com/new-agent-story",
                      ["example.com/new-agent-story", "other.example/2026/10/10/new-agent-coverage"]),
        ]
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["agentic-platform"], fresh, run_dir)
        check([item["title"] for item in queue] == ["Genuinely new agent story"], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        rejected = {entry["url"]: entry for entry in artifact["recent_coverage_rejected"]}
        check(rejected[dataconomy]["matched_keys"] == [contracts.coverage_key(blog)], rejected)
        check("previous" in rejected[dataconomy]["rejection_reason"], rejected)
        diesel = rejected["https://example.com/2026/10/10/diesel-deal-reaction"]
        check("another digest today" in diesel["rejection_reason"], diesel)
        check(len(rejected) == 2, rejected)


def test_cross_topic_blocks_earlier_sections_same_event_evidence() -> None:
    """A later section cannot rerun an event another section picked today.

    Regression for 2026-10-13/14: AI Hardware ran Microsoft's Maia 300 (CNBC)
    and Apple HomeView (Forbes); World then ran each via another outlet. The two
    picks' URLs never matched, but their Phase 2b same-event keys overlapped.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        today = "2026-10-13"
        hardware = root / catalog.TOPICS["ai-hardware"]["category"] / today
        hardware.mkdir(parents=True)
        cnbc = "https://www.cnbc.com/2026/10/12/microsoft-homegrown-ai-chips-maia-300.html"
        neowin = "https://www.neowin.net/news/microsoft-unveils-maia-300/"
        (hardware / "06-curated.json").write_text(json.dumps({"fresh": [{
            "url": cnbc,
            "attention": {"status": "ok", "evidence": {
                "same_event_urls": [{"url": neowin, "domain": "neowin.net",
                                     "title": "Maia 300", "source": "panel"}],
                "same_event_keys": ["hpcwire.com/2026/10/12/microsoft-maia-300-inference"],
            }},
        }]}))
        run_dir = root / catalog.TOPICS["world"]["category"] / today
        run_dir.mkdir(parents=True)
        blocked = contracts.load_cross_topic_urls(catalog.TOPICS["world"], run_dir, digests_dir=root)
        check({contracts.coverage_key(cnbc), contracts.coverage_key(neowin),
               "hpcwire.com/2026/10/12/microsoft-maia-300-inference"} <= blocked, sorted(blocked))

        upi = "https://www.upi.com/Science_News/2026/10/12/microsoft-azure-maia-300/"
        fresh = [
            {"title": "Microsoft announces new AI chip Azure Maia 300", "url": upi,
             "editorial_significance": "high", "date_published": "2026-10-12",
             "attention": {"status": "ok", "evidence": {"same_event_keys": [
                 contracts.coverage_key(upi), "hpcwire.com/2026/10/12/microsoft-maia-300-inference"]}}},
            {"title": "Unrelated world story", "url": "https://example.com/2026/10/12/world-story",
             "editorial_significance": "high", "date_published": "2026-10-12",
             "attention": {"status": "ok", "evidence": {"same_event_keys": [
                 "example.com/2026/10/12/world-story"]}}},
        ]
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["world"], fresh, run_dir)
        check([item["title"] for item in queue] == ["Unrelated world story"], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == upi and "another digest today" in rejected["rejection_reason"], rejected)


def test_recent_publication_blocks_same_event_without_shared_keys() -> None:
    """A published event cannot return the next day under unrelated URL keys.

    Regression for 2026-10-16/17: AI & Tech ran the ChatGPT Chrome-extension
    tab-control launch (The Verge); World ran it the next day via the-decoder.
    The two stories' same-event keys shared no entry.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        today = "2026-10-17"
        run_dir = root / catalog.TOPICS["world"]["category"] / today
        run_dir.mkdir(parents=True)
        verge = "https://www.theverge.com/news/ai/chatgpt-chrome-extension-tabs-agent"
        published = root / "news" / "publications" / "2026-10-16"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['ai-tech']['web_slug']}.json").write_text(json.dumps({
            "status": "published",
            "fresh": [
                {"title": "ChatGPT's Chrome extension can now read your open tabs and control them",
                 "event": "OpenAI's ChatGPT Chrome extension gains access to open tabs and agentic tab control",
                 "url": verge, "editorial_significance": "medium", "date_published": "2026-10-16",
                 "attention": {"status": "ok", "evidence": {
                     "same_event_keys": ["engadget.com/ai/chatgpt-chrome-tabs"]}}},
                {"title": "Senate passes stopgap funding bill",
                 "event": "US Senate passes a stopgap government funding bill",
                 "url": "https://example.com/2026/10/16/stopgap", "editorial_significance": "high",
                 "date_published": "2026-10-16"},
            ],
        }))
        decoder = "https://the-decoder.com/openai-chatgpt-chrome-extension-tabs-work-mode/"
        fresh = [
            {"title": "OpenAI's ChatGPT Chrome extension now reads your tabs and works in them",
             "event": "OpenAI adds tab-reading and agentic Work mode to ChatGPT Chrome extension",
             "url": decoder, "editorial_significance": "high", "date_published": "2026-10-16",
             "attention": {"status": "ok", "evidence": {"same_event_keys": [
                 contracts.coverage_key(decoder), "testingcatalog.com/chatgpt-work-mode"]}}},
            {"title": "OpenAI signs data center power deal in Norway",
             "event": "OpenAI agrees a hydropower supply deal for a Norwegian data center",
             "url": "https://example.com/2026/10/16/openai-norway-power", "editorial_significance": "high",
             "date_published": "2026-10-16",
             "attention": {"status": "ok", "evidence": {"same_event_keys": [
                 "example.com/2026/10/16/openai-norway-power"]}}},
        ]
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["world"], fresh, run_dir)
        check([item["url"] for item in queue] == ["https://example.com/2026/10/16/openai-norway-power"],
              f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == decoder, rejected)
        check(rejected["matched_keys"] == [contracts.coverage_key(verge)], rejected)
        check(rejected["matched_story"]["url"] == verge, rejected)
        check("previous" in rejected["rejection_reason"], rejected)


def test_roundup_evidence_key_does_not_bridge_distinct_events() -> None:
    """A roundup that is Jev-"same" to two events does not make one a repeat of the other.

    Regression for 2026-12-11/12 Gaming: an Economic Times Game Awards winners
    roundup, stored as a same-event key of the 12-11 winners story, rejected the
    separate Witcher 4 reveal, which was then never published.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        today = "2026-12-12"
        run_dir = root / catalog.TOPICS["gaming"]["category"] / today
        run_dir.mkdir(parents=True)
        roundup = "economictimes.indiatimes.com/news/the-game-awards-2026-winners-full-list/articleshow/1"
        winners = "https://www.polygon.com/game-awards-2026-winners-clair-obscur-goty"
        winners_story = {
            "title": "The Game Awards 2026 winners: Clair Obscur Expedition 33 takes Game of the Year",
            "event": "Clair Obscur Expedition 33 wins Game of the Year at The Game Awards 2026",
            "url": winners, "editorial_significance": "high", "date_published": "2026-12-11",
            "attention": {"status": "ok", "evidence": {"same_event_keys": [roundup]}},
        }
        curated = root / catalog.TOPICS["gaming"]["category"] / "2026-12-11"
        curated.mkdir(parents=True)
        (curated / "06-curated.json").write_text(json.dumps({"fresh": [winners_story]}))
        published = root / "news" / "publications" / "2026-12-11"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['gaming']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [winners_story],
        }))
        witcher = "https://wccftech.com/the-witcher-4-tga-2026-trailer-lady-gaga-2028/"
        repeat = "https://example.com/2026/12/11/clair-obscur-sweeps-ceremony"
        fresh = [
            {"title": "The Witcher 4 trailer casts Lady Gaga as Aurelia, targets 2028",
             "event": "CD Projekt Red reveals The Witcher 4 trailer with Lady Gaga, aiming for 2028",
             "event_terms": ["The Witcher 4", "Lady Gaga", "Aurelia"],
             "url": witcher, "editorial_significance": "high", "date_published": "2026-12-12",
             "attention": {"status": "ok", "evidence": {"same_event_keys": [
                 contracts.coverage_key(witcher), roundup]}}},
            {"title": "Clair Obscur sweeps the ceremony",
             "event": "Sandfall's Clair Obscur collects nine trophies",
             "event_terms": ["Clair Obscur", "Sandfall"],
             "url": repeat, "editorial_significance": "high", "date_published": "2026-12-11",
             "attention": {"status": "ok", "evidence": {"same_event_keys": [
                 contracts.coverage_key(repeat), roundup]}}},
        ]
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["gaming"], fresh, run_dir)
        check([item["url"] for item in queue] == [witcher], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == repeat, rejected)
        (ignored,) = artifact["recent_coverage_bridge_ignored"]
        check(ignored["url"] == witcher and ignored["ignored_key"] == roundup, ignored)


def test_evidence_key_rejects_restated_event_with_new_rare_term() -> None:
    """A shared evidence key still rejects a re-report that adds one new rare detail.

    Regression for 2026-12-16/17 AI & Tech: Trump's G20 "globalist regime" AI
    remarks ran from the Guardian, then again from Gizmodo with the summit
    declaration's "voluntary cooperation" wording; the shared businesstimes
    evidence key was ignored because the Guardian story never named that term.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        today = "2026-12-17"
        run_dir = root / catalog.TOPICS["ai-tech"]["category"] / today
        run_dir.mkdir(parents=True)
        bridge = "businesstimes.com.sg/international/global/trump-tells-g20-us-rejects-global-ai-regime"
        guardian = "https://www.theguardian.com/us-news/2026/dec/16/trump-g20-ai-globalist-regime"
        guardian_story = {
            "title": "Trump tells G20 the US 'totally rejects' a globalist regime to restrict AI",
            "event": "Trump tells the G20 summit the US totally rejects a globalist regime to "
                     "over-regulate AI, saying guardrails depend on China",
            "url": guardian, "editorial_significance": "high", "date_published": "2026-12-16",
            "attention": {"status": "ok", "evidence": {"same_event_keys": [bridge]}},
        }
        curated = root / catalog.TOPICS["ai-tech"]["category"] / "2026-12-16"
        curated.mkdir(parents=True)
        (curated / "06-curated.json").write_text(json.dumps({"fresh": [guardian_story]}))
        published = root / "news" / "publications" / "2026-12-16"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['ai-tech']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [guardian_story],
        }))
        gizmodo = "https://gizmodo.com/trump-g20-totally-rejects-globalist-ai-regime-voluntary-cooperation"
        other = "https://example.com/2026/12/17/openai-norway-power"
        fresh = [
            {"title": "Trump says US 'totally rejects' globalist AI regime as G20 backs "
                      "voluntary cooperation",
             "event": "Trump tells G20 leaders the US rejects a globalist regime to restrict AI "
                      "while the declaration urges voluntary cooperation",
             "event_terms": ["voluntary cooperation", "G20 declaration"],
             "url": gizmodo, "editorial_significance": "high", "date_published": "2026-12-17",
             "attention": {"status": "ok", "evidence": {"same_event_keys": [
                 contracts.coverage_key(gizmodo), bridge]}}},
            {"title": "OpenAI signs data center power deal in Norway",
             "event": "OpenAI agrees a hydropower supply deal for a Norwegian data center",
             "url": other, "editorial_significance": "high", "date_published": "2026-12-17",
             "attention": {"status": "ok", "evidence": {"same_event_keys": [
                 contracts.coverage_key(other)]}}},
        ]
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["ai-tech"], fresh, run_dir)
        check([item["url"] for item in queue] == [other], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == gizmodo and rejected["matched_keys"] == [bridge], rejected)
        check(artifact["recent_coverage_bridge_ignored"] == [],
              artifact["recent_coverage_bridge_ignored"])


def test_cross_day_wording_dedup_keeps_new_events_in_continuing_topics() -> None:
    """Cross-day headline matching rejects re-publications, not new developments.

    Regression for 2026-10-20 World: AP's "Justice Department charges more than
    2 dozen in California sweep" (charges filed 10-19) was rejected as the
    10-15 story on DOJ threats against California election officials through
    shared topic words. The 10-18 AI & Tech re-run of the 10-17 Replit/Anthropic
    story under a moved TechCrunch slug must still be rejected.
    """
    from news_publish import _frequency_of, _same_event

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        publications = root / "news" / "publications"
        threats = {
            "title": "Trump administration escalates voter roll fight with threats against "
                     "California election officials",
            "event": "Justice Department threatens California election officials over alleged "
                     "noncitizens on Los Angeles voter rolls",
            "url": "https://www.cnn.com/2026/10/14/politics/justice-department-threats-california-election-officials",
            "editorial_significance": "high", "date_published": "2026-10-14",
        }
        replit = {
            "title": "Replit is no longer working with Anthropic, CEO says",
            "event": "Replit CEO Amjad Masad says Replit has stopped working with Anthropic "
                     "and moved to OpenAI models",
            "url": "https://techcrunch.com/2026/10/16/replit-is-no-longer-working-with-anthropic-ceo-says",
            "editorial_significance": "high", "date_published": "2026-10-16",
        }
        for day, slug, story in (("2026-10-15", "world", threats), ("2026-10-17", "ai-tech", replit)):
            (publications / day).mkdir(parents=True)
            (publications / day / f"{catalog.TOPICS[slug]['web_slug']}.json").write_text(json.dumps({
                "status": "published", "fresh": [story],
            }))

        charges = {
            "title": "Justice Department charges more than 2 dozen in California sweep targeting "
                     "alleged noncitizen voters",
            "event": "DOJ charges 28 people in California over alleged noncitizen voting and seeks "
                     "to have flagged ballots set aside",
            "url": "https://wire.example/article/california-noncitizen-voting-charges",
            "editorial_significance": "high", "date_published": "2026-10-19",
        }
        check(_same_event(threats, charges, _frequency_of([{"fresh": [threats, charges]}])),
              "fixture no longer exercises the front-page same-event match")
        world_dir = root / catalog.TOPICS["world"]["category"] / "2026-10-20"
        world_dir.mkdir(parents=True)
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["world"], [copy.deepcopy(charges)], world_dir)
        check([item["url"] for item in queue] == [charges["url"]], f"queue={queue!r}")
        artifact = json.loads((world_dir / "03-urls-ranked.json").read_text())
        check(artifact["recent_coverage_rejected"] == [], artifact["recent_coverage_rejected"])

        repeat = {
            "title": "Replit makes OpenAI its default over Anthropic, CEO says",
            "event": "Replit switched Replit Agent's default model provider from Anthropic to OpenAI",
            "url": "https://techcrunch.com/2026/10/17/replit-is-no-longer-working-with-anthropic-ceo-says/",
            "editorial_significance": "high", "date_published": "2026-10-17",
        }
        ai_dir = root / catalog.TOPICS["ai-tech"]["category"] / "2026-10-18"
        ai_dir.mkdir(parents=True)
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["ai-tech"], [copy.deepcopy(repeat)], ai_dir)
        check(queue == [], f"Replit re-publication reached the fetch queue: {queue!r}")
        artifact = json.loads((ai_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == repeat["url"] and rejected["matched_story"]["url"] == replit["url"],
              rejected)
        check("headline/event wording" in rejected["rejection_reason"], rejected)


def test_cross_day_wording_dedup_keeps_later_event_matched_to_live_blog() -> None:
    """A live blog's wording cannot reject a later development of its story.

    Regression for 2026-11-07 World: the 11-06 hoax bomb-threat wave against
    newsrooms in Ireland and Bulgaria was dropped by wording against the 11-05
    flight bomb-threat story published from a Guardian live blog.
    """
    from news_publish import _frequency_of

    live = "https://www.theguardian.com/world/live/2026/nov/05/europe-bomb-threats-flights-live"
    flights = {
        "title": "Hoax bomb threats divert flights across Europe after emailed claim",
        "event": "Hoax bomb threats emailed to European airports divert flights, with a claim "
                 "of responsibility",
        "summary": "Hoax bomb threats sent by email diverted flights across Europe on Thursday.",
        "url": live, "editorial_significance": "high", "date_published": "2026-11-05",
    }
    wave = {
        "title": "New wave of hoax bomb threats emailed across Europe with claim of responsibility",
        "event": "New wave of hoax bomb threats emailed to newsrooms across Europe, with a claim "
                 "of responsibility",
        "url": "https://wire.example/article/europe-newsroom-hoax-bomb-threats",
        "editorial_significance": "high", "date_published": "2026-11-06",
    }
    frequency = _frequency_of([{"fresh": [flights, wave]}])
    article = {**flights, "url": "https://wire.example/article/europe-flight-hoax-bomb-threats"}
    check(research._cross_day_same_event(article, wave, frequency, date(2026, 11, 7)),
          "fixture no longer exercises the cross-day wording match")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-11-06"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['world']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [flights],
        }))
        run_dir = root / catalog.TOPICS["world"]["category"] / "2026-11-07"
        run_dir.mkdir(parents=True)
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["world"], [copy.deepcopy(wave)], run_dir)
        check([item["url"] for item in queue] == [wave["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        check(artifact["recent_coverage_rejected"] == [], artifact["recent_coverage_rejected"])


def test_cross_day_wording_dedup_rejects_security_incident_rereport() -> None:
    """A re-report of a published security incident is the same event within the gap.

    Regression for 2026-11-26/28 AI & Tech: the 1Password breach (employee GitHub
    account, customer names and emails taken, vaults safe) ran again two days later
    as "1Password says it was hacked but users' vaults are safe" with a new detail.
    """
    from news_publish import _frequency_of

    original = {
        "title": "1Password said hackers broke into its internal systems, but customer "
                 "passwords are safe",
        "event": "1Password disclosed that an attacker used an employee's GitHub account to reach "
                 "internal systems and download customer names and email addresses",
        "summary": "1Password said an attacker used a compromised employee GitHub account to "
                   "access internal systems and download customer names and email addresses. "
                   "The company detected the intrusion on Nov. 19 and said customer vaults are safe.",
        "url": "https://techcrunch.com/2026/11/25/1password-hackers-internal-systems",
        "editorial_significance": "high", "date_published": "2026-11-25",
    }
    repeat = {
        "title": "1Password says it was hacked but users' vaults are safe",
        "event": "1Password confirmed hackers accessed its systems and stole customer contact details",
        "event_terms": ["1Password", "contact details", "session token"],
        "url": "https://www.engadget.com/cybersecurity/1password-says-it-was-hacked-but-users-vaults-are-safe",
        "editorial_significance": "high", "date_published": "2026-11-27",
    }
    other_company = {
        "title": "LastPass says hackers stole customer vault backups",
        "event": "LastPass confirmed hackers accessed its systems and stole customer vault backups",
        "url": "https://wire.example/article/lastpass-hackers-vault-backups",
        "editorial_significance": "high", "date_published": "2026-11-27",
    }
    frequency = _frequency_of([{"fresh": [original, repeat]}])
    with patch.object(research, "_same_security_incident", return_value=False):
        check(not research._cross_day_same_event(original, repeat, frequency, date(2026, 11, 28)),
              "fixture no longer exercises the security-incident match")
    check(research._cross_day_same_event(original, repeat, frequency, date(2026, 11, 28)),
          "1Password breach re-report was not matched to the published story")
    late = {**repeat, "date_published": "2026-11-29"}
    check(not research._cross_day_same_event(original, late, frequency, date(2026, 11, 30)),
          "security-incident match ignored the cross-day date gap")
    check(not research._same_security_incident(
        original, other_company, _frequency_of([{"fresh": [original, other_company]}])),
          "another company's breach matched the 1Password story")

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-11-26"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['ai-tech']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [original],
        }))
        run_dir = root / catalog.TOPICS["ai-tech"]["category"] / "2026-11-28"
        run_dir.mkdir(parents=True)
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["ai-tech"], [copy.deepcopy(repeat)], run_dir)
        check(queue == [], f"1Password re-report reached the fetch queue: {queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["matched_story"]["url"] == original["url"], rejected)


def test_cross_day_dedup_keeps_event_previewed_by_published_agenda() -> None:
    """An agenda preview does not make the previewed development a repeat.

    Regression for 2026-12-23/29 AI & Tech: npcobserver's "NPCSC Session Watch"
    placed China's draft AI Law on the Standing Committee agenda for December
    28-31; technode's 12-28 report of the draft's submission for first review was
    rejected as the same event.
    """
    from news_publish import _frequency_of

    preview = {
        "title": "NPCSC Session Watch: Draft AI Law heads to December 28 session",
        "event": "China places its draft Artificial Intelligence Law on the NPC Standing "
                 "Committee agenda for December 28-31",
        "summary": "The NPC Standing Committee will meet from December 28 to 31 to review "
                   "13 bills, including the draft Artificial Intelligence Law.",
        "url": "https://npcobserver.com/2026/12/23/npcsc-session-watch-december-2026",
        "editorial_significance": "high", "date_published": "2026-12-23",
    }
    submission = {
        "title": "China submits draft AI law for first review",
        "event": "China submits its draft Artificial Intelligence Law to the NPC Standing "
                 "Committee for first review on December 28",
        "event_terms": ["draft Artificial Intelligence Law", "NPC Standing Committee",
                        "first review"],
        "url": "https://technode.com/2026/12/28/china-submits-draft-ai-law-for-first-review",
        "editorial_significance": "high", "date_published": "2026-12-28",
    }
    frequency = _frequency_of([{"fresh": [preview, submission]}])
    with patch.object(research, "_headline_previews_event", return_value=False):
        check(research._cross_day_same_event(preview, submission, frequency, date(2026, 12, 29)),
              "fixture no longer reproduces the agenda-preview rejection")
    check(not research._cross_day_same_event(preview, submission, frequency, date(2026, 12, 29)),
          "draft AI Law submission was rejected as the agenda preview's event")
    reprint = {**preview, "url": "https://npcobserver.com/2026/12/23/npcsc-session-watch-december-2026"}
    check(research._cross_day_same_event(preview, reprint, frequency, date(2026, 12, 29)),
          "same-URL repeat of the preview was not matched")


def test_cross_day_dedup_rejects_security_incident_naming_same_rare_entities() -> None:
    """A security-incident re-report naming the same rare entities repeats beyond the gap.

    Regression for 2026-12-05/07 AI & Tech: the NYT report that China-linked
    hackers used an advanced A.I. hacking tool to breach the C.I.A., the F.B.I. and
    the Agriculture Department (dated 12-04) re-ran three days later as TNW's
    write-up whose headline added the tool's name, Artex.
    """
    from news_publish import _frequency_of

    original = {
        "title": "China-Linked Hackers Used Advanced A.I. Tool to Breach U.S. Agencies",
        "event": "China-linked hackers used an advanced A.I. hacking tool to breach the C.I.A., "
                 "the F.B.I. and the Agriculture Department",
        "summary": "Hackers tied to China used an A.I. hacking tool to break into systems at the "
                   "C.I.A., the F.B.I. and the Agriculture Department, officials said.",
        "url": "https://www.nytimes.com/2026/12/04/technology/china-hackers-ai-tool-agencies.html",
        "editorial_significance": "high", "date_published": "2026-12-04",
    }
    repeat = {
        "title": "China-linked hackers used AI tool Artex to breach CIA, FBI and USDA",
        "event": "China-linked hackers used the AI hacking tool Artex to breach the CIA, the FBI "
                 "and the Agriculture Department, the New York Times reported",
        "event_terms": ["Artex", "New York Times", "Agriculture Department"],
        "url": "https://thenextweb.com/news/china-linked-hackers-artex-ai-tool-cia-fbi",
        "editorial_significance": "high", "date_published": "2026-12-07",
    }
    single_agency = {
        "title": "FBI says ransomware gang breached a China trade group's mail server",
        "event": "The FBI said a ransomware gang breached a China trade group's mail server",
        "url": "https://wire.example/article/fbi-ransomware-trade-group",
        "editorial_significance": "high", "date_published": "2026-12-07",
    }
    fillers = [
        {"title": f"China export rule {index} tightens AI chip sales",
         "event": f"China tightened AI chip export rule {index}",
         "url": f"https://wire.example/article/china-export-rule-{index}",
         "date_published": "2026-12-04"}
        for index in range(3)
    ]
    frequency = _frequency_of([{"fresh": [original, repeat, *fillers]}])
    with patch.object(research, "_names_same_security_incident", return_value=False):
        check(not research._cross_day_same_event(original, repeat, frequency, date(2026, 12, 7)),
              "fixture no longer exercises the shared-rare-entity security match")
    check(research._cross_day_same_event(original, repeat, frequency, date(2026, 12, 7)),
          "Artex breach re-report was not matched to the published NYT story")
    check(not research._cross_day_same_event(
        original, single_agency, _frequency_of([{"fresh": [original, single_agency, *fillers]}]),
        date(2026, 12, 7)),
          "a different breach sharing one agency matched the published story")

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-12-05"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['ai-tech']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [original, *fillers],
        }))
        run_dir = root / catalog.TOPICS["ai-tech"]["category"] / "2026-12-07"
        run_dir.mkdir(parents=True)
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["ai-tech"], [copy.deepcopy(repeat)], run_dir)
        check(queue == [], f"Artex re-report reached the fetch queue: {queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["matched_story"]["url"] == original["url"], rejected)


def test_cross_day_dedup_rejects_launch_naming_same_rare_product_phrase() -> None:
    """Another outlet's report of a published launch naming the same rare product is a repeat.

    Regression for 2026-12-15/16: Google's Gemini agent launch (Dec 14) ran in
    AI & Tech, then again as the Agents lead from another outlet. "Gemini" and
    "agent" are each common in the corpus; only the phrase "Gemini agent" is rare.
    A different agent launch and a Gemini agent story outside the gap must pass.
    """
    from news_publish import _frequency_of

    original = {
        "title": "Google releases new Gemini agent, major Gemini Live upgrade",
        "event": "Google released Gemini agent, a free agent in the Gemini app, and upgraded "
                 "Gemini Live",
        "summary": "Google released Gemini agent, a free agent in the Gemini app that prepares a "
                   "daily briefing, flags tasks proactively and completes purchases with Google "
                   "Pay inside hardware-isolated virtual machines.",
        "url": "https://9to5google.com/2026/12/14/gemini-agent-gemini-live-upgrade/",
        "editorial_significance": "high", "date_published": "2026-12-14",
    }
    repeat = {
        "title": "'Gemini agent' in the Gemini app is a new continuous chat that works for you",
        "event": "Google began rolling out Gemini agent with an Agent tab, a morning briefing and "
                 "Google Pay purchases run on Agent Compute Engine",
        "event_terms": ["Agent tab", "Agent Compute Engine", "morning briefing"],
        "url": "https://www.androidguys.com/news/gemini-agent-gemini-app-continuous-chat/",
        "editorial_significance": "high", "date_published": "2026-12-15",
    }
    other_agent = {
        "title": "OpenAI launches ChatGPT agent with Gmail and Calendar access",
        "event": "OpenAI released ChatGPT agent, which can act in Gmail and Google Calendar",
        "url": "https://wire.example/article/openai-chatgpt-agent-gmail",
        "editorial_significance": "high", "date_published": "2026-12-15",
    }
    fillers = [
        {"title": "Gemini app adds Deep Research agent mode for Workspace users",
         "event": "Google added a Deep Research agent mode to the Gemini app for Workspace",
         "url": "https://wire.example/article/gemini-deep-research-agent-mode",
         "date_published": "2026-12-10"},
        {"title": "Gemini in Chrome gains an autonomous browsing agent",
         "event": "Google shipped an autonomous browsing agent for Gemini in Chrome",
         "url": "https://wire.example/article/gemini-chrome-browsing-agent",
         "date_published": "2026-12-09"},
        {"title": "Anthropic ships Claude agent SDK update with Gemini model support",
         "event": "Anthropic updated its agent SDK to call Gemini models",
         "url": "https://wire.example/article/claude-agent-sdk-gemini",
         "date_published": "2026-12-08"},
    ]
    corpus = [original, *fillers, repeat]
    frequency = _frequency_of([{"fresh": corpus}])
    phrases = research._event_phrase_frequency(corpus)
    check(not research._cross_day_same_event(original, repeat, frequency, date(2026, 12, 16)),
          "fixture no longer exercises the rare product-phrase launch match")
    check(research._cross_day_same_event(original, repeat, frequency, date(2026, 12, 16), phrases),
          "Gemini agent launch re-report was not matched to the published story")
    late = {**repeat, "date_published": "2026-12-19"}
    check(not research._cross_day_same_event(original, late, frequency, date(2026, 12, 20), phrases),
          "rare product-phrase launch match ignored the cross-day date gap")
    other_corpus = [original, *fillers, other_agent]
    check(not research._cross_day_same_event(
        original, other_agent, _frequency_of([{"fresh": other_corpus}]), date(2026, 12, 16),
        research._event_phrase_frequency(other_corpus)),
          "a different agent launch matched the Gemini agent story")

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-12-15"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['ai-tech']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [original, *fillers],
        }))
        run_dir = root / catalog.TOPICS["agentic-platform"]["category"] / "2026-12-16"
        run_dir.mkdir(parents=True)
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(
                catalog.TOPICS["agentic-platform"],
                [copy.deepcopy(repeat), copy.deepcopy(other_agent)], run_dir)
        check([item["url"] for item in queue] == [other_agent["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == repeat["url"]
              and rejected["matched_story"]["url"] == original["url"], rejected)


def test_cross_day_dedup_rejects_rereport_naming_same_rare_term_and_event_date() -> None:
    """Another outlet's report of a published incident naming its date is a repeat.

    Regression for 2026-12-23/24 Gaming: Pure Xbox's "Xbox CTO Explains What Caused
    The December 22nd Server Outage" ran on 12-23, then GamesRadar's earlier-stage
    report of the same December 22 outage ran on 12-24. The two share only "Xbox"
    and the rare "outage" in their wording. An Xbox outage on another date, and an
    Xbox story naming the same date with no shared rare term, must pass.
    """
    from news_publish import _frequency_of

    original = {
        "title": "Xbox CTO Explains What Caused The December 22nd Server Outage",
        "event": "Xbox CTO explains the cause of the December 22 Xbox network outage",
        "summary": "Xbox's CTO explained what caused the roughly six-hour Xbox network outage "
                   "on December 22, in which sign-in and online play failed for players.",
        "url": "https://www.purexbox.com/news/2026/12/xbox-cto-explains-december-22nd-outage",
        "editorial_significance": "medium", "date_published": "2026-12-23",
    }
    repeat = {
        "title": "Xbox outage is now over for 'most players' after a day of failed sign-ins",
        "event": "Xbox network outage on December 22, 2026 blocks sign-ins and access to "
                 "digital games",
        "event_terms": ["Xbox network", "sign-ins", "digital games"],
        "url": "https://www.gamesradar.com/games/xbox/xbox-outage-is-now-over-for-most-players/",
        "editorial_significance": "medium", "date_published": "2026-12-22",
    }
    other_date = {
        "title": "Xbox network outage knocks Game Pass offline for hours",
        "event": "Xbox network outage on December 2, 2026 takes Game Pass offline",
        "url": "https://wire.example/article/xbox-outage-december-2",
        "editorial_significance": "medium", "date_published": "2026-12-23",
    }
    same_day_other = {
        "title": "Xbox Game Pass adds Hollow Knight Silksong on December 22",
        "event": "Hollow Knight Silksong joined Xbox Game Pass on December 22, 2026",
        "url": "https://wire.example/article/game-pass-silksong-december-22",
        "editorial_significance": "medium", "date_published": "2026-12-23",
    }
    fillers = [
        {"title": "Xbox Game Pass December wave two revealed",
         "event": "Microsoft revealed the second December wave of Xbox Game Pass games",
         "url": "https://wire.example/article/game-pass-december-wave-two",
         "date_published": "2026-12-16"},
        {"title": "Xbox handheld price cut announced for the holidays",
         "event": "Microsoft cut the price of its Xbox handheld for the holidays",
         "url": "https://wire.example/article/xbox-handheld-price-cut",
         "date_published": "2026-12-18"},
        {"title": "Xbox Series X stock returns at major retailers",
         "event": "Xbox Series X consoles returned to stock at major US retailers",
         "url": "https://wire.example/article/xbox-series-x-stock",
         "date_published": "2026-12-19"},
    ]
    corpus = [original, *fillers, repeat]
    frequency = _frequency_of([{"fresh": corpus}])
    check(research._cross_day_same_event(original, repeat, frequency, date(2026, 12, 24)),
          "December 22 Xbox outage re-report was not matched to the published story")
    for candidate, label in ((other_date, "an Xbox outage on another date"),
                             (same_day_other, "an unrelated Xbox story naming the same date")):
        other_corpus = [original, *fillers, candidate]
        check(not research._cross_day_same_event(
            original, candidate, _frequency_of([{"fresh": other_corpus}]), date(2026, 12, 24)),
              f"{label} matched the December 22 outage story")

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-12-23"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['gaming']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [original, *fillers],
        }))
        run_dir = root / catalog.TOPICS["gaming"]["category"] / "2026-12-24"
        run_dir.mkdir(parents=True)
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["gaming"], [copy.deepcopy(repeat)], run_dir)
        check(queue == [], f"December 22 outage re-report reached the fetch queue: {queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == repeat["url"]
              and rejected["matched_story"]["url"] == original["url"], rejected)


def test_cross_day_restatement_blocks_rerun_four_days_later() -> None:
    """A re-report restating a published event is rejected beyond the two-day gap.

    Regression for 2026-11-08/12 AI Hardware: TechCrunch's midterm data-center
    ballot story ran on 11-08, then qz's "Data centers got crushed in the
    midterms" re-ran the same results on 11-12. A new data-center development
    four days later must still pass.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-11-08"
        published.mkdir(parents=True)
        techcrunch = {
            "title": "After the midterms, things are looking rocky for Elon Musk and data centers",
            "event": "Midterm voters pass ballot measures restricting data centers and elect "
                     "Gina Hinojosa Texas governor",
            "summary": "Nearly all midterm ballot measures restricting data centers passed. Texas "
                       "Governor-elect Gina Hinojosa won on a platform of data center restrictions.",
            "url": "https://techcrunch.com/2026/11/07/after-the-midterms-musk-data-centers",
            "editorial_significance": "high", "date_published": "2026-11-07",
        }
        (published / f"{catalog.TOPICS['ai-hardware']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [techcrunch],
        }))
        qz = {
            "title": "Data centers got crushed in the midterms",
            "event": "Midterm ballot measures restricting data centers passed and Texas "
                     "Governor-elect Gina Hinojosa won on data center restrictions",
            "summary": "Ballotpedia counts 46 of 47 measures passing; Cleanview puts the share at 41%.",
            "url": "https://qz.com/data-centers-crushed-midterms",
            "editorial_significance": "high", "date_published": "2026-11-11",
        }
        new_event = {
            "title": "Arizona utility halts new data center hookups pending grid study",
            "event": "Arizona Public Service pauses new data center grid connections for a "
                     "transmission study",
            "url": "https://wire.example/article/aps-data-center-hookup-pause",
            "editorial_significance": "high", "date_published": "2026-11-11",
        }
        run_dir = root / catalog.TOPICS["ai-hardware"]["category"] / "2026-11-12"
        run_dir.mkdir(parents=True)
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(
                catalog.TOPICS["ai-hardware"], [copy.deepcopy(qz), copy.deepcopy(new_event)], run_dir)
        check([item["url"] for item in queue] == [new_event["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == qz["url"] and rejected["matched_story"]["url"] == techcrunch["url"],
              rejected)


def test_normalize_quantities_collapses_number_unit_spellings() -> None:
    """Number-plus-unit spellings collapse to one form; bare numbers stay as written."""
    normalize = research._normalize_quantities
    for spellings, expected in (
        (("457 megawatts", "457 MW", "457MW", "457-megawatt"), "457 mw"),
        (("6GW", "6 gigawatts", "6-gigawatt"), "6 gw"),
        (("1.5 billion", "1.5bn", "1.5B", "1.5 Bn"), "1.5 billion"),
        (("7.6%", "7.6 percent", "7.6 per cent"), "7.6 percent"),
        (("1,200 MW",), "1200 mw"),
    ):
        for spelling in spellings:
            check(normalize(spelling) == expected, f"{spelling!r} -> {normalize(spelling)!r}")
    check(normalize("$1.5 billion") == normalize("$1.5bn") == "$1.5 billion",
          normalize("$1.5bn"))
    for unchanged in ("in 2026", "MI455X GPUs", "Series B", "5 percentage points",
                      "10 billionaires", "5t of steel"):
        check(normalize(unchanged) == unchanged, f"{unchanged!r} -> {normalize(unchanged)!r}")


def test_cross_day_event_terms_match_number_unit_spellings() -> None:
    """An event term's quantity matches the published story however its unit is spelled.

    Regression for 2026-11-17/18: TensorWave's 457 MW OpenAI deal ran in AI & Tech
    ("457MW", "457 MW"), then again in AI Hardware with the event term
    "457 megawatts", which never appeared literally in the earlier story. A
    different deal between the same companies with another figure still passes.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-11-17"
        published.mkdir(parents=True)
        tensorwave = {
            "title": "TensorWave will supply OpenAI with 457MW of AMD-powered AI capacity",
            "event": "TensorWave signed a six-year, 457 MW AMD-powered compute deal with OpenAI",
            "event_terms": ["TensorWave", "OpenAI", "457 MW", "MI455X"],
            "summary": "TensorWave signed a six-year deal to supply OpenAI with 457MW of dedicated "
                       "capacity on AMD Instinct MI455X GPUs in Helios racks across several US "
                       "sites. It is the first neocloud publicly named under the AMD–OpenAI "
                       "partnership. The contract's value was not disclosed.",
            "url": "https://thenextweb.com/news/tensorwave-openai-457mw-amd-helios",
            "editorial_significance": "high", "date_published": "2026-11-16",
            "date_confirmed": "2026-11-16",
        }
        # OpenAI and AMD are everyday names in the corpus, so the two headlines
        # share no rare anchor and only the event-terms path can match them.
        others = [
            {"title": title, "event": title, "url": f"https://wire.example/article/corpus-{index}",
             "editorial_significance": "high", "date_published": "2026-11-16"}
            for index, title in enumerate((
                "OpenAI launches ChatGPT voice mode for AMD laptops",
                "AMD reports record data center revenue as OpenAI demand grows",
                "OpenAI and AMD expand chip roadmap talks",
            ))
        ]
        (published / f"{catalog.TOPICS['ai-tech']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [tensorwave, *others],
        }))
        repeat = {
            "title": "OpenAI pushes forward with AMD partnership amid ongoing efforts to "
                     "diversify from Nvidia",
            "event": "OpenAI names TensorWave as first neocloud for AMD 6GW deal with 457MW capacity",
            "event_terms": ["OpenAI", "TensorWave", "AMD", "457 megawatts"],
            "summary": "OpenAI named TensorWave as the first neocloud provider under its 6-gigawatt "
                       "compute deal with AMD. TensorWave will supply 457 MW, about 7.6% of the total.",
            "url": "https://wire.example/article/openai-amd-tensorwave-neocloud",
            "editorial_significance": "high", "date_published": "2026-11-17",
        }
        different = {
            "title": "OpenAI signs 900 MW deal with AMD",
            "event": "OpenAI names TensorWave to supply 900 MW of AMD capacity",
            "event_terms": ["OpenAI", "TensorWave", "AMD", "900 megawatts"],
            "url": "https://wire.example/article/openai-amd-900mw",
            "editorial_significance": "high", "date_published": "2026-11-17",
        }
        run_dir = root / catalog.TOPICS["ai-hardware"]["category"] / "2026-11-18"
        run_dir.mkdir(parents=True)
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(
                catalog.TOPICS["ai-hardware"], [copy.deepcopy(repeat), copy.deepcopy(different)],
                run_dir)
        check([item["url"] for item in queue] == [different["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == repeat["url"]
              and rejected["matched_story"]["url"] == tensorwave["url"], rejected)
        check("headline/event wording" in rejected["rejection_reason"], rejected)


def test_cross_day_wording_dedup_requires_shared_named_entity() -> None:
    """Two launches sharing only category vocabulary are different events.

    Regression for 2026-12-02/05 AI & Tech: VentureBeat's MiniMax M4 frontier
    model was rejected as Amazon's Ergo 1.0 open-weight frontier model launch.
    """
    from news_publish import _frequency_of

    ergo = {
        "title": "Amazon launches Ergo 1.0, its first open-weight frontier model, at AWS re:Invent",
        "event": "Amazon launches Ergo 1.0, its first open-weight frontier model, at AWS re:Invent",
        "url": "https://wire.example/article/amazon-ergo-open-weight-frontier-model",
        "editorial_significance": "high", "date_published": "2026-12-02",
    }
    minimax = {
        "title": "MiniMax M4 is here: a new frontier model optimized for non-Nvidia chips with "
                 "open weights to come",
        "event": "MiniMax releases M4, a frontier model optimized for non-Nvidia chips, with open "
                 "weights to follow",
        "event_terms": ["MiniMax", "M4"],
        "url": "https://venturebeat.com/ai/minimax-m4-is-here",
        "editorial_significance": "high", "date_published": "2026-12-04",
    }
    frequency = _frequency_of([{"fresh": [ergo, minimax]}])
    check(not research._cross_day_same_event(ergo, minimax, frequency, date(2026, 12, 5)),
          "MiniMax M4 launch matched Amazon's Ergo launch on category wording")
    rerun = {**ergo, "title": "Amazon's Ergo 1.0 is an open-weight frontier model",
             "url": "https://wire.example/article/amazon-ergo-1-open-weight",
             "date_published": "2026-12-03"}
    check(research._cross_day_same_event(ergo, rerun, frequency, date(2026, 12, 4)),
          "Ergo re-report no longer matched the published Ergo story")


def test_cross_day_dedup_ignores_shared_funding_wording() -> None:
    """Two companies' same-size funding rounds are different events.

    Regression for 2026-12-08/09 AI & Tech: DatologyAI's $100M Series B was
    rejected as Viktor's $100M Series B; title case made "Raises", "Series",
    "Valuation" and "$100M" look like shared named entities.
    """
    from news_publish import _frequency_of

    viktor = {
        "title": "Viktor, the AI Coworker Living in Slack, Raises $100M Series B at a $2B Valuation",
        "event": "Viktor raises $100M Series B led by DST Global at a $2B valuation",
        "summary": "Warsaw-based Viktor, an AI coworker that lives in Slack, raised a $100M "
                   "Series B led by DST Global at a $2B valuation.",
        "url": "https://en.wowtale.net/2026/12/08/236320/",
        "editorial_significance": "high", "date_published": "2026-12-08",
    }
    datology = {
        "title": "DatologyAI Raises $100M Series B at $1B Valuation",
        "event": "DatologyAI raises $100M Series B at a $1B valuation",
        "event_terms": ["DatologyAI", "$100M Series B"],
        "url": "https://www.datologyai.com/blog/series-b",
        "editorial_significance": "high", "date_published": "2026-12-09",
    }
    frequency = _frequency_of([{"fresh": [viktor, datology]}])
    check(not research._cross_day_same_event(viktor, datology, frequency, date(2026, 12, 9)),
          "DatologyAI's Series B matched Viktor's on funding wording")
    rerun = {**viktor, "title": "Slack AI coworker Viktor raises $100M Series B",
             "url": "https://news.example/viktor-series-b", "date_published": "2026-12-09"}
    check(research._cross_day_same_event(viktor, rerun, frequency, date(2026, 12, 9)),
          "Viktor re-report no longer matched the published Viktor story")


def test_recent_coverage_blocks_redated_url_of_same_article() -> None:
    """A publisher re-dating a covered article's URL cannot re-run the story.

    Regression for 2026-10-17/18 AI & Tech: TechCrunch's Replit/Anthropic story
    ran as /2026/10/16/<slug> and again as /2026/10/17/<slug>/ under a new
    headline sharing little wording. Short recurring slugs stay new editions.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        prior = root / catalog.TOPICS["ai-tech"]["category"] / "2026-10-17"
        prior.mkdir(parents=True)
        original = "https://techcrunch.com/2026/10/16/replit-is-no-longer-working-with-anthropic-ceo-says"
        recurring = "https://techcrunch.com/2026/10/16/daily-crunch"
        (prior / "06-curated.json").write_text(json.dumps({"fresh": [
            {"url": original}, {"url": recurring},
        ]}))
        redated = "https://techcrunch.com/2026/10/17/replit-is-no-longer-working-with-anthropic-ceo-says/"
        next_edition = "https://techcrunch.com/2026/10/17/daily-crunch"
        fresh = [
            {"title": "Masad explains the switch to OpenAI models", "url": redated,
             "editorial_significance": "high", "date_published": "2026-10-17"},
            {"title": "Daily Crunch: chip export rules tighten", "url": next_edition,
             "editorial_significance": "high", "date_published": "2026-10-17"},
        ]
        run_dir = root / catalog.TOPICS["ai-tech"]["category"] / "2026-10-18"
        run_dir.mkdir(parents=True)
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["ai-tech"], fresh, run_dir)
        check([item["url"] for item in queue] == [next_edition], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == redated, rejected)
        check(rejected["matched_keys"] == [contracts.coverage_key(original)], rejected)
        check("re-dated" in rejected["rejection_reason"], rejected)


PHP_FLAWS_STORY = {
    "title": "OpenAI and Wiz agents find critical PHP flaws",
    "event": "AI agents from OpenAI and Wiz uncovered critical PHP vulnerabilities",
    "summary": "The NSA warned administrators to patch after PHP 8.5.12 fixed remote code "
               "execution flaws found by Calif using GPT-5.6 Sol and by Wiz.",
    "url": "https://www.securityweek.com/openai-wiz-agents-php-flaws/",
    "editorial_significance": "high", "date_published": "2026-10-21",
}


def test_recent_publication_blocks_repeat_named_by_event_terms() -> None:
    """A repeat whose headline shares too little wording is caught by its event terms.

    Regression for 2026-10-22/23 AI & Tech: the AI-found PHP vulnerabilities ran
    on consecutive days under different headlines; the earlier summary already
    named every distinctive term of the repeat (8.5.12, Calif, Wiz).
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-10-22"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['ai-tech']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [PHP_FLAWS_STORY],
        }))
        run_dir = root / catalog.TOPICS["ai-tech"]["category"] / "2026-10-23"
        run_dir.mkdir(parents=True)
        repeat = {
            "title": "AI-assisted researchers disclose critical PHP RCE vulnerabilities as NSA urges patching",
            "event": "AI-assisted researchers disclosed critical PHP RCE vulnerabilities; NSA urges patching",
            "event_terms": ["PHP 8.5.12", "Calif", "Wiz"],
            "url": "https://www.econotimes.com/AI-researchers-PHP-RCE-1730000",
            "editorial_significance": "high", "date_published": "2026-10-22",
        }
        unrelated = {
            "title": "Wiz raises new funding round",
            "event": "Wiz raised a funding round",
            "event_terms": ["Wiz funding round", "Calif"],
            "url": "https://example.com/2026/10/22/wiz-funding",
            "editorial_significance": "medium", "date_published": "2026-10-22",
        }
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(
                catalog.TOPICS["ai-tech"], [copy.deepcopy(repeat), copy.deepcopy(unrelated)], run_dir)
        check([item["url"] for item in queue] == [unrelated["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == repeat["url"]
              and rejected["matched_story"]["url"] == PHP_FLAWS_STORY["url"], rejected)


def test_recent_publication_blocks_event_terms_repeat_beyond_date_gap() -> None:
    """An event-terms repeat is rejected even when dated past the wording gap.

    Regression for 2026-10-28/11-02 Gaming: the Warhorse Studios cyberattack
    (article 10-27) ran again from an 11-01 article whose only new material was
    an unverified Reddit delay claim; the two-day date gap cleared it.
    """
    original = {
        "title": "Warhorse Studios confirms a cyberattack",
        "event": "Kingdom Come: Deliverance developer Warhorse Studios confirmed a cyberattack",
        "summary": "Warhorse Studios said attackers breached its systems and that it is "
                   "investigating with authorities.",
        "url": "https://www.gamesradar.com/games/rpg/warhorse-studios-confirms-cyberattack/",
        "editorial_significance": "medium", "date_published": "2026-10-27",
    }
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-10-28"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['gaming']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [original],
        }))
        run_dir = root / catalog.TOPICS["gaming"]["category"] / "2026-11-02"
        run_dir.mkdir(parents=True)
        repeat = {
            "title": "Warhorse Studios cyberattack may delay the next Kingdom Come game",
            "event": "After the Warhorse Studios cyberattack, an unverified Reddit insider "
                     "claims the next Kingdom Come game is delayed",
            "summary": "Warhorse Studios confirmed a cyberattack. An unverified insider claim "
                       "on Reddit says the next game is delayed.",
            "event_terms": ["Warhorse Studios", "cyberattack"],
            "url": "https://www.gamingbible.com/news/warhorse-studios-cyberattack-delay-rumor",
            "editorial_significance": "medium", "date_published": "2026-11-01",
        }
        unrelated = {
            "title": "Nintendo announces a new Metroid game",
            "event": "Nintendo announced a new Metroid game for Switch 2",
            "event_terms": ["Nintendo", "Metroid"],
            "url": "https://example.com/2026/11/01/new-metroid",
            "editorial_significance": "medium", "date_published": "2026-11-01",
        }
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(
                catalog.TOPICS["gaming"], [copy.deepcopy(repeat), copy.deepcopy(unrelated)], run_dir)
        check([item["url"] for item in queue] == [unrelated["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == repeat["url"]
              and rejected["matched_story"]["url"] == original["url"], rejected)


def test_recent_publication_blocks_repeat_sharing_precise_figures() -> None:
    """A re-report with different wording is caught by its shared precise figures.

    Regression for 2026-10-26/27 AI Hardware: the RTX 20/30/40 tensor-throttle
    unlock ran on consecutive days under headlines sharing only "RTX"; both
    summaries gave the RTX 4090's 165.6 -> 331.6 TFLOPS.
    """
    original = {
        "title": "GeForce Unlocked: Modders Boost RTX 20, RTX 30, and RTX 40 Compute "
                 "Performance by Up to 2x",
        "event": "Modders unlocked full-rate FP16/BF16 tensor throughput on GeForce RTX "
                 "20, 30 and 40 GPUs",
        "summary": "The mod lifts RTX 4090 FP16/BF16 tensor throughput from 165.6 to 331.6 "
                   "TFLOPS, and RTX 3090 Ti BF16 matrix math runs up to 80% faster.",
        "url": "https://www.techpowerup.com/351234/geforce-unlocked-modders-boost-rtx-compute",
        "editorial_significance": "medium", "date_published": "2026-10-26",
    }
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-10-26"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['ai-hardware']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [original],
        }))
        run_dir = root / catalog.TOPICS["ai-hardware"]["category"] / "2026-10-27"
        run_dir.mkdir(parents=True)
        repeat = {
            "title": "Nvidia RTX 20, 30, and 40-series GPUs hacked to remove a half-speed AI throttle",
            "event": "Hackers removed Nvidia's half-rate AI throttle on consumer GeForce cards",
            "summary": "RTX 4090 tensor throughput doubles from 165.6 to 331.6 TFLOPS.",
            "event_terms": ["half-speed AI throttle", "Nvidia RTX"],
            "url": "https://www.tomshardware.com/pc-components/gpus/nvidia-rtx-gpus-hacked-ai-throttle",
            "editorial_significance": "medium", "date_published": "2026-10-27",
        }
        unrelated = {
            "title": "Nvidia RTX 5090 Super rumored with 32GB of GDDR7",
            "event": "A leak suggested an RTX 5090 Super with 32GB GDDR7 memory",
            "summary": "The rumored card would run memory at 30.5 Gbps.",
            "event_terms": ["RTX 5090 Super", "GDDR7"],
            "url": "https://example.com/2026/10/27/rtx-5090-super-rumor",
            "editorial_significance": "low", "date_published": "2026-10-27",
        }
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(
                catalog.TOPICS["ai-hardware"], [copy.deepcopy(repeat), copy.deepcopy(unrelated)], run_dir)
        check([item["url"] for item in queue] == [unrelated["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == repeat["url"]
              and rejected["matched_story"]["url"] == original["url"], rejected)


def test_recent_publication_blocks_repeat_with_common_headline_words() -> None:
    """A re-report whose shared headline words are all common is caught by its event terms.

    Regression for 2026-11-02/03 Gaming: the Xbox Game Pass November 2026
    additions ran twice; the headlines shared only xbox/game/pass/november/2026,
    all common in the gaming corpus, so the rare-headline-word gate cleared it.
    """
    original = {
        "title": "Xbox Game Pass Adds 5 New Games For November 2026, Starting Today",
        "event": "Xbox Game Pass confirms five November 2026 additions including Football Manager 27",
        "summary": "Gravhounds, Football Manager 27, Warhammer Survivors and Thronefall join "
                   "Xbox Game Pass in November 2026.",
        "url": "https://screenrant.com/xbox-game-pass-november-2026-new-games/",
        "editorial_significance": "medium", "date_published": "2026-11-02",
    }
    corpus_titles = (
        "Xbox Game Pass November 2026 price change leaks",
        "Xbox Game Pass November 2026 wave two rumored",
        "Xbox Game Pass loses three games in November 2026",
    )
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        older = root / "news" / "publications" / "2026-10-20"
        older.mkdir(parents=True)
        (older / f"{catalog.TOPICS['gaming']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [
                {"title": title, "event": title, "url": f"https://example.com/2026/10/20/gp-{index}",
                 "editorial_significance": "low", "date_published": "2026-10-20"}
                for index, title in enumerate(corpus_titles)
            ],
        }))
        published = root / "news" / "publications" / "2026-11-02"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['gaming']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [original],
        }))
        run_dir = root / catalog.TOPICS["gaming"]["category"] / "2026-11-03"
        run_dir.mkdir(parents=True)
        repeat = {
            "title": "Xbox Game Pass confirms November 2026 additions",
            "event": "Xbox Game Pass confirms November 2026 lineup including Gravhounds and "
                     "Football Manager 27",
            "summary": "Gravhounds, Football Manager 27, Warhammer Survivors and Thronefall are "
                       "coming to Game Pass.",
            "event_terms": ["Xbox Game Pass", "Gravhounds", "Football Manager 27"],
            "url": "https://www.nme.com/news/gaming-news/xbox-game-pass-november-2026",
            "editorial_significance": "medium", "date_published": "2026-11-03",
        }
        unrelated = {
            "title": "Hollow Knight Silksong joins Xbox Game Pass in November 2026",
            "event": "Hollow Knight Silksong arrives on Xbox Game Pass in November 2026",
            "event_terms": ["Xbox Game Pass", "Hollow Knight Silksong"],
            "url": "https://example.com/2026/11/03/silksong-game-pass",
            "editorial_significance": "medium", "date_published": "2026-11-03",
        }
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(
                catalog.TOPICS["gaming"], [copy.deepcopy(repeat), copy.deepcopy(unrelated)], run_dir)
        check([item["url"] for item in queue] == [unrelated["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == repeat["url"]
              and rejected["matched_story"]["url"] == original["url"], rejected)


def test_world_continuation_naming_published_rare_entity_is_a_repeat() -> None:
    """A World follow-up Jev judges continuing is a repeat when it names the published incident.

    Regression for 2026-11-23/25 World: the drone strike on the Russian cargo
    ship Sparta II ran again as Zelenskyy's confirmation of the attack; its
    headline shared only common words and Zelenskyy was not in the 11-23 text.
    A decisive follow-up and the same follow-up outside World still run.
    """
    original = {
        "title": "Russian cargo ship burns in Baltic Sea after drone strike, crew evacuates",
        "event": "Drones struck Russian cargo ship Sparta II in the Gulf of Finland, setting it "
                 "ablaze; Finnish military said Ukraine was likely responsible",
        "url": "https://www.example-news.com/2026/11/22/russian-cargo-ship-burns-baltic",
        "editorial_significance": "high", "date_published": "2026-11-22",
    }
    corpus_titles = (
        "Russian ship detained off Norway over sanctions",
        "Russian navy ship shadows NATO drills",
        "Russian ship carrying grain docks in Syria",
    )
    follow_up = {
        "title": "Ukraine confirms hit on Russian ship in Gulf of Finland as escalation fears grow",
        "event": "Zelenskyy confirms Ukrainian drone strike on Russian cargo ship Sparta II in the "
                 "Gulf of Finland",
        "event_terms": ["Sparta II", "Zelenskyy"],
        "url": "https://www.example-wire.com/2026/11/24/ukraine-confirms-sparta-strike",
        "editorial_significance": "high", "date_published": "2026-11-24",
    }

    def judged(continuing: float, decisive: float) -> dict:
        return {**copy.deepcopy(follow_up),
                "jev_importance": {"score": 60.0, "confidence": 0.8, "answers": {
                    "continuing": continuing, "decisive": decisive}}}

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        older = root / "news" / "publications" / "2026-11-10"
        older.mkdir(parents=True)
        (older / f"{catalog.TOPICS['world']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [
                {"title": title, "event": title, "url": f"https://example.com/2026/11/10/ship-{index}",
                 "editorial_significance": "medium", "date_published": "2026-11-10"}
                for index, title in enumerate(corpus_titles)
            ],
        }))
        published = root / "news" / "publications" / "2026-11-23"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['world']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [original],
        }))
        runs = (
            ("world", "2026-11-25", judged(0.9, 0.1)),
            ("world", "2026-11-26", judged(0.9, 0.6)),
            ("ai-tech", "2026-11-25", judged(0.9, 0.1)),
        )
        queues = []
        for slug, day, candidate in runs:
            run_dir = root / catalog.TOPICS[slug]["category"] / day
            run_dir.mkdir(parents=True)
            with patch.object(runtime, "DIGESTS_DIR", root):
                queues.append(research.phase_3_rank(catalog.TOPICS[slug], [candidate], run_dir))
        check(queues[0] == [], f"World continuation reached the fetch queue: {queues[0]!r}")
        artifact = json.loads((root / catalog.TOPICS["world"]["category"] / "2026-11-25"
                               / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["matched_story"]["url"] == original["url"]
              and "continuation" in rejected["rejection_reason"], rejected)
        check([item["url"] for item in queues[1]] == [follow_up["url"]], f"decisive={queues[1]!r}")
        check([item["url"] for item in queues[2]] == [follow_up["url"]], f"ai-tech={queues[2]!r}")


def test_section_front_is_not_a_same_event_key() -> None:
    """A bare-word section front (`/en/news/europe`) never names one event."""
    check(not contracts.is_event_url("euronews.com/en/news/europe"), "section front kept")
    check(not contracts.is_event_url("https://www.bbc.com/news/world"), "section front kept")
    check(contracts.is_event_url("euronews.com/en/news/europe/sparta-ii-drone-strike"),
          "article under a section dropped")
    check(contracts.is_event_url("bbc.com/news/articles/c4g2x8"), "article id dropped")
    check(contracts.is_event_url("github.com/karpathy/nanochat"), "non-section bare path dropped")


def test_recent_publication_keeps_result_previewed_by_earlier_summary() -> None:
    """A result is not a repeat of the earlier story whose summary previewed it.

    Regression for 2026-11-09/10 Gaming: the Worlds 2026 BLG-T1 semifinal result
    was rejected against the 11-07 T1-Karmine quarterfinal story, whose summary
    only said "T1 face Bilibili Gaming in the semifinals on November 8".
    """
    original = {
        "title": "T1 sweep Karmine Corp to reach Worlds 2026 semifinals",
        "event": "T1 beat Karmine Corp in the Worlds 2026 quarterfinals",
        "summary": "Defending champions T1 swept Karmine Corp 3-0. T1 face Bilibili Gaming "
                   "in the semifinals on November 8.",
        "url": "https://esports.net/news/lol/t1-karmine-corp-worlds-2026-quarterfinal/",
        "editorial_significance": "medium", "date_published": "2026-11-06",
    }
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-11-07"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['gaming']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [original],
        }))
        run_dir = root / catalog.TOPICS["gaming"]["category"] / "2026-11-09"
        run_dir.mkdir(parents=True)
        result = {
            "title": "Bilibili Gaming knock out defending champions T1 to advance to Worlds "
                     "2026 grand finals",
            "event": "Bilibili Gaming beat T1 in the Worlds 2026 semifinals",
            "event_terms": ["Bilibili Gaming", "T1", "Worlds 2026 Semifinals"],
            "url": "https://dotesports.com/league-of-legends/news/blg-knock-out-t1-worlds-2026",
            "editorial_significance": "medium", "date_published": "2026-11-08",
        }
        repeat = {
            "title": "T1 beat Karmine Corp at Worlds 2026",
            "event": "T1 swept Karmine Corp in the Worlds 2026 quarterfinals",
            "event_terms": ["T1", "Karmine Corp"],
            "url": "https://example.com/2026/11/08/t1-karmine-corp",
            "editorial_significance": "medium", "date_published": "2026-11-08",
        }
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(
                catalog.TOPICS["gaming"], [copy.deepcopy(result), copy.deepcopy(repeat)], run_dir)
        check([item["url"] for item in queue] == [result["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == repeat["url"]
              and rejected["matched_story"]["url"] == original["url"], rejected)


def test_recent_publication_blocks_repeat_of_announced_future_mandate() -> None:
    """A summary sentence naming a date after the candidate's is reported, not a preview.

    Regression for 2026-11-25/27 Agents: Google's post made the Workspace MCP
    servers generally available and required AI agents to use them from
    February 1, 2027; a 11-27 Wired-style write-up of that mandate re-ran as the
    lead because the mandate sentence was dropped as a preview and the article
    was three days after the announcement.
    """
    original = {
        "title": "Simplifying agent access while keeping organizations in control: MCP servers, "
                 "CLI and more",
        "event": "Google announced new ways for AI agents to access Google Workspace",
        "summary": "Google made its Workspace MCP servers generally available on November 24. "
                   "AI agents must use the Workspace MCP servers to access Gmail, Drive and "
                   "Calendar from February 1, 2027.",
        "url": "https://workspace.google.com/blog/product-announcements/simplifying-agent-access",
        "editorial_significance": "high", "date_published": "2026-11-24",
        "date_confirmed": "2026-11-24",
    }
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-11-25"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['agentic-platform']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [original],
        }))
        run_dir = root / catalog.TOPICS["agentic-platform"]["category"] / "2026-11-27"
        run_dir.mkdir(parents=True)
        repeat = {
            "title": "Google Will Make AI Agents Use Its Workspace MCP Servers. The Gmail One "
                     "Can't Send Email",
            "event": "Google will require AI agents to use its Workspace MCP servers from "
                     "February 1, 2027",
            "event_terms": ["Workspace MCP servers", "February 1, 2027"],
            "url": "https://www.wired.example/story/google-workspace-mcp-servers-agents",
            "editorial_significance": "high", "date_published": "2026-11-27",
        }
        unrelated = {
            "title": "Anthropic adds scheduled tasks to Claude agents",
            "event": "Anthropic lets Claude agents run scheduled background tasks",
            "event_terms": ["Anthropic", "scheduled tasks"],
            "url": "https://example.com/2026/11/27/claude-scheduled-tasks",
            "editorial_significance": "medium", "date_published": "2026-11-27",
        }
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(
                catalog.TOPICS["agentic-platform"], [copy.deepcopy(repeat), copy.deepcopy(unrelated)],
                run_dir)
        check([item["url"] for item in queue] == [unrelated["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == repeat["url"]
              and rejected["matched_story"]["url"] == original["url"], rejected)


def test_fetch_alternate_repeating_published_story_is_not_assigned() -> None:
    """Another outlet's headline for a new candidate cannot re-run a published story.

    Regression for 2026-10-23 AI & Tech: the NSA advisory candidate passed the
    repeat checks, then Phase 4 substituted an econotimes article that re-ran the
    10-22 PHP vulnerability story.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-10-22"
        published.mkdir(parents=True)
        (published / f"{catalog.TOPICS['ai-tech']['web_slug']}.json").write_text(json.dumps({
            "status": "published", "fresh": [PHP_FLAWS_STORY],
        }))
        run_dir = root / catalog.TOPICS["ai-tech"]["category"] / "2026-10-23"
        run_dir.mkdir(parents=True)
        repeating = "https://www.econotimes.com/OpenAI-Wiz-agents-PHP-flaws-1730001"
        clean = "https://www.bleepingcomputer.com/news/security/nsa-php-advisory/"
        advisory = {
            "title": "NSA urges organizations to apply PHP security update",
            "event": "NSA issued an advisory urging PHP administrators to update",
            "event_terms": ["NSA advisory", "PHP security update"],
            "url": "https://www.nsa.gov/Press-Room/advisories/php-security-update/",
            "editorial_significance": "high", "date_published": "2026-10-22",
            "attention": {"status": "ok", "evidence": {"same_event_urls": [
                {"url": repeating, "domain": "econotimes.com",
                 "title": "OpenAI and Wiz agents uncover critical PHP flaws", "source": "panel"},
                {"url": clean, "domain": "bleepingcomputer.com",
                 "title": "NSA advisory tells admins to apply PHP security update", "source": "panel"},
            ]}},
        }
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["ai-tech"], [copy.deepcopy(advisory)], run_dir, [])
        check([item["url"] for item in queue] == [advisory["url"]], f"queue={queue!r}")
        check([entry["url"] for entry in queue[0]["fetch_alternates"]] == [clean],
              queue[0]["fetch_alternates"])
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["alternate_recent_coverage_rejected"]
        check(rejected["url"] == repeating
              and rejected["matched_story"]["url"] == PHP_FLAWS_STORY["url"], rejected)


def test_candidate_dropped_when_same_story_alternate_repeats_published_story() -> None:
    """A candidate whose own wording misses the ledger is dropped when its alternate repeats.

    Regression for 2026-12-18/19 World: Al Jazeera's report of the 12-17 Iran tanker
    attacks published the day after splash247's; Phase 3 rejected two same-story
    alternates as repeats of the splash247 story but kept the candidate.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-12-18"
        published.mkdir(parents=True)
        splash = "https://splash247.com/2026/12/18/eight-tankers-hit-as-iran-escalates-hormuz-campaign/"
        (published / f"{catalog.TOPICS['world']['web_slug']}.json").write_text(json.dumps({
            "status": "published",
            "fresh": [{
                "title": "Eight tankers hit as Iran escalates Hormuz campaign",
                "event": "Iran hit at least eight tankers in 24 hours, setting the VLCC Mulberry "
                         "ablaze with three crew missing",
                "event_terms": ["VLCC Mulberry", "eight tankers"],
                "url": splash, "editorial_significance": "high", "date_published": "2026-12-17",
            }],
        }))
        run_dir = root / catalog.TOPICS["world"]["category"] / "2026-12-19"
        run_dir.mkdir(parents=True)
        candidate = {
            "title": "Iran attacks most tankers in single day since start of war",
            "event": "Iran attacked the largest number of tankers in one day since the war began",
            "event_terms": ["Iran tanker attacks"],
            "url": "https://www.aljazeera.com/news/2026/12/17/iran-attacks-most-tankers-in-single-day-since-start-of-war",
            "editorial_significance": "high", "date_published": "2026-12-17",
        }
        alternate = {
            "title": "Eight tankers hit as Iran escalates Hormuz campaign; VLCC Mulberry ablaze",
            "event": "Iran attacked the largest number of tankers in a single day since the war began",
            "event_terms": ["Iran tanker attacks", "VLCC Mulberry"],
            "url": "https://www.ibtimes.example/iran-eight-tankers-hit-mulberry-ablaze-1",
            "date_published": "2026-12-17",
        }
        unrelated = {
            "title": "Chile elects new president in runoff",
            "event": "Chilean voters elected a new president in a runoff",
            "event_terms": ["Chile runoff"],
            "url": "https://example.com/2026/12/18/chile-runoff",
            "editorial_significance": "medium", "date_published": "2026-12-18",
        }
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(
                catalog.TOPICS["world"], [copy.deepcopy(candidate), copy.deepcopy(unrelated)],
                run_dir, [copy.deepcopy(candidate), alternate, copy.deepcopy(unrelated)])
        check([item["url"] for item in queue] == [unrelated["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == candidate["url"], rejected)
        check(rejected["matched_alternate"]["url"] == alternate["url"], rejected)
        check(rejected["matched_keys"] == [contracts.coverage_key(splash)], rejected)


def test_candidate_with_new_angle_dropped_when_corroborated_alternate_repeats() -> None:
    """A new-angle headline cannot re-run a story its alternates repeat.

    Regression for 2026-12-24/27 World: the farm bill signing ran again under a
    California/Schiff headline; its attention alternates were caught as repeats
    of the 12-24 CBS story but failed the headline-overlap gate against the
    candidate, so the candidate itself was kept.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-12-24"
        published.mkdir(parents=True)
        cbs = "https://www.cbsnews.com/news/trump-signs-farm-bill-mar-a-lago/"
        (published / f"{catalog.TOPICS['world']['web_slug']}.json").write_text(json.dumps({
            "status": "published",
            "fresh": [{
                "title": "Trump signs sweeping 5-year farm bill at Mar-a-Lago",
                "event": "President Trump signed the five-year $1.4 trillion farm bill "
                         "at Mar-a-Lago on December 23",
                "event_terms": ["farm bill", "Mar-a-Lago signing"],
                "url": cbs, "editorial_significance": "high", "date_published": "2026-12-23",
            }],
        }))
        run_dir = root / catalog.TOPICS["world"]["category"] / "2026-12-27"
        run_dir.mkdir(parents=True)
        candidate = {
            "title": "Trump signs 2026 Farm Bill, enacting California priorities "
                     "championed by Sen. Adam Schiff",
            "event": "Trump signed the five-year $1.4 trillion farm bill, which includes "
                     "California priorities",
            "event_terms": ["2026 Farm Bill", "California priorities"],
            "url": "https://www.ivpressonline.com/news/trump-signs-2026-farm-bill-schiff",
            "editorial_significance": "high", "date_published": "2026-12-26",
            "attention": {"status": "ok", "evidence": {"same_event_urls": [
                {"url": "https://www.agweb.com/news/policy/trump-signs-farm-bill-mar-a-lago",
                 "domain": "agweb.com", "source": "panel",
                 "title": "Trump signs sweeping five-year farm bill at Mar-a-Lago"},
            ]}},
        }
        unrelated = {
            "title": "Chile elects new president in runoff",
            "event": "Chilean voters elected a new president in a runoff",
            "event_terms": ["Chile runoff"],
            "url": "https://example.com/2026/12/26/chile-runoff",
            "editorial_significance": "medium", "date_published": "2026-12-26",
        }
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(
                catalog.TOPICS["world"], [copy.deepcopy(candidate), copy.deepcopy(unrelated)],
                run_dir, [copy.deepcopy(candidate), copy.deepcopy(unrelated)])
        check([item["url"] for item in queue] == [unrelated["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == candidate["url"], rejected)
        check(rejected["matched_keys"] == [contracts.coverage_key(cbs)], rejected)


def test_candidate_dropped_when_two_publishers_alternates_repeat_story() -> None:
    """Two publishers' alternates repeating one covered story drop a new-angle candidate.

    Regression for 2026-12-26/27: Agents ran OpenAI's EIM-1 report on 12-26 and
    AI & Tech re-ran it on 12-27 under a different headline angle.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        published = root / "news" / "publications" / "2026-12-26"
        published.mkdir(parents=True)
        original = "https://www.digitaltrends.com/computing/openai-eim-1-report-wedding-daughter-model/"
        (published / f"{catalog.TOPICS['agentic-platform']['web_slug']}.json").write_text(json.dumps({
            "status": "published",
            "fresh": [{
                "title": "OpenAI EIM-1 report describes a wedding and a 'daughter' model",
                "event": "OpenAI published its EIM-1 report describing an agent that planned "
                         "a wedding and trained a daughter model",
                "event_terms": ["EIM-1 report", "daughter model"],
                "url": original, "editorial_significance": "high", "date_published": "2026-12-26",
            }],
        }))
        run_dir = root / catalog.TOPICS["ai-tech"]["category"] / "2026-12-27"
        run_dir.mkdir(parents=True)
        candidate = {
            "title": "OpenAI's strangest experiment yet raises questions about autonomy",
            "event": "Gizmodo examined what OpenAI's newest research says about how far "
                     "autonomous systems should go",
            "event_terms": ["OpenAI autonomy research"],
            "url": "https://gizmodo.com/openai-strangest-experiment-autonomy-2000700001",
            "editorial_significance": "high", "date_published": "2026-12-27",
            "attention": {"status": "ok", "evidence": {"same_event_urls": [
                {"url": "https://www.theverge.com/ai/openai-eim-1-report-wedding-daughter-model",
                 "domain": "theverge.com", "source": "panel",
                 "title": "OpenAI EIM-1 report: agent planned a wedding, trained a 'daughter' model"},
                {"url": "https://www.engadget.com/ai/openai-eim-1-daughter-model-wedding-1200.html",
                 "domain": "engadget.com", "source": "panel",
                 "title": "OpenAI's EIM-1 report details a wedding and a 'daughter' model"},
            ]}},
        }
        unrelated = {
            "title": "Nvidia ships new datacenter GPU",
            "event": "Nvidia began shipping a new datacenter GPU",
            "event_terms": ["Nvidia datacenter GPU"],
            "url": "https://example.com/2026/12/27/nvidia-gpu",
            "editorial_significance": "medium", "date_published": "2026-12-27",
        }
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(
                catalog.TOPICS["ai-tech"], [copy.deepcopy(candidate), copy.deepcopy(unrelated)],
                run_dir, [copy.deepcopy(candidate), copy.deepcopy(unrelated)])
        check([item["url"] for item in queue] == [unrelated["url"]], f"queue={queue!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        (rejected,) = artifact["recent_coverage_rejected"]
        check(rejected["url"] == candidate["url"], rejected)
        check(rejected["matched_keys"] == [contracts.coverage_key(original)], rejected)


def test_phase_two_ledger_drops_redated_url_of_covered_article() -> None:
    """Phase 2's recent-coverage ledger drops a re-dated republication.

    Regression for 2026-10-17/18 AI & Tech: TechCrunch moved the Replit/Anthropic
    story from /2026/10/16/<slug> to /2026/10/17/<slug>/; the exact ledger key
    missed it. Same-slug matching must stay host-bound and skip short slugs.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        today = "2026-10-18"
        run_dir = root / catalog.TOPICS["ai-tech"]["category"] / today
        run_dir.mkdir(parents=True)
        prior = root / catalog.TOPICS["ai-tech"]["category"] / "2026-10-17"
        prior.mkdir(parents=True)
        (prior / "06-curated.json").write_text(json.dumps({"fresh": [
            {"url": "https://techcrunch.com/2026/10/16/replit-is-no-longer-working-with-anthropic-ceo-says"},
            {"url": "https://techcrunch.com/2026/10/16/daily-crunch"},
        ]}))

        def finding(title: str, url: str) -> dict:
            return {
                "title": title, "url": url, "source_domain": "example.com",
                "date_published": "2026-10-17", "summary": f"{title} summary.",
                "category": "AI", "editorial_significance": "medium",
                "event": title, "event_terms": [title, "event"],
            }

        findings = [
            finding("Replit makes OpenAI its default over Anthropic, CEO says",
                    "https://techcrunch.com/2026/10/17/replit-is-no-longer-working-with-anthropic-ceo-says/"),
            finding("Other outlet same slug",
                    "https://example.com/2026/10/17/replit-is-no-longer-working-with-anthropic-ceo-says"),
            finding("Daily Crunch next edition", "https://techcrunch.com/2026/10/17/daily-crunch"),
        ]
        with patch(
            "daily_news.runtime._call_llm_proxy",
            return_value=json.dumps({"approved": copy.deepcopy(findings), "rejected": []}),
        ):
            fresh = research.phase_2_judge_research(
                catalog.TOPICS["ai-tech"], copy.deepcopy(findings), run_dir,
            )
        check(
            sorted(item["title"] for item in fresh)
            == ["Daily Crunch next edition", "Other outlet same slug"],
            f"re-dated covered article re-entered Phase 2: {fresh!r}",
        )




def _shared_url_findings(today: str) -> tuple[str, list[dict]]:
    """Two distinct raw findings the research model attributed to one URL."""
    url = "https://www.techpowerup.com/350844/shared-roundup"

    def finding(title: str, event: str, terms: list[str], basis: str) -> dict:
        return {
            "title": title,
            "url": url,
            "source_domain": "techpowerup.com",
            "date_published": today,
            "summary": f"{title} summary.",
            "category": "Consumer & Edge",
            "research_angle_id": "consumer-edge",
            "editorial_significance": "medium",
            "event": event,
            "event_terms": terms,
            "significance_evidence": {
                "basis": basis, "affected_scope": "sector", "impact": f"{event} impact.",
            },
        }

    return url, [
        finding("Community Mod Brings DLSS 5 to AMD Radeon GPUs",
                "Community developers ported DLSS 5 neural rendering to Radeon",
                ["DLSS 5 on AMD", "DLSS-NR-on-AMD"], "major_product_or_platform_shift"),
        finding("Thermal Grizzly and Noctua Launch WireView Pro II",
                "Thermal Grizzly and Noctua released the WireView Pro II",
                ["WireView Pro II", "Thermal Grizzly WireView"], "security_or_safety_incident"),
    ]


def _judge_batch_reply(approve_title: str, drop_ids: bool):
    """Fake Phase 2 judge: echoes one finding as approved (event prose garbled,
    as the model may), rejects the rest, optionally losing finding_id."""
    def reply(system: str, user: str, model: str | None = None) -> str:
        start = user.index("## Findings to evaluate")
        batch_json = user[user.index("[", start):user.index("\n\nEvaluate each finding")]
        items = json.loads(batch_json)
        approved, rejected = [], []
        for item in items:
            if drop_ids:
                item.pop("finding_id", None)
            if item["title"] == approve_title:
                item["event"] = "model-rewritten event"
                approved.append(item)
            else:
                rejected.append({"finding": item, "reason": "low significance"})
        return json.dumps({"approved": approved, "rejected": rejected})
    return reply


def test_phase_two_shared_url_findings_keep_their_own_metadata() -> None:
    """Two raw findings sharing one URL must each keep their own event metadata.

    Regression for ai-hardware 2026-09-28: the DLSS-on-AMD and WireView Pro II
    findings shared a TechPowerUp URL; Phase 2 restored metadata keyed by URL
    alone, so the approved DLSS story shipped WireView's event, event_terms,
    and significance_evidence.
    """
    with tempfile.TemporaryDirectory() as temporary:
        today = datetime.now(timezone.utc).date().isoformat()
        run_dir = Path(temporary) / catalog.TOPICS["ai-hardware"]["category"] / today
        run_dir.mkdir(parents=True)
        url, findings = _shared_url_findings(today)
        dlss = findings[0]
        with patch("daily_news.runtime._call_llm_proxy",
                   side_effect=_judge_batch_reply(dlss["title"], drop_ids=False)):
            fresh = research.phase_2_judge_research(
                catalog.TOPICS["ai-hardware"], copy.deepcopy(findings), run_dir,
            )
        check([item["title"] for item in fresh] == [dlss["title"]], fresh)
        story = fresh[0]
        for field in ("event", "event_terms", "significance_evidence"):
            check(story[field] == dlss[field],
                  f"{field} restored from the other finding sharing {url}: {story[field]!r}")
        check("finding_id" not in story, "run-local finding_id leaked into the artifact")


def test_phase_two_drops_unidentified_shared_url_finding() -> None:
    """A judged finding that lost its finding_id and shares its URL with another
    source finding cannot be matched to its own metadata, so it is dropped;
    a lost id on a URL only one finding carries still restores by URL."""
    with tempfile.TemporaryDirectory() as temporary:
        today = datetime.now(timezone.utc).date().isoformat()
        run_dir = Path(temporary) / catalog.TOPICS["ai-hardware"]["category"] / today
        run_dir.mkdir(parents=True)
        _, findings = _shared_url_findings(today)
        with patch("daily_news.runtime._call_llm_proxy",
                   side_effect=_judge_batch_reply(findings[0]["title"], drop_ids=True)):
            fresh = research.phase_2_judge_research(
                catalog.TOPICS["ai-hardware"], copy.deepcopy(findings), run_dir,
            )
        check(fresh == [], f"unidentifiable shared-URL finding survived: {fresh!r}")
        judged = json.loads((run_dir / "02-research-judged.json").read_text())
        check(any(r.get("reason") == "unidentified_shared_url" for r in judged["rejected"]),
              judged["rejected"])

        unique = copy.deepcopy(findings[0])
        unique["url"] = "https://www.techpowerup.com/350997/unique-story"
        run_dir = Path(temporary) / "unique" / catalog.TOPICS["ai-hardware"]["category"] / today
        run_dir.mkdir(parents=True)
        with patch("daily_news.runtime._call_llm_proxy",
                   side_effect=_judge_batch_reply(unique["title"], drop_ids=True)):
            fresh = research.phase_2_judge_research(
                catalog.TOPICS["ai-hardware"], [copy.deepcopy(unique)], run_dir,
            )
        check([item["event"] for item in fresh] == [unique["event"]], fresh)


def _judge_source_findings(today: str) -> list[dict]:
    """Three distinct raw findings, each on its own URL."""
    def finding(slug: str, title: str, significance: str) -> dict:
        return {
            "title": title,
            "url": f"https://example.com/agents/{slug}",
            "source_domain": "example.com",
            "date_published": today,
            "summary": f"{title} summary.",
            "category": "Platforms",
            "research_angle_id": "platforms",
            "editorial_significance": significance,
            "event": f"{title} event",
            "event_terms": [title, slug],
            "significance_evidence": {
                "basis": "major_product_or_platform_shift",
                "affected_scope": "sector",
                "impact": f"{title} impact.",
            },
        }
    return [
        finding("checkpoint-issues", "LangGraph checkpoint issue cluster", "medium"),
        finding("thinkingbox-bench", "ThinkingBox-Bench benchmark blog", "medium"),
        finding("red-team-post", "Agent red-team engineering post", "high"),
    ]


def _run_judge_shapes(run_dir: Path, findings: list[dict], shape) -> tuple[list[dict], dict, str]:
    """Run Phase 2 with a fake judge that approves `shape(items)` and rejects
    nothing else; returns (fresh, judged artifact, captured stdout)."""
    def reply(system: str, user: str, model: str | None = None) -> str:
        start = user.index("## Findings to evaluate")
        items = json.loads(user[user.index("[", start):user.index("\n\nEvaluate each finding")])
        return json.dumps({"approved": shape(items), "rejected": []})

    out = io.StringIO()
    with patch("daily_news.runtime._call_llm_proxy", side_effect=reply), \
            contextlib.redirect_stdout(out):
        fresh = research.phase_2_judge_research(
            catalog.TOPICS["agentic-platform"], copy.deepcopy(findings), run_dir,
        )
    judged = json.loads((run_dir / "02-research-judged.json").read_text())
    return fresh, judged, out.getvalue()


def _judge_run_dir(root: Path, name: str, today: str) -> Path:
    run_dir = root / name / catalog.TOPICS["agentic-platform"]["category"] / today
    run_dir.mkdir(parents=True)
    return run_dir


def test_phase_two_restores_approvals_with_altered_urls() -> None:
    """Judge approvals keyed by finding_id survive a URL the judge altered and
    take title/summary/date_tag from the source finding.

    Regression for agentic-platform 2026-10-05: the judge log said 3 approved
    but Phase 2 ended with 0 fresh and no record of the 3 approvals.
    """
    with tempfile.TemporaryDirectory() as temporary:
        today = datetime.now(timezone.utc).date().isoformat()
        findings = _judge_source_findings(today)
        run_dir = _judge_run_dir(Path(temporary), "a", today)
        fresh, _, _ = _run_judge_shapes(run_dir, findings, lambda items: [
            {"finding_id": item["finding_id"], "url": f"{item['url']}?src=newsletter&aid=x1"}
            for item in items
        ])
        check([item["title"] for item in fresh] == [f["title"] for f in findings],
              f"approved findings with altered URLs were lost: {fresh!r}")
        for story, source in zip(fresh, findings):
            for field in ("url", "summary", "category", "source_domain", "event", "event_terms"):
                check(story.get(field) == source[field], f"{field} not restored: {story!r}")
            check(story.get("date_tag") == "fresh", story)
            check("finding_id" not in story, "run-local finding_id leaked into the artifact")


def test_phase_two_keeps_bare_string_id_approvals() -> None:
    """A judge that approves by bare finding_id string keeps those findings."""
    with tempfile.TemporaryDirectory() as temporary:
        today = datetime.now(timezone.utc).date().isoformat()
        findings = _judge_source_findings(today)
        run_dir = _judge_run_dir(Path(temporary), "b", today)
        fresh, _, _ = _run_judge_shapes(
            run_dir, findings, lambda items: [item["finding_id"] for item in items],
        )
        check([item["title"] for item in fresh] == [f["title"] for f in findings],
              f"bare-string id approvals were lost: {fresh!r}")
        check(all(item.get("summary") and item.get("date_tag") == "fresh" for item in fresh), fresh)


def test_phase_two_records_unmatched_judge_approval() -> None:
    """An approval with no id and a URL no source carries is recorded, never lost."""
    with tempfile.TemporaryDirectory() as temporary:
        today = datetime.now(timezone.utc).date().isoformat()
        findings = _judge_source_findings(today)
        run_dir = _judge_run_dir(Path(temporary), "c", today)
        invented = {"title": "Invented story", "url": "https://nowhere.example/invented"}
        fresh, judged, out = _run_judge_shapes(
            run_dir, findings, lambda items: [copy.deepcopy(invented)],
        )
        check(fresh == [], fresh)
        unmatched = [r for r in judged["rejected"] if r.get("reason") == "unmatched_judge_output"]
        check(len(unmatched) == 1 and unmatched[0]["finding"] == invented,
              f"unmatched approval was not recorded: {judged['rejected']!r}")
        check("[WARN] judge_research — 1 approved item(s) could not be matched" in out, out)


def test_phase_two_rejects_id_url_conflict() -> None:
    """An id naming one finding with another finding's URL is ambiguous."""
    with tempfile.TemporaryDirectory() as temporary:
        today = datetime.now(timezone.utc).date().isoformat()
        findings = _judge_source_findings(today)
        run_dir = _judge_run_dir(Path(temporary), "d", today)
        fresh, judged, _ = _run_judge_shapes(run_dir, findings, lambda items: [
            {**items[0], "url": items[1]["url"]},
        ])
        check(fresh == [], f"id/URL conflict shipped a finding: {fresh!r}")
        check([r.get("reason") for r in judged["rejected"]] == ["ambiguous_judge_output"],
              judged["rejected"])


def test_phase_two_applies_judge_significance() -> None:
    """The judge's editorial_significance adjustment is the one change kept."""
    with tempfile.TemporaryDirectory() as temporary:
        today = datetime.now(timezone.utc).date().isoformat()
        findings = _judge_source_findings(today)
        run_dir = _judge_run_dir(Path(temporary), "e", today)
        fresh, _, _ = _run_judge_shapes(run_dir, findings, lambda items: [
            {"finding_id": items[2]["finding_id"], "editorial_significance": "Low",
             "title": "Judge-rewritten title"},
            {"finding_id": items[0]["finding_id"]},
        ])
        by_url = {item["url"]: item for item in fresh}
        lowered = by_url[findings[2]["url"]]
        check(lowered["editorial_significance"] == "low", lowered)
        check(lowered["title"] == findings[2]["title"], "judge rewrote the source title")
        check(by_url[findings[0]["url"]]["editorial_significance"] == "medium", fresh)


def test_runtime_preflight_fails_closed_on_missing_symbol() -> None:
    workflow.validate_runtime_contract()
    with patch.object(catalog, "CROSS_DAY_DEDUP_DAYS", None):
        raised = False
        try:
            workflow.validate_runtime_contract()
        except RuntimeError as error:
            raised = "CROSS_DAY_DEDUP_DAYS" in str(error)
        check(raised, "preflight accepted a missing cross-day dedup contract")

    with tempfile.TemporaryDirectory() as temporary:
        missing_config = Path(temporary) / "missing-digest-config.yml"
        with patch.object(runtime, "DIGEST_OMP_CONFIG", missing_config):
            raised = False
            try:
                workflow.validate_runtime_contract()
            except RuntimeError as error:
                raised = "DIGEST_OMP_CONFIG" in str(error)
            check(raised, "preflight accepted a missing digest OMP config")

        valid_chain = (
            "modelRoles:\n  web: openai-codex/gpt-5.6-luna\n"
            "retry:\n  fallbackChains:\n    web:\n"
            "      - anthropic/claude-haiku-4-5\n      - web/searxng\n"
        )
        searxng_block = "searxng:\n  endpoint: http://localhost:8080\n  categories: general,news\n"
        for name, text, expected, message in (
            ("no-claude",
             "modelRoles:\n  web: openai-codex/gpt-5.6-luna\n"
             "retry:\n  fallbackChains:\n    web:\n      - web/searxng\n" + searxng_block,
             "web search chain", "preflight accepted a chain without the Claude fallback"),
            ("legacy-order",
             valid_chain + "providers:\n  webSearchOrder:\n    - codex\n    - searxng\n" + searxng_block,
             "webSearchOrder is retired", "preflight accepted the retired webSearchOrder key"),
        ):
            wrong_config = Path(temporary) / f"{name}-digest-config.yml"
            wrong_config.write_text(text)
            with patch.object(runtime, "DIGEST_OMP_CONFIG", wrong_config):
                raised = False
                try:
                    workflow.validate_runtime_contract()
                except RuntimeError as error:
                    raised = expected in str(error)
                check(raised, message)

        localized_config = Path(temporary) / "localized-digest-config.yml"
        localized_config.write_text(valid_chain + searxng_block + "  language: en\n")
        with patch.object(runtime, "DIGEST_OMP_CONFIG", localized_config):
            raised = False
            try:
                workflow.validate_runtime_contract()
            except RuntimeError as error:
                raised = "language must remain unset" in str(error)
            check(raised, "preflight accepted a forced search language")


def test_model_credential_preflight_requires_a_usable_research_provider() -> None:
    declared = {"opencode-go": {"baseUrl": "http://proxy.test/v1", "models": {"deepseek-v4.1-flash"}}}
    dead = 'No active credential found for provider "anthropic".'

    def run(models, states, offline=""):
        checked: list[str] = []

        def fake_error(provider):
            checked.append(provider)
            result = states.get(provider)
            return result.pop(0) if isinstance(result, list) else result

        out = io.StringIO()
        error = None
        with patch.dict(os.environ, {"DAILY_NEWS_OFFLINE": offline}), \
             patch("daily_news.runtime._load_providers", return_value=declared), \
             patch.object(runtime, "MODEL", models[0]), \
             patch.object(runtime, "MODEL_FALLBACK", models[1]), \
             patch.object(runtime, "MODEL_REVIEWER", models[2]), \
             patch.object(runtime, "omp_credential_error", side_effect=fake_error), \
             patch.object(workflow, "OMP_CREDENTIAL_RETRY_SECONDS", 0), \
             contextlib.redirect_stdout(out):
            try:
                workflow.validate_model_credentials()
            except RuntimeError as raised:
                error = str(raised)
        return error, checked, out.getvalue()

    opus, sonnet = "anthropic/claude-opus-5-5:medium", "anthropic/claude-sonnet-5-5:high"
    codex, bare = "openai-codex/gpt-5.6-luna", "deepseek-v4.1-flash"

    error, checked, out = run((opus, sonnet, opus), {})
    check(error is None and checked == ["anthropic"] and "WARN" not in out, (error, checked, out))

    error, _, _ = run((opus, sonnet, opus), {"anthropic": dead})
    check(error is not None and "No active credential found" in error and "research" in error, error)

    error, _, out = run((opus, codex, opus), {"anthropic": dead})
    check(error is None and "WARN" in out and "anthropic" in out, (error, out))

    error, _, _ = run((opus, codex, opus), {"anthropic": dead, "openai-codex": "expired"})
    check(error is not None and "anthropic" in error and "openai-codex" in error, error)

    error, _, out = run((opus, sonnet, codex), {"openai-codex": "expired"})
    check(error is None and "openai-codex" in out, (error, out))

    error, checked, _ = run((bare, bare, bare), {"anthropic": dead})
    check(error is None and checked == [], (error, checked))

    error, _, out = run((bare, sonnet, bare), {"anthropic": dead})
    check(error is None and "WARN" in out, (error, out))

    # A transient probe failure is retried once before it can cancel the edition.
    error, checked, out = run((opus, sonnet, opus), {"anthropic": ["refresh timed out", None]})
    check(error is None and checked == ["anthropic", "anthropic"] and "WARN" not in out,
          (error, checked, out))

    error, checked, out = run((opus, sonnet, opus), {"anthropic": dead}, offline="1")
    check(error is None and checked == [] and "skipped" in out, (error, checked, out))


def test_omp_credential_probe_never_captures_the_token() -> None:
    calls = []

    class Done:
        def __init__(self, returncode, stderr=""):
            self.returncode, self.stderr, self.stdout = returncode, stderr, None

    results = iter([
        Done(0),
        Done(1, 'No active credential found for provider "anthropic".\nConfigured providers: openai-codex\n'),
        Done(1),
        FileNotFoundError("omp"),
        runtime.subprocess.TimeoutExpired(["omp"], 30),
    ])

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        outcome = next(results)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    with patch("daily_news.runtime.subprocess.run", side_effect=fake_run):
        ok, dead, silent, missing, hung = (runtime.omp_credential_error("anthropic") for _ in range(5))
    check(ok is None, ok)
    check(dead == 'No active credential found for provider "anthropic".', dead)
    check("exited 1" in silent and "did not complete" in missing and "did not complete" in hung,
          (silent, missing, hung))
    for cmd, kwargs in calls:
        check(cmd == ["omp", "token", "anthropic"], cmd)
        check(kwargs["stdout"] is runtime.subprocess.DEVNULL, "token stdout must be discarded")


def test_preflight_entrypoint_fails_on_dead_model_login() -> None:
    raised = False
    with patch.object(digest_runner, "validate_runtime_contract"), \
         patch.object(digest_runner, "validate_model_credentials",
                      side_effect=RuntimeError("Daily News preflight failed: dead login")):
        try:
            digest_runner.main(["--preflight"])
        except RuntimeError as error:
            raised = "dead login" in str(error)
    check(raised, "preflight swallowed a dead model login")


def test_phase_inputs_include_actual_code_hashes() -> None:
    baseline = runtime.phase_inputs("contract-test", upstream={"value": 1})
    check(len(baseline["code_hash"]) == 64, baseline)
    for path in (
        Path(runtime.__file__).resolve(),
        runtime.DIGEST_OMP_CONFIG,
        runtime.DIGEST_OMP_SANDBOX,
        runtime.TEMPLATE_PATH,
    ):
        check(str(path) in baseline["code_hashes"], (path, baseline))
    real_hash = runtime.file_sha256

    def changed_hash(path) -> str:
        if Path(path).resolve() == Path(runtime.__file__).resolve():
            return "0" * 64
        return real_hash(path)

    with patch.object(runtime, "file_sha256", changed_hash):
        raised = False
        try:
            runtime.phase_inputs("contract-test", upstream={"value": 1})
        except RuntimeError as error:
            raised = "changed during the run" in str(error)
    check(raised, "mid-run code change did not abort resumable phase")


def test_empty_phase_has_explicit_durable_outcome() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        run_dir = Path(temporary) / "2026-09-01"
        artifact = run_dir / "empty.json"
        inputs = {"code_hash": "stable", "upstream": []}
        state, cached = runtime.begin_or_load_phase(
            run_dir,
            "empty-contract",
            inputs=inputs,
            artifact_path=artifact,
            schema_version=1,
            validator=lambda value: isinstance(value, dict),
        )
        check(cached is None, cached)
        runtime.complete_phase_json(
            state,
            "empty-contract",
            artifact,
            {"items": [], "reason": "no input"},
            outcome="empty",
            reason="no input",
        )
        record = state.phase_record("empty-contract")
        check(record["status"] == "succeeded", record)
        check(record["completion_outcome"] == "empty", record)
        check(record["completion_reason"] == "no input", record)
        _, resumed = runtime.begin_or_load_phase(
            run_dir,
            "empty-contract",
            inputs=inputs,
            artifact_path=artifact,
            schema_version=1,
            validator=lambda value: isinstance(value, dict),
        )
        check(resumed == {"items": [], "reason": "no input"}, resumed)


def test_new_phase_attempt_clears_stale_empty_status_sidecar() -> None:
    """2026-10-22 audit: a recovered phase kept its earlier attempt's sidecar and read as degraded."""
    with tempfile.TemporaryDirectory() as temporary:
        run_dir = Path(temporary) / "2026-09-01"
        artifact = run_dir / "01-research-raw.json"
        sidecar = run_dir / "01-research-raw.status.json"

        def attempt(code_hash: str):
            return runtime.begin_or_load_phase(
                run_dir, "research", inputs={"code_hash": code_hash, "upstream": []},
                artifact_path=artifact, schema_version=1,
                validator=lambda value: isinstance(value, list),
            )

        state, _ = attempt("first")
        runtime.complete_phase_json(state, "research", artifact, [], outcome="empty", reason="no findings")
        check(runtime.write_phase_status(artifact, status="empty", reason="no findings") == sidecar, sidecar)
        _, cached = attempt("first")
        check(cached == [] and sidecar.exists(), "a resumed empty phase lost its status sidecar")

        state, cached = attempt("second")
        check(cached is None, cached)
        runtime.complete_phase_json(state, "research", artifact, [{"title": "Story"}])
        check(not sidecar.exists(), "a recovered phase kept the stale empty-status sidecar")


class _PhaseJev:
    """Deterministic Jev stand-in: relations by headline, fixed importance answers."""

    def ask(self, purpose: str, state: dict, questions: dict) -> dict:
        if "story" in state:
            return {
                "consequence": {"type": "score", "score": 3.0, "confidence": 0.8},
                "scope": {"type": "score", "score": 3.0, "confidence": 0.8},
                **{key: {"type": "noul", "noul": 0.0}
                   for key in ("routine", "binding", "harm", "first", "opinion")},
            }
        return {
            key: {"type": "score", "score": 2.0 if "Quasar" in state["items"][int(key[5:])]["headline"] else 0.0,
                  "confidence": 0.9}
            for key in questions
        }

    def usage(self) -> dict:
        return {"model": "jev-test", "requests": 1, "input_tokens": 10, "failures": 0}


def _write_snapshot(root: Path, edition: str, rows: list[dict], statuses: dict[str, str] | None = None) -> None:
    now = datetime.now(timezone.utc)
    snapshot = {
        "schema_version": attention_sources.SNAPSHOT_SCHEMA_VERSION,
        "id": "fixture-snapshot",
        "window_start": (now - timedelta(hours=30)).isoformat(),
        "window_end": now.isoformat(),
        "built_at": now.isoformat(),
        "elapsed_seconds": 1.0,
        # A non-ok fixture source has used every attempt, so the phase never retries it over the network.
        "sources": {name: {"status": status, "rows": 0,
                           **({"attempts": attention_sources.MAX_SOURCE_ATTEMPTS} if status != "ok" else {})}
                    for name, status in ((name, (statuses or {}).get(name, "ok"))
                                         for name in attention_sources.SOURCES)},
        "rows": rows,
    }
    path = root / edition / "snapshot.json.gz"
    path.parent.mkdir(parents=True)
    path.write_bytes(gzip.compress(json.dumps(snapshot).encode()))


def test_attention_phase_persists_durable_observations() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "run" / "2026-08-25"
        run_dir.mkdir(parents=True)
        fresh = [{
            "title": "Acme ships Quasar 9 accelerator",
            "event": "Acme released the Quasar 9 accelerator.",
            "event_terms": ["Quasar 9 accelerator", "Acme Quasar 9"],
            "url": "https://acme.example/quasar-9",
            "editorial_significance": "medium",
        }]
        now_s = int(datetime.now(timezone.utc).timestamp())
        rows = [
            {"src": "gkg", "t": now_s - 3600, "domain": f"outlet{i}.example",
             "url": f"https://outlet{i}.example/q9", "title": f"Quasar 9 accelerator review number {i}"}
            for i in range(3)
        ] + [{"src": "gkg", "t": now_s - 3600, "domain": "other.example",
              "url": "https://other.example/x", "title": "Acme accelerator earnings call"}] + [
            {"src": "gkg", "t": now_s - 60 * i, "domain": f"local{i}.example",
             "url": f"https://local{i}.example/story-{i}", "title": f"Council agenda item {i} on roads"}
            for i in range(300)
        ]
        _write_snapshot(root / "snapshot", "2026-08-25", rows)
        with (
            patch.dict(os.environ, {"DAILY_NEWS_OFFLINE": ""}),
            patch.object(runtime, "ATTENTION_SNAPSHOT_DIR", root / "snapshot"),
            patch.object(runtime, "ATTENTION_ARCHIVE_DIR", root / "attention"),
            patch.object(runtime, "ATTENTION_HEALTH_LOG_PATH", root / "attention-health.log"),
            patch("jev.load_client", return_value=_PhaseJev()),
        ):
            scored_fresh = research.phase_2b_attention(
                catalog.TOPICS["ai-tech"], fresh, run_dir
            )
        story = scored_fresh[0]
        check((run_dir / "02b-attention.json").exists(), "run attention artifact missing")
        durable = json.loads((root / "attention" / "2026-08-25" / "ai-tech.json").read_text())
        observation = durable["observations"][0]
        check(observation["attention"]["status"] == "ok", observation)
        check(story["attention"] == observation["attention"], (story, observation))
        check(
            story["priority_score"]
            == attention.blended_priority(
                "medium", story["jev_importance"], observation["attention"], section="ai-tech",
            ),
            (story, observation),
        )
        check(observation["attention"]["evidence"]["measures"]["gkg_domains"] == 3, observation)
        check(durable["snapshot"]["id"] == "fixture-snapshot" and "rows" not in durable["snapshot"], durable)
        check(durable["jev"]["status"] == "ok" and durable["excluded_sources"] == {}, durable)
        health = json.loads((root / "attention-health.log").read_text().splitlines()[-1])
        check(health["matched"] == 1 and health["source_availability"] == 1.0, health)


def test_attention_phase_leaves_out_failed_sources_and_unadjudicated_stories() -> None:
    class RelationsDownFor(_PhaseJev):
        def ask(self, purpose: str, state: dict, questions: dict) -> dict:
            if "candidate" in state and "Quasar" in state["candidate"]["headline"]:
                raise jev.JevUnavailable("server", "HTTP 503")
            return super().ask(purpose, state, questions)

    fresh = [
        {"title": "Acme ships Quasar 9 accelerator", "url": "https://acme.example/quasar-9",
         "event_terms": ["Quasar 9 accelerator"], "editorial_significance": "medium"},
        {"title": "Beta opens Nova 2 foundry", "url": "https://beta.example/nova-2",
         "event_terms": ["Nova 2 foundry"], "editorial_significance": "medium"},
    ]
    now_s = int(datetime.now(timezone.utc).timestamp())
    rows = [{"src": "gkg", "t": now_s - 3600, "domain": f"outlet{i}.example",
             "url": f"https://outlet{i}.example/q9", "title": f"Quasar 9 accelerator review number {i}"}
            for i in range(3)] + [
        {"src": "gkg", "t": now_s - 60 * i, "domain": f"local{i}.example",
         "url": f"https://local{i}.example/story-{i}", "title": f"Council agenda item {i} on roads"}
        for i in range(300)
    ]

    def run_phase(statuses: dict[str, str], client: _PhaseJev) -> tuple[list[dict], dict]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            run_dir = root / "run" / "2026-08-25"
            run_dir.mkdir(parents=True)
            _write_snapshot(root / "snapshot", "2026-08-25", rows, statuses)
            with (
                patch.dict(os.environ, {"DAILY_NEWS_OFFLINE": ""}),
                patch.object(runtime, "ATTENTION_SNAPSHOT_DIR", root / "snapshot"),
                patch.object(runtime, "ATTENTION_ARCHIVE_DIR", root / "attention"),
                patch.object(runtime, "ATTENTION_HEALTH_LOG_PATH", root / "attention-health.log"),
                patch("jev.load_client", return_value=client),
            ):
                scored = research.phase_2b_attention(catalog.TOPICS["ai-tech"], fresh, run_dir)
            return scored, json.loads((root / "attention" / "2026-08-25" / "ai-tech.json").read_text())

    complete, _ = run_phase({}, _PhaseJev())
    panel_partial, durable = run_phase({"panel": "partial"}, _PhaseJev())
    check(durable["excluded_sources"] == {"panel": "partial"}, durable["excluded_sources"])
    quasar = panel_partial[0]["attention"]
    check(quasar["status"] == "ok" and "panel" not in quasar["normalized_signals"], quasar)
    check(quasar["evidence"]["sources_excluded"] == ["panel"], quasar)
    # The covered story keeps its measured press; the failed panel counts as nothing, not zero.
    check(quasar["digest_prominence"] > complete[0]["attention"]["digest_prominence"], (quasar, complete[0]))

    scored, durable = run_phase({}, RelationsDownFor())
    quasar, nova = scored
    check(quasar["attention"]["status"] == "unavailable", quasar)
    check(quasar["attention"]["evidence"]["unavailable_reason"] == "adjudication_failed", quasar)
    check(
        quasar["priority_score"]
        == attention.importance_score("medium", quasar["jev_importance"], section="ai-tech"),
        quasar,
    )
    check(nova["attention"]["status"] == "no_matches", nova)
    check(durable["jev"]["status"] == "degraded" and durable["jev"]["unadjudicated_stories"] == 1, durable["jev"])


def test_offline_attention_phase_never_reaches_the_network() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "run" / "2026-08-25"
        run_dir.mkdir(parents=True)
        fresh = [{"title": "Offline event", "url": "https://example.com/offline",
                  "editorial_significance": "low"}]
        with (
            patch.dict(os.environ, {"DAILY_NEWS_OFFLINE": "1"}),
            patch.object(runtime, "ATTENTION_SNAPSHOT_DIR", root / "snapshot"),
            patch.object(runtime, "ATTENTION_ARCHIVE_DIR", root / "attention"),
            patch.object(runtime, "ATTENTION_HEALTH_LOG_PATH", root / "attention-health.log"),
            patch("daily_news.attention_sources.collect_snapshot",
                  side_effect=AssertionError("offline runs must not collect")),
            patch("jev.load_client", side_effect=AssertionError("offline runs must not call Jev")),
        ):
            scored_fresh = research.phase_2b_attention(
                catalog.TOPICS["world"], fresh, run_dir
            )
        check(scored_fresh[0]["priority_score"] == attention.EDITORIAL_POINTS["low"], scored_fresh)
        durable = json.loads((root / "attention" / "2026-08-25" / "world.json").read_text())
        check(durable["observations"][0]["attention"]["status"] == "unavailable", durable)
        check(durable["jev"]["status"] == "offline", durable["jev"])
        check(not (root / "snapshot").exists(), "offline runs must not create a snapshot store")


def test_phase_three_uses_product_priority() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "ai-tech" / "2026-08-25"
        run_dir.mkdir(parents=True)
        fresh = [
            {
                "title": "High consequence, quieter coverage",
                "url": "https://example.com/consequence",
                "editorial_significance": "high",
                "priority_score": 76.0,
                "date_published": "2026-08-25",
            },
            {
                "title": "Medium consequence, attention breakout",
                "url": "https://example.com/breakout",
                "editorial_significance": "medium",
                "priority_score": 89.0,
                "date_published": "2026-08-25",
            },
        ]
        with patch.object(runtime, "DIGESTS_DIR", root):
            queue = research.phase_3_rank(catalog.TOPICS["ai-tech"], fresh, run_dir)
        check(
            [item["title"] for item in queue]
            == [
                "Medium consequence, attention breakout",
                "High consequence, quieter coverage",
            ],
            queue,
        )
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        check(
            artifact["ranking_schema_version"] == catalog.RANKING_SCHEMA_VERSION,
            artifact,
        )


def test_phase_three_ranks_date_unverified_after_dated() -> None:
    """Date-unverified findings only fill fetch slots dated findings leave free."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "gaming-digest" / "2026-10-18"
        run_dir.mkdir(parents=True)
        fresh = [
            {"title": "Undated championship final", "url": "https://example.com/final",
             "editorial_significance": "high", "priority_score": 95.0,
             "date_published": "", "date_unverified": True},
            {"title": "Dated patch notes", "url": "https://example.com/patch",
             "editorial_significance": "low", "priority_score": 20.0,
             "date_published": "2026-10-18"},
        ]
        with patch.object(runtime, "DIGESTS_DIR", root), patch.object(research, "FRESH_CAP", 1):
            queue = research.phase_3_rank(catalog.TOPICS["gaming"], copy.deepcopy(fresh), run_dir)
        check([item["url"] for item in queue] == ["https://example.com/patch"], queue)

        uncapped_dir = root / "uncapped" / "gaming-digest" / "2026-10-18"
        uncapped_dir.mkdir(parents=True)
        with patch.object(runtime, "DIGESTS_DIR", root / "uncapped"):
            queue = research.phase_3_rank(catalog.TOPICS["gaming"], copy.deepcopy(fresh), uncapped_dir)
        check([item["url"] for item in queue]
              == ["https://example.com/patch", "https://example.com/final"], queue)


def _record_fetches(urls: list[str]):
    def fake_omp(prompt: str, **kwargs: object) -> str:
        url = prompt.split("Fetch this article: ", 1)[1].splitlines()[0]
        urls.append(url)
        return json.dumps({
            "title": "Fetched", "url": url, "date_confirmed": "2026-09-27",
            "author": "", "summary": "A detailed factual summary.",
            "key_details": ["detail"], "fetch_success": True,
        })
    return fake_omp


def test_hard_paywall_story_never_reaches_fetch() -> None:
    check(contracts.hard_paywall_domain("https://amp.washingtonpost.com/x") == "washingtonpost.com",
          "subdomain of a paywalled publisher not matched")
    check(contracts.hard_paywall_domain("WWW.TheInformation.com/articles/x") == "theinformation.com",
          "scheme-less mixed-case host not matched")
    check(contracts.hard_paywall_domain("https://notwashingtonpost.com/x") is None,
          "suffix without a label boundary matched")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / catalog.TOPICS["world"]["category"] / "2026-09-27"
        run_dir.mkdir(parents=True)
        paywalled = [
            ("https://www.washingtonpost.com/weather/2026/09/26/noreaster/", 95.0,
             "Major nor'easter batters East Coast", ["nor'easter", "coastal flooding"]),
            ("https://amp.washingtonpost.com/science/2026/09/26/dogs-words/", 94.0,
             "Dogs learn words the same way babies do", ["dog word learning"]),
            ("https://www.theinformation.com/articles/chip-talks", 93.0,
             "Anthropic in talks with Samsung on custom chips", ["Samsung custom chips"]),
        ]
        fresh = [{
            "title": title, "url": url, "priority_score": score,
            "editorial_significance": "medium", "date_published": "2026-09-27",
            "event": title, "event_terms": terms,
        } for url, score, title, terms in paywalled]
        fresh.append({
            "title": "Mortgage rates break past 7%", "url": "https://wboi.org/mortgage-rates",
            "priority_score": 50.0, "editorial_significance": "medium",
            "date_published": "2026-09-27", "event": "Mortgage rates top 7%",
            "event_terms": ["mortgage rates"],
        })
        research_findings = copy.deepcopy(fresh)
        fetched: list[str] = []
        with patch.object(runtime, "DIGESTS_DIR", root), \
                patch.object(runtime, "ARTICLE_CACHE_DIR", root / "cache"), \
                patch.object(research, "FRESH_CAP", 1), \
                patch.object(runtime, "_call_omp_p", side_effect=_record_fetches(fetched)):
            queue = research.phase_3_rank(
                catalog.TOPICS["world"], fresh, run_dir, research_findings,
            )
            research.phase_4_fetch(catalog.TOPICS["world"], queue, run_dir)
        # The paywalled stories rank first, so they must be gone before the cap
        # or the one fresh slot is wasted on an unreadable page.
        check(fetched == ["https://wboi.org/mortgage-rates"], f"fetched={fetched!r}")
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        check(
            sorted(item["url"] for item in artifact["paywall_dropped"])
            == sorted(url for url, *_ in paywalled),
            artifact["paywall_dropped"],
        )
        check(artifact["paywall_substituted"] == [], artifact["paywall_substituted"])


def test_hard_paywall_story_uses_alternate_source() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / catalog.TOPICS["world"]["category"] / "2026-09-27"
        run_dir.mkdir(parents=True)
        wapo = "https://www.washingtonpost.com/national-security/2026/09/26/trump-rejects-iran-proposal/"
        story = {
            "title": "Trump rejects Iran's proposal to reopen Strait of Hormuz, restart peace talks",
            "url": wapo, "source_domain": "washingtonpost.com",
            "priority_score": 88.0, "editorial_significance": "high",
            "date_published": "2026-09-26",
            "event": "Trump rejected Iran's proposal to reopen the Strait of Hormuz and restart peace talks.",
            "event_terms": ["Strait of Hormuz", "Trump rejects Iran proposal"],
        }
        alternate = {
            "title": "Trump rejects Iran's proposal to reopen the Strait of Hormuz",
            "url": "https://www.aljazeera.com/news/2026/9/26/trump-rejects-iran-roadmap",
            "source_domain": "aljazeera.com", "date_published": "2026-09-26",
            "summary": "Trump rejected Iran's roadmap to reopen the strait.",
            "event": "Trump rejected Iran's proposal to reopen the Strait of Hormuz.",
            "event_terms": ["Strait of Hormuz", "Iran roadmap rejected"],
        }
        research_findings = [
            copy.deepcopy(story),
            # Same story on another paywalled host is never a substitute.
            {**alternate, "url": "https://www.theinformation.com/articles/hormuz"},
            # Shares a term but describes a different event.
            {"title": "US helps double oil volume exiting the Gulf",
             "url": "https://fortune.com/2026/09/26/gulf-oil-volume/",
             "event": "The US military is guiding tankers out of the Gulf.",
             "event_terms": ["Strait of Hormuz", "tanker escorts"]},
            alternate,
        ]
        fetched: list[str] = []
        with patch.object(runtime, "DIGESTS_DIR", root), \
                patch.object(runtime, "ARTICLE_CACHE_DIR", root / "cache"), \
                patch.object(runtime, "_call_omp_p", side_effect=_record_fetches(fetched)):
            queue = research.phase_3_rank(
                catalog.TOPICS["world"], [copy.deepcopy(story)], run_dir, research_findings,
            )
            research.phase_4_fetch(catalog.TOPICS["world"], queue, run_dir)
        check(fetched == [alternate["url"]], f"fetched={fetched!r}")
        check(len(queue) == 1, queue)
        kept = queue[0]
        check(kept["title"] == alternate["title"] and kept["source_domain"] == "aljazeera.com", kept)
        check(kept["priority_score"] == 88.0 and kept["editorial_significance"] == "high",
              f"story ranking fields lost: {kept!r}")
        check(kept["paywall_substituted_from"] == wapo, kept)
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        check(artifact["paywall_dropped"] == [], artifact["paywall_dropped"])
        check(
            [(item["original_url"], item["alternate_url"]) for item in artifact["paywall_substituted"]]
            == [(wapo, alternate["url"])],
            artifact["paywall_substituted"],
        )


def test_hard_paywall_story_uses_same_event_attention_url() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        category = catalog.TOPICS["world"]["category"]
        run_dir = root / category / "2026-09-27"
        run_dir.mkdir(parents=True)
        covered = "https://www.apnews.com/article/noreaster-yesterday-coverage"
        (root / category / "2026-09-26").mkdir()
        (root / category / "2026-09-26" / "06-curated.json").write_text(json.dumps({
            "fresh": [{"url": covered}],
        }))
        wapo = "https://www.washingtonpost.com/weather/2026/09/26/major-noreaster/"
        ranked_elsewhere = "https://www.cbsnews.com/news/noreaster-east-coast-flooding/"
        chosen = "https://www.dw.com/en/powerful-noreaster-storm-batters-us/a-1234"
        story = {
            "title": "Major nor'easter batters East Coast with coastal flooding",
            "url": wapo, "source_domain": "washingtonpost.com", "priority_score": 90.0,
            "editorial_significance": "high", "date_published": "2026-09-26",
            "event": "A nor'easter brought coastal flooding and outages to the East Coast.",
            "event_terms": ["nor'easter", "coastal flooding"],
            "attention": {"status": "ok", "evidence": {"same_event_urls": [
                # Each earlier entry is unusable here: paywalled, already ranked on its
                # own, or covered by a previous day's edition.
                {"url": "https://www.theinformation.com/articles/noreaster", "domain": "theinformation.com",
                 "title": "Nor'easter", "source": "panel"},
                {"url": ranked_elsewhere, "domain": "cbsnews.com", "title": "Nor'easter floods coast",
                 "source": "gkg"},
                {"url": covered, "domain": "apnews.com", "title": "Powerful nor'easter", "source": "gkg"},
                {"url": chosen, "domain": "dw.com",
                 "title": "Powerful 'nor'easter' storm batters US", "source": "gkg"},
            ]}},
        }
        other = {
            "title": "Unrelated budget story", "url": ranked_elsewhere,
            "priority_score": 10.0, "editorial_significance": "low", "date_published": "2026-09-27",
        }
        fetched: list[str] = []
        with patch.object(runtime, "DIGESTS_DIR", root), \
                patch.object(runtime, "ARTICLE_CACHE_DIR", root / "cache"), \
                patch.object(runtime, "_call_omp_p", side_effect=_record_fetches(fetched)):
            queue = research.phase_3_rank(
                catalog.TOPICS["world"], [copy.deepcopy(story), other],
                run_dir, [copy.deepcopy(story), other],
            )
            research.phase_4_fetch(catalog.TOPICS["world"], queue, run_dir)
        check(sorted(fetched) == sorted([chosen, ranked_elsewhere]), f"fetched={fetched!r}")
        swapped = next(item for item in queue if item.get("paywall_substituted_from") == wapo)
        check(swapped["url"] == chosen and swapped["source_domain"] == "dw.com"
              and swapped["priority_score"] == 90.0, swapped)
        artifact = json.loads((run_dir / "03-urls-ranked.json").read_text())
        check(
            [(item["alternate_url"], item["alternate_origin"]) for item in artifact["paywall_substituted"]]
            == [(chosen, "attention:gkg")],
            artifact["paywall_substituted"],
        )


def test_phase_four_concurrency_and_shared_cache() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        cache_dir = root / "cache"
        (root / "run-one").mkdir()
        (root / "run-two").mkdir()
        findings = [
            {
                "title": f"Story {index}",
                "url": f"https://example.com/{index}",
                "source_verdict": "fresh",
            }
            for index in range(3)
        ]
        active = 0
        maximum = 0
        lock = threading.Lock()

        fetch_system_prompts: list[str] = []

        def fake_omp(prompt: str, **kwargs: object) -> str:
            nonlocal active, maximum
            url = prompt.split("Fetch this article: ", 1)[1].splitlines()[0]
            fetch_system_prompts.append(str(kwargs.get("append_system", "")))
            with lock:
                active += 1
                maximum = max(maximum, active)
            time.sleep(0.05)
            with lock:
                active -= 1
            return json.dumps({
                "title": f"Fetched {url.rsplit('/', 1)[-1]}",
                "url": url,
                "date_confirmed": "2026-08-10",
                "author": "",
                "summary": "A detailed factual summary.",
                "key_details": ["detail"],
                "fetch_success": True,
            })

        with patch.object(runtime, "ARTICLE_CACHE_DIR", cache_dir), patch.object(
            runtime, "_call_omp_p", side_effect=fake_omp
        ) as mocked:
            first = research.phase_4_fetch(
                catalog.TOPICS["ai-tech"], findings, root / "run-one"
            )
            second = research.phase_4_fetch(
                catalog.TOPICS["gaming"], findings, root / "run-two"
            )
        check(maximum == 2, f"expected concurrency 2, saw {maximum}")
        check(mocked.call_count == 3, f"cache did not suppress calls: {mocked.call_count}")
        check(
            all("Return `title` in English" in prompt for prompt in fetch_system_prompts),
            fetch_system_prompts,
        )
        check([item["url"] for item in first] == [item["url"] for item in findings],
              "concurrency changed output order")
        check(all(item["cache_hit"] for item in second), "second topic missed shared cache")


def _fetches_by_host(urls: list[str], failing: tuple[str, ...] = (), raising: tuple[str, ...] = ()):
    """Fake fetch model: URLs on ``failing`` hosts report fetch_success=false,
    on ``raising`` hosts raise; every other URL fetches."""
    def fake_omp(prompt: str, **kwargs: object) -> str:
        url = prompt.split("Fetch this article: ", 1)[1].splitlines()[0]
        urls.append(url)
        if any(host in url for host in raising):
            raise RuntimeError(f"omp crashed on {url}")
        ok = not any(host in url for host in failing)
        return json.dumps({
            "title": f"Fetched {url}", "url": url, "date_confirmed": "2026-09-30",
            "author": "", "summary": "A detailed factual summary." if ok else "HTTP 403 Forbidden.",
            "key_details": ["detail"] if ok else [], "fetch_success": ok,
        })
    return fake_omp


def test_third_party_report_gives_way_to_an_established_outlet() -> None:
    """Phase 3 links an established outlet's article instead of an unknown site's
    report of the story, unless that site is the story's original source
    (2026-11-13 AI & Tech ran Jensen Huang's resignation from decrypt.co with
    TechCrunch's article among the research findings)."""
    decrypt = "https://decrypt.co/383134/jensen-huang-resigns-as-nvidia-ceo"
    newsroom = "https://nvidianews.nvidia.com/news/nvidia-announces-ceo-transition"

    def story(url: str, original_source: float | None, **fields: object) -> dict:
        item = {
            "title": "Jensen Huang Resigns as Nvidia CEO, With CFO Colette Kress Named Interim Chief",
            "url": url, "source_domain": contracts.normalize_url(url).split("/")[0],
            "priority_score": 91.7, "editorial_significance": "high",
            "date_published": "2026-11-12",
            "event": "Jensen Huang resigned as Nvidia CEO; Colette Kress was named interim CEO.",
            "event_terms": ["Jensen Huang resigns", "Colette Kress interim CEO"],
            **fields,
        }
        if original_source is not None:
            item["jev_importance"] = {"score": 40.0, "confidence": 0.4,
                                      "answers": {"original_source": original_source}}
        return item

    techcrunch = {
        "title": "Nvidia's Jensen Huang resigns, chipmaker names CFO Colette Kress as interim CEO",
        "url": "https://techcrunch.com/2026/11/12/nvidias-jensen-huang-resigns/",
        "source_domain": "techcrunch.com", "date_published": "2026-11-12",
        "summary": "Nvidia said Jensen Huang resigned and Colette Kress is interim CEO.",
        "event": "Jensen Huang resigned as Nvidia CEO and Colette Kress became interim CEO.",
        "event_terms": ["Jensen Huang resigns", "Nvidia interim CEO"],
    }

    def rank(fresh: list[dict], alternate: dict = techcrunch) -> tuple[list[dict], dict]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            run_dir = root / "ai-tech" / "2026-11-13"
            run_dir.mkdir(parents=True)
            with patch.object(runtime, "DIGESTS_DIR", root):
                queue = research.phase_3_rank(
                    catalog.TOPICS["ai-tech"], copy.deepcopy(fresh), run_dir,
                    [copy.deepcopy(fresh[0]), alternate],
                )
            return queue, json.loads((run_dir / "03-urls-ranked.json").read_text())

    queue, artifact = rank([story(decrypt, 0.04)])
    moved = queue[0]
    check(moved["url"] == techcrunch["url"] and moved["source_domain"] == "techcrunch.com", moved)
    check(moved["outlet_substituted_from"] == decrypt and moved["priority_score"] == 91.7, moved)
    check([(entry["original_url"], entry["alternate_url"]) for entry in artifact["outlet_substituted"]]
          == [(decrypt, techcrunch["url"])], artifact["outlet_substituted"])
    # An alternate dated outside the fresh window would fail Phase 5 and take the
    # story with it (2026-11-15: ChatGPT Wallet, moved from a fresh report to CNBC's
    # older article, then outside the window), so it is never chosen.
    queue, artifact = rank([story(decrypt, 0.04)], {**techcrunch, "date_published": "2026-11-09"})
    check(queue[0]["url"] == decrypt and artifact["outlet_substituted"] == [], queue[0])

    for kept_as_is in (
        story(newsroom, 0.96),  # the company's own announcement is the better link
        story(decrypt, None),   # no Jev answer: unknown, never a default
        story(decrypt, 0.5),    # Jev unsure
    ):
        queue, artifact = rank([kept_as_is])
        check(queue[0]["url"] == kept_as_is["url"] and artifact["outlet_substituted"] == [], queue[0])

    # An outlet already holding the per-section cap takes no more, so the swap
    # cannot cost a story at Phase 6's source-concentration cap.
    crowd = [
        {"title": f"Unrelated TechCrunch story {index}", "url": f"https://techcrunch.com/2026/11/12/other-{index}/",
         "source_domain": "techcrunch.com", "priority_score": 50.0, "editorial_significance": "medium",
         "date_published": "2026-11-12"}
        for index in range(catalog.SOURCE_DOMAIN_CAP)
    ]
    queue, artifact = rank([story(decrypt, 0.04), *crowd])
    check(queue[0]["url"] == decrypt and artifact["outlet_substituted"] == [], queue[0])


class _LeadJev:
    """Jev stand-in for lead screening: (belongs, already found) by headline."""

    def __init__(self, table: dict[str, tuple[float, float]], *, fail: bool = False) -> None:
        self.table = table
        self.fail = fail
        self.asked: list[str] = []
        self.have: list[str] = []

    def ask(self, purpose: str, state: dict, questions: dict) -> dict:
        self.asked.extend(item["headline"] for item in state["items"])
        self.have = state["have"]
        if self.fail:
            raise jev.JevUnavailable("server", "HTTP 503")
        answers = {}
        for key in questions:
            kind, index = key.split("_")
            fits, found = self.table[state["items"][int(index)]["headline"]]
            answers[key] = {"type": "noul", "noul": fits if kind == "fits" else found}
        return answers

    def usage(self) -> dict:
        return {"model": "jev-test", "requests": 1, "input_tokens": 10, "failures": int(self.fail)}


def test_attention_leads_add_relevant_stories_research_missed() -> None:
    """Phase 1b turns the snapshot's strongest Techmeme, Hacker News and Kagi News
    rows into candidates when Jev says they clearly belong in the section and
    research clearly lacks them (2026-11-13: the Microsoft 365 outage, third on
    Techmeme, ran in no section because no research search returned it)."""
    now_s = int(datetime(2026, 11, 13, 6, 30, tzinfo=timezone.utc).timestamp())
    found = {"title": "Jensen Huang Resigns as Nvidia CEO", "url": "https://decrypt.co/383134/huang-resigns"}
    outage = "Users report being unable to access Outlook, Teams, and other Microsoft 365 services"
    rows = [
        {"src": "techmeme", "rank": 1, "url": "https://nvidianews.nvidia.com/news/nvidia-announces-ceo-transition",
         "title": "Jensen Huang resigns as Nvidia CEO, president, and board member", "more": ["x"] * 50},
        # The primary link is unreadable; an established outlet among the sources is linked instead.
        {"src": "techmeme", "rank": 3, "url": "https://www.bloomberg.com/news/articles/2026-11-12/m365-outage",
         "title": outage,
         "more": ["https://news.google.com/rss/articles/CBMi", "https://someblog.example/m365-outage-report",
                  "https://www.engadget.com/big-tech/microsoft-365-outage-123456789.html"] + ["x"] * 27},
        {"src": "techmeme", "rank": 9, "url": found["url"], "title": "Research already has this article", "more": []},
        {"src": "hn", "t": now_s - 7200, "id": "1", "url": "https://blog.rust-lang.org/2026/11/12/Rust-1.100.0/",
         "title": "Rust 1.100", "points": 603, "comments": 229},
        {"src": "hn", "t": now_s - 7200, "id": "2", "url": "https://pron.github.io/posts/correctness-and-complexity",
         "title": "Writing correct software is hard (2016)", "points": 900, "comments": 400},
        {"src": "hn", "t": now_s - 7200, "id": "3", "url": "https://example.org/blog/thin-signal-story",
         "title": "A story with few points", "points": 40, "comments": 3},
        {"src": "kagi", "t": now_s - 66000, "category": "ai", "rank": 4, "url": "", "unique_domains": 24,
         "title": "United blocks AI agents from airline transactions",
         "text": "United will restrict AI agents [techcrunch.com#1] from booking [cnbc.com#2].",
         "more": ["https://techcrunch.com/2026/11/12/united-airlines-blocks-ai-agents/"]},
        {"src": "kagi", "t": now_s - 66000, "category": "tech", "rank": 5, "url": "", "unique_domains": 26,
         "title": "EU proposes digital fairness law targeting dark patterns",
         "text": "The European Commission proposed a Digital Fairness Act [theverge.com#1].",
         "more": ["https://www.theverge.com/policy/2026/11/12/eu-digital-fairness-act"]},
        {"src": "kagi", "t": now_s - 66000, "category": "gaming", "rank": 1, "url": "", "unique_domains": 20,
         "title": "A gaming story outside this section's inventories",
         "more": ["https://www.eurogamer.net/a-gaming-story-of-the-day"]},
    ]
    table = {
        "Jensen Huang resigns as Nvidia CEO, president, and board member": (0.96, 0.96),
        outage: (0.88, 0.08),
        "Rust 1.100": (0.76, 0.09),
        "United blocks AI agents from airline transactions": (0.4, 0.06),
        "EU proposes digital fairness law targeting dark patterns": (0.83, 0.06),
    }

    def run_phase(client: _LeadJev | None, offline: str = "") -> tuple[list[dict], dict]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            run_dir = root / "run" / "ai-tech" / "2026-11-13"
            run_dir.mkdir(parents=True)
            _write_snapshot(root / "snapshot", "2026-11-13", rows)
            with (
                patch.dict(os.environ, {"DAILY_NEWS_OFFLINE": offline}),
                patch.object(runtime, "ATTENTION_SNAPSHOT_DIR", root / "snapshot"),
                patch("jev.load_client", return_value=client),
            ):
                leads = research.phase_1b_leads(catalog.TOPICS["ai-tech"], [dict(found)], run_dir)
            return leads, json.loads((run_dir / "01b-leads.json").read_text())

    client = _LeadJev(table)
    leads, artifact = run_phase(client)
    # Belongs and not found: strongest first. The found story, the story Jev
    # places outside the section, and the unasked rows add nothing.
    check([lead["title"] for lead in leads]
          == [outage, "Rust 1.100", "EU proposes digital fairness law targeting dark patterns"], leads)
    check(sorted(client.asked) == sorted(table), client.asked)
    check(client.have == [found["title"]], client.have)
    by_title = {lead["title"]: lead for lead in leads}
    check(by_title[outage]["url"] == "https://www.engadget.com/big-tech/microsoft-365-outage-123456789.html",
          by_title[outage])
    check(by_title[outage]["lead"]["inventory"] == "techmeme" and by_title[outage]["date_published"], by_title[outage])
    # A Hacker News link can be any age: its date waits for the fetch.
    check(by_title["Rust 1.100"]["date_published"] == "", by_title["Rust 1.100"])
    eu = by_title["EU proposes digital fairness law targeting dark patterns"]
    check(eu["url"].startswith("https://www.theverge.com/") and eu["date_published"] == "2026-11-12", eu)
    check(eu["summary"] == "The European Commission proposed a Digital Fairness Act.", eu["summary"])
    check(artifact["considered"] == 5 and artifact["jev"]["status"] == "ok", artifact)

    with patch.object(research, "LEADS_PER_SECTION", 1):
        capped, _ = run_phase(_LeadJev(table))
    check([lead["title"] for lead in capped] == [outage], capped)

    # Unknown is never a default: a failed Jev batch, a missing key, or an
    # offline run adds no lead.
    failed, artifact = run_phase(_LeadJev(table, fail=True))
    check(failed == [] and artifact["jev"]["status"] == "degraded" and artifact["unanswered"] == 5, artifact)
    unconfigured, artifact = run_phase(None)
    check(unconfigured == [] and artifact["jev"]["status"] == "unconfigured", artifact)
    with patch("daily_news.attention_sources.load_or_build_snapshot",
               side_effect=AssertionError("offline runs must not load a snapshot")):
        offline, artifact = run_phase(_LeadJev(table), offline="1")
    check(offline == [] and artifact["considered"] == 0, artifact)


def test_judge_completes_a_lead_and_its_high_label_keeps_its_evidence() -> None:
    """A lead has no category, event terms or significance evidence of its own:
    the judge's are kept for it, so a top story found only on an inventory can
    still be rated high. A research finding keeps its own event fields."""
    with tempfile.TemporaryDirectory() as temporary:
        run_dir = Path(temporary) / "ai-tech" / "2026-11-13"
        run_dir.mkdir(parents=True)
        lead = {
            "title": "Users report being unable to access Microsoft 365 services",
            "url": "https://www.engadget.com/big-tech/microsoft-365-outage-123456789.html",
            "source_domain": "engadget.com", "date_published": "2026-11-13",
            "summary": "Users report being unable to access Microsoft 365 services",
            "category": "", "editorial_significance": "medium",
            "event": "Users report being unable to access Microsoft 365 services", "event_terms": [],
            "research_angle_id": "lead:techmeme", "lead": {"inventory": "techmeme", "position": 3},
        }
        researched = {
            "title": "Acme raises its seed round", "url": "https://example.com/acme-seed",
            "source_domain": "example.com", "date_published": "2026-11-13",
            "summary": "Acme raised a seed round.", "category": "Funding",
            "editorial_significance": "medium", "event": "Acme raised a seed round",
            "event_terms": ["Acme seed round"],
        }
        evidence = {"basis": "security_or_safety_incident", "affected_scope": "broad",
                    "impact": "Microsoft 365 services were unavailable to many business users for hours."}

        def judge(system: str, user: str, model: str | None = None) -> str:
            check("## Section categories" in user and "`lead`" in system, "the judge is told how to complete a lead")
            start = user.index("## Findings to evaluate")
            items = json.loads(user[user.index("[", start):user.index("\n\nEvaluate each finding")])
            for item in items:
                if item.get("lead"):
                    item.update(category="Industry News", event="A Microsoft 365 outage locked users out",
                                event_terms=["Microsoft 365 outage", "Outlook", "Teams"],
                                editorial_significance="high", significance_evidence=evidence)
                else:
                    item.update(event="Rewritten by the judge", event_terms=["rewritten"], category="Policy")
            return json.dumps({"approved": items, "rejected": []})

        with patch("daily_news.runtime._call_llm_proxy", side_effect=judge):
            fresh = research.phase_2_judge_research(
                catalog.TOPICS["ai-tech"], copy.deepcopy([researched, lead]), run_dir)
        by_url = {item["url"]: item for item in fresh}
        kept = by_url[lead["url"]]
        check(kept["category"] == "Industry News" and kept["event"] == "A Microsoft 365 outage locked users out"
              and kept["event_terms"] == ["Microsoft 365 outage", "Outlook", "Teams"], kept)
        check(kept["editorial_significance"] == "high" and kept["significance_evidence"] == evidence, kept)
        gated = attention.enforce_editorial_significance(copy.deepcopy(kept))
        check(gated["editorial_significance"] == "high", gated)
        untouched = by_url[researched["url"]]
        check(untouched["event"] == researched["event"] and untouched["event_terms"] == researched["event_terms"]
              and untouched["category"] == "Funding", untouched)


FTC_STORY = {
    "title": "FTC opens investigation into OpenAI and Anthropic over consumer AI risks",
    "event": "The FTC opened an investigation into OpenAI and Anthropic over consumer AI risks.",
    "event_terms": ["FTC investigation", "OpenAI"],
    "source_verdict": "fresh",
}


def test_failed_fetch_uses_alternate_source() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        category = catalog.TOPICS["ai-tech"]["category"]
        run_dir = root / category / "2026-10-01"
        run_dir.mkdir(parents=True)
        covered = "https://www.reuters.com/technology/ftc-probe-openai-anthropic/"
        (root / category / "2026-09-30").mkdir()
        (root / category / "2026-09-30" / "06-curated.json").write_text(json.dumps({
            "fresh": [{"url": covered}],
        }))
        ap = "https://wire.example/article/ftc-openai-anthropic"
        other_queue = "https://www.theverge.com/ai/chip-export-rules"
        research_alternate = "https://www.theguardian.com/us-news/2026/sep/30/ftc-openai-anthropic"
        attention_alternate = "https://siliconangle.com/2026/09/30/ftc-openai-anthropic/"
        story = {
            **FTC_STORY, "url": ap, "source_domain": "wire.example", "priority_score": 95.0,
            "editorial_significance": "high", "date_published": "2026-09-30",
            "attention": {"status": "ok", "evidence": {"same_event_urls": [
                # Unusable: same outlet, covered yesterday, hard paywall, already queued.
                {"url": "https://wire.example/article/ftc-probe-explainer", "domain": "wire.example",
                 "title": "FTC probe explained", "source": "panel"},
                {"url": covered, "domain": "reuters.com", "title": "FTC probes AI labs", "source": "gkg"},
                {"url": "https://www.theinformation.com/articles/ftc-ai", "domain": "theinformation.com",
                 "title": "FTC AI probe", "source": "panel"},
                {"url": other_queue, "domain": "theverge.com", "title": "FTC", "source": "panel"},
                {"url": attention_alternate, "domain": "siliconangle.com",
                 "title": "FTC investigating OpenAI, Anthropic", "source": "panel"},
            ]}},
        }
        other = {
            "title": "US tightens chip export rules", "url": other_queue, "priority_score": 40.0,
            "editorial_significance": "medium", "date_published": "2026-09-30",
            "event": "The US tightened chip export rules.", "event_terms": ["chip export rules"],
        }
        guardian = {
            **FTC_STORY, "url": research_alternate, "source_domain": "theguardian.com",
            "title": "FTC opens investigation into OpenAI and Anthropic",
            "date_published": "2026-09-30", "summary": "US regulator probes AI labs.",
        }
        fetched: list[str] = []
        with patch.object(runtime, "DIGESTS_DIR", root), \
                patch.object(runtime, "ARTICLE_CACHE_DIR", root / "cache"), \
                patch.object(runtime, "_call_omp_p", side_effect=_fetches_by_host(fetched, failing=("wire.example",))):
            queue = research.phase_3_rank(
                catalog.TOPICS["ai-tech"], [copy.deepcopy(story), copy.deepcopy(other)], run_dir,
                [copy.deepcopy(story), copy.deepcopy(other), guardian],
            )
            results = research.phase_4_fetch(catalog.TOPICS["ai-tech"], queue, run_dir)
        ranked = json.loads((run_dir / "03-urls-ranked.json").read_text())["phase_4_queue"]
        alternates = next(item for item in ranked if item["url"] == ap)["fetch_alternates"]
        check(
            [(entry["url"], entry["origin"]) for entry in alternates]
            == [(research_alternate, "research"), (attention_alternate, "attention:panel")],
            alternates,
        )
        check(sorted(fetched[:2]) == sorted([ap, other_queue]) and fetched[2:] == [research_alternate],
              f"fetched={fetched!r}")
        check([item.get("fetch_substituted_from") for item in results] == [ap, None], results)
        swapped = results[0]
        check(swapped["url"] == research_alternate and swapped["fetch_success"]
              and swapped["source_domain"] == "theguardian.com"
              and swapped["fetch_alternate_origin"] == "research", swapped)
        check(swapped["priority_score"] == 95.0 and swapped["editorial_significance"] == "high",
              f"ranking fields lost: {swapped!r}")
        check(all("fetch_alternates" not in item for item in results), results)


def test_failed_fetch_alternates_exhausted() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        alternates = [
            {"url": "https://raise.example/ftc", "title": "FTC A", "source_domain": "raise.example",
             "origin": "research", "overlap": 0.6},
            {"url": "https://blocked.example/ftc", "title": "FTC B", "source_domain": "blocked.example",
             "origin": "attention:panel", "overlap": None},
            {"url": "https://third.example/ftc", "title": "FTC C", "source_domain": "third.example",
             "origin": "attention:gkg", "overlap": None},
        ]
        queue = [{**FTC_STORY, "url": "https://apnews.com/article/ftc", "fetch_alternates": alternates}]
        fetched: list[str] = []
        with patch.object(runtime, "ARTICLE_CACHE_DIR", root / "cache"), \
                patch.object(runtime, "_call_omp_p", side_effect=_fetches_by_host(
                    fetched, failing=("apnews.com", "blocked.example"), raising=("raise.example",))):
            results = research.phase_4_fetch(catalog.TOPICS["ai-tech"], queue, root)
        alternate_calls = [url for url in fetched if "apnews.com" not in url]
        check(alternate_calls == [alternates[0]["url"], alternates[1]["url"]]
              and len(alternate_calls) <= research.FETCH_ALTERNATE_LIMIT,
              f"alternates retried or over limit: {fetched!r}")
        record = results[0]
        check(record["url"] == queue[0]["url"] and record["fetch_success"] is False, record)
        tried = record["fetch_alternates_tried"]
        check([entry["url"] for entry in tried] == [alternates[0]["url"], alternates[1]["url"]], tried)
        check("omp crashed" in tried[0]["reason"] and tried[1]["reason"] == "HTTP 403 Forbidden.", tried)


def test_failed_fetch_same_story_substitutes_once() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        cached_alternate = "https://www.theguardian.com/ftc"
        queue = [
            {**FTC_STORY, "url": "https://apnews.com/article/ftc", "priority_score": 90.0, "fetch_alternates": [
                {"url": cached_alternate, "title": "FTC probes AI labs", "source_domain": "theguardian.com",
                 "origin": "attention:panel", "overlap": None},
            ]},
            {**FTC_STORY, "url": "https://www.axios.com/ftc", "title": "FTC opens investigation into OpenAI",
             "fetch_alternates": [
                 {"url": "https://www.semafor.com/ftc", "title": "FTC probes", "source_domain": "semafor.com",
                  "origin": "attention:panel", "overlap": None},
             ]},
            {"title": "Chip rules", "url": "https://www.theverge.com/chips", "event_terms": ["chip rules"],
             "fetch_alternates": [
                 {"url": "https://www.wired.com/chips", "title": "Chip rules", "source_domain": "wired.com",
                  "origin": "research", "overlap": 0.5},
             ]},
        ]
        fetched: list[str] = []
        with patch.object(runtime, "ARTICLE_CACHE_DIR", root / "cache"), \
                patch.object(runtime, "_call_omp_p", side_effect=_fetches_by_host(
                    fetched, failing=("apnews.com", "axios.com"))):
            runtime._save_article_cache(cached_alternate, {
                "title": "FTC probes AI labs", "url": cached_alternate, "date_confirmed": "2026-09-30",
                "author": "", "summary": "Cached summary.", "key_details": [], "fetch_success": True,
            }, model=runtime.MODEL)
            results = research.phase_4_fetch(catalog.TOPICS["ai-tech"], queue, root)
        check(sorted(fetched) == sorted(item["url"] for item in queue),
              f"alternate fetched by model: {fetched!r}")
        first, second, third = results
        check(first["url"] == cached_alternate and first["cache_hit"] and first["summary"] == "Cached summary."
              and first["fetch_substituted_from"] == queue[0]["url"] and first["priority_score"] == 90.0, first)
        check(second["url"] == queue[1]["url"] and second["fetch_success"] is False
              and second["fetch_alternate_skipped"] == "same story already fetched"
              and "fetch_alternates_tried" not in second, second)
        check(third["url"] == queue[2]["url"] and "fetch_substituted_from" not in third, third)




def test_phase_five_backfills_date_confirmed_from_date_published() -> None:
    """A candidate whose Phase 4 fetch and Phase 5 re-fetch could not confirm a
    publication date must still carry date_confirmed, backfilled explicitly from
    date_published — never null (digest-quality audit 2026-08-29: ai-tech
    shipped Hunyuan Hy4 and GLM-5.3 with date_confirmed=null)."""
    with tempfile.TemporaryDirectory() as temporary:
        run_dir = Path(temporary) / "ai-tech" / "2026-08-29"
        run_dir.mkdir(parents=True)
        summaries = [
            {
                "title": "Unconfirmed date story",
                "url": "https://a.example/story",
                "source_domain": "a.example",
                "summary": "Verified factual summary.",
                "date_published": "2026-08-28",
                "date_confirmed": "",
                "source_verdict": "fresh",
                "fetch_success": True,
            },
            {
                "title": "Confirmed date story",
                "url": "https://b.example/story",
                "source_domain": "b.example",
                "summary": "Verified factual summary.",
                "date_published": "2026-08-29",
                "date_confirmed": "2026-08-29",
                "source_verdict": "fresh",
                "fetch_success": True,
            },
        ]
        judgments = json.dumps([
            {"url": "https://a.example/story", "verdict": "keep", "issues": [], "fixed_summary": ""},
            {"url": "https://b.example/story", "verdict": "keep", "issues": [], "fixed_summary": ""},
        ])
        with patch("daily_news.research.refetch_article_date", return_value=None), \
             patch("daily_news.runtime._call_llm_proxy", return_value=judgments):
            results = research.phase_5_judge_summaries(
                catalog.TOPICS["ai-tech"], summaries, run_dir
            )
        by_url = {r["url"]: r for r in results}
        unconfirmed = by_url["https://a.example/story"]
        check(unconfirmed["date_confirmed"] == "2026-08-28",
              f"unconfirmed date was not backfilled: {unconfirmed['date_confirmed']!r}")
        check(unconfirmed["judge_verdict"] == "keep", unconfirmed)
        confirmed = by_url["https://b.example/story"]
        check(confirmed["date_confirmed"] == "2026-08-29",
              f"confirmed date was overwritten: {confirmed['date_confirmed']!r}")


def test_phase_five_gates_date_unverified_findings_on_fetched_date() -> None:
    """An undated research finding survives only on a fetched fresh date.

    Phase 4's or the re-fetch's date of yesterday/today confirms it; no
    confirmable date drops it as date_unconfirmed instead of passing it on.
    """
    with tempfile.TemporaryDirectory() as temporary:
        today = datetime.now(timezone.utc).date()
        run_dir = Path(temporary) / "gaming-digest" / today.isoformat()
        run_dir.mkdir(parents=True)

        def summary(slug: str, date_confirmed: str, unverified: bool = True) -> dict:
            return {
                "title": f"{slug} story", "url": f"https://example.com/{slug}",
                "source_domain": "example.com", "summary": "Verified factual summary.",
                "date_published": "" if unverified else today.isoformat(),
                "date_confirmed": date_confirmed, "source_verdict": "fresh",
                "fetch_success": True, **({"date_unverified": True} if unverified else {}),
            }

        summaries = [
            summary("fetched-fresh", today.isoformat()),
            summary("refetched-fresh", ""),
            summary("unconfirmable", ""),
            summary("future-only", (today + timedelta(days=7)).isoformat()),
            summary("dated-unconfirmable", "", unverified=False),
        ]
        refetched = {
            "https://example.com/refetched-fresh": (today - timedelta(days=1)).isoformat(),
            "https://example.com/future-only": (today + timedelta(days=7)).isoformat(),
        }
        judgments = json.dumps([
            {"url": item["url"], "verdict": "keep", "issues": [], "fixed_summary": ""}
            for item in summaries
        ])
        with patch("daily_news.research.refetch_article_date",
                   side_effect=lambda url, title: refetched.get(url)), \
             patch("daily_news.runtime._call_llm_proxy", return_value=judgments):
            results = research.phase_5_judge_summaries(catalog.TOPICS["gaming"], summaries, run_dir)
        by_url = {item["url"].rsplit("/", 1)[1]: item for item in results}
        for slug in ("fetched-fresh", "refetched-fresh", "dated-unconfirmable"):
            check(by_url[slug]["judge_verdict"] == "keep", by_url[slug])
        check(by_url["refetched-fresh"]["date_confirmed"] == refetched["https://example.com/refetched-fresh"],
              by_url["refetched-fresh"])
        for slug in ("unconfirmable", "future-only"):
            check(by_url[slug]["judge_verdict"] == "drop"
                  and by_url[slug]["judge_issues"][0].startswith("date_unconfirmed:"), by_url[slug])
        persisted = json.loads((run_dir / "05-summaries-judged.json").read_text())
        check(any(issue.startswith("date_unconfirmed:")
                  for item in persisted for issue in item.get("judge_issues") or []), persisted)


def test_cached_curation_regenerates_referenced_url_sidecar() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        run_dir = Path(temporary) / "ai-tech" / "2026-08-26"
        run_dir.mkdir(parents=True)
        topic = catalog.TOPICS["ai-tech"]
        summaries: list[dict] = []
        blocked_urls = contracts.load_cross_topic_urls(topic, run_dir)
        inputs = runtime.phase_inputs(
            "curate",
            topic=topic,
            upstream={
                "summaries": runtime.canonical_fingerprint(summaries),
                "cross_topic_urls": sorted(blocked_urls),
            },
            policy={
                "issue_date": run_dir.name,
                "ranking_schema": catalog.RANKING_SCHEMA_VERSION,
                "model": runtime._effective_model(runtime.MODEL),
            },
        )
        state = runtime.WorkflowState(
            run_dir, runtime.WORKFLOW_NAME, run_id=run_dir.name
        )
        state.begin_phase(
            "curate",
            inputs=inputs,
            artifact_path=run_dir / "06-curated.json",
            schema_version=catalog.RANKING_SCHEMA_VERSION,
        )
        cached_story = {
            "title": "Cached selection",
            "url": "https://example.com/cached-selection",
            "summary": "Verified cached summary.",
        }
        state.complete_json(
            "curate",
            {"fresh": [cached_story]},
        )
        sidecar = run_dir / "referenced-urls.json"
        check(not sidecar.exists(), "sidecar unexpectedly preexisted")
        with patch(
            "daily_news.contracts.collect_referenced_urls",
            return_value=["example.com/source"],
        ):
            fresh = editorial.phase_6_curate(topic, summaries, run_dir)
        check(fresh == [cached_story], fresh)
        sidecar_data = json.loads(sidecar.read_text())
        check(sidecar_data["stories"][0]["url"] == cached_story["url"], sidecar_data)


def test_phase_six_backfills_missing_date_confirmed_on_curated_fresh() -> None:
    """A curated fresh story that somehow still lacks date_confirmed must be
    backfilled from date_published and flagged in 06c's validation warnings
    (digest-quality audit 2026-08-29)."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "ai-tech" / "2026-08-29"
        run_dir.mkdir(parents=True)
        fresh_day = "2026-08-28"
        summary = {
            "title": "Fresh story without confirmed date",
            "url": "https://example.com/fresh-unconfirmed",
            "source_domain": "example.com",
            "summary": "Verified fresh summary.",
            "category": "Research",
            **validated_high_fields(),
            "date_published": fresh_day,
            "source_verdict": "fresh",
            "judge_verdict": "keep",
        }
        candidate_id = editorial.editorial_candidate_id(summary)
        proposal = {
            "selected_fresh": [{
                "candidate_id": candidate_id,
                "editorial_summary": "Verified fresh summary.",
                "selection_reason": "Fresh impact.",
            }],
            "rejected": [],
            "gaps": "",
            "balance_summary": "One lead story.",
        }
        responses = [
            json.dumps(proposal),
            json.dumps({"verdict": "approve", "changes": [], "notes": "OK"}),
        ]
        with patch.object(runtime, "DIGESTS_DIR", root), patch.object(
            runtime, "_call_llm_proxy", side_effect=responses
        ):
            fresh = editorial.phase_6_curate(
                catalog.TOPICS["ai-tech"], [summary], run_dir
            )
        check(len(fresh) == 1, f"fresh story was not curated: {fresh}")
        check(fresh[0]["date_confirmed"] == fresh_day,
              f"date_confirmed not backfilled: {fresh[0].get('date_confirmed')!r}")
        final = json.loads((run_dir / "06c-editorial-final.json").read_text())
        check(
            any("date_confirmed" in warning for warning in final["validation_warnings"]),
            final["validation_warnings"],
        )


def test_phase_six_drops_candidate_citing_recent_coverage() -> None:
    """A retelling that cites an article a section ran in the previous five days
    is dropped before curation (digest-quality audit 2026-12-09: AI & Tech ran
    the NYT China/AI-hacking report on 12-05 and thenextweb's retelling on
    12-07); a story citing only a link an earlier story also cited is kept."""
    nyt_url = "https://www.nytimes.com/2026/12/04/us/politics/ai-china-computer-security.html"
    shared_link = "https://github.com/example-org/example-tool"
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        earlier = root / "ai-tech" / "2026-12-05"
        earlier.mkdir(parents=True)
        (earlier / "06-curated.json").write_text(json.dumps({
            "fresh": [{"title": "Aided by A.I., China Is Said to Have Hacked Several U.S. Agencies",
                       "url": nyt_url}],
        }))
        (earlier / "referenced-urls.json").write_text(json.dumps({
            "schema_version": catalog.REFERENCED_URLS_SCHEMA_VERSION,
            "stories": [{"url": nyt_url, "referenced_urls": [shared_link]}],
        }))
        run_dir = root / "ai-tech" / "2026-12-07"
        run_dir.mkdir(parents=True)
        base = {
            "source_domain": "example.com",
            "category": "Security",
            **validated_high_fields(),
            "date_published": "2026-12-06",
            "source_verdict": "fresh",
            "judge_verdict": "keep",
        }
        retelling = {
            **base,
            "title": "China-linked hackers used AI tool Artex to breach US agencies, NYT reports",
            "url": "https://thenextweb.com/news/china-hackers-ai-tool-artex-us-agencies",
            "summary": "Retelling of the NYT report.",
        }
        other = {
            **base,
            "title": "Example tool ships a new release",
            "url": "https://example.com/example-tool-release",
            "summary": "Unrelated release.",
        }
        links = {
            retelling["url"]: ["nytimes.com/2026/12/04/us/politics/ai-china-computer-security.html"],
            other["url"]: ["github.com/example-org/example-tool"],
        }
        proposal = {
            "selected_fresh": [
                {"candidate_id": editorial.editorial_candidate_id(item),
                 "editorial_summary": item["summary"], "selection_reason": "Impact."}
                for item in (retelling, other)
            ],
            "rejected": [],
            "gaps": "",
            "balance_summary": "Two stories.",
        }
        responses = [
            json.dumps(proposal),
            json.dumps({"verdict": "approve", "changes": [], "notes": "OK"}),
        ]
        with patch.object(runtime, "DIGESTS_DIR", root), patch.object(
            runtime, "_call_llm_proxy", side_effect=responses
        ), patch(
            "daily_news.contracts.collect_referenced_urls",
            side_effect=lambda url: links.get(url, []),
        ) as fetch:
            fresh = editorial.phase_6_curate(catalog.TOPICS["ai-tech"], [retelling, other], run_dir)
        check([story["url"] for story in fresh] == [other["url"]], fresh)
        check(fetch.call_count == 2, f"selected pages fetched again: {fetch.call_args_list}")
        final = json.loads((run_dir / "06c-editorial-final.json").read_text())
        rejected = final["recent_coverage_rejected"]
        check(len(rejected) == 1 and rejected[0]["url"] == retelling["url"], rejected)
        check(rejected[0]["matched_key"] == contracts.coverage_key(nyt_url), rejected)
        sidecar = json.loads((run_dir / "referenced-urls.json").read_text())
        check(sidecar["stories"] == [{"url": other["url"], "referenced_urls": links[other["url"]]}],
              sidecar)


def editorial_fixture(issue_date: str | None = None) -> list[dict]:
    # Phase-oriented fixtures derive freshness from the immutable run date;
    # pure proposal tests default to the current date.
    base_date = (
        datetime.fromisoformat(issue_date).date()
        if issue_date is not None
        else datetime.now(timezone.utc).date()
    )
    fresh_day = (base_date - timedelta(days=1)).isoformat()
    candidates, _ = editorial.prepare_editorial_candidates([
        {
            "title": "Primary story",
            "url": "https://example.com/primary",
            "source_domain": "example.com",
            "summary": "Primary verified summary.",
            "category": "Research",
            **validated_high_fields(),
            "date_published": fresh_day,
            "source_verdict": "fresh",
            "judge_verdict": "keep",
        },
        {
            "title": "Secondary story",
            "url": "https://second.example/story",
            "source_domain": "second.example",
            "summary": "Secondary verified summary.",
            "category": "Policy",
            "editorial_significance": "medium",
            "date_published": fresh_day,
            "source_verdict": "fresh",
            "judge_verdict": "keep",
        },
    ], set())
    return candidates


def test_editorial_validation() -> None:
    candidates = editorial_fixture()
    first_id = candidates[0]["candidate_id"]
    second_id = candidates[1]["candidate_id"]
    proposal = {
        "selected_fresh": [
            {"candidate_id": first_id, "editorial_summary": "Approved summary."},
            {"candidate_id": "candidate-unknown", "editorial_summary": "Bad."},
            {"candidate_id": first_id, "editorial_summary": "Duplicate."},
            {"candidate_id": second_id, "editorial_summary": "Second story."},
        ],
    }
    validated, warnings = editorial.validate_editorial_proposal(proposal, candidates)
    check(
        [item["candidate_id"] for item in validated["selected_fresh"]] == [first_id, second_id],
        validated,
    )
    check(validated["selected_fresh"][0]["editorial_summary"] == "Approved summary.", validated)
    check(
        validated["balance_summary"]
        == "Validated selection: 2 fresh; 2 source domain(s); categories: Policy, Research.",
        validated["balance_summary"],
    )
    check(any("unknown candidate_id" in warning for warning in warnings), warnings)
    check(any("duplicate fresh selection" in warning for warning in warnings), warnings)

    empty, _ = editorial.validate_editorial_proposal({"selected_fresh": []}, candidates)
    check(
        empty["balance_summary"] == "Validated selection: no publishable fresh stories.",
        empty["balance_summary"],
    )


def test_editorial_critic_patch_contract() -> None:
    candidates = editorial_fixture()
    proposal = {
        "selected_fresh": [
            {"candidate_id": candidates[0]["candidate_id"]},
            {"candidate_id": candidates[1]["candidate_id"]},
        ],
    }
    patched, applied, warnings = editorial.apply_editorial_patches(proposal, {
        "changes": [{
            "operation": "move_fresh",
            "candidate_id": candidates[1]["candidate_id"],
            "position": 1,
        }],
    })
    check(patched["selected_fresh"][0]["candidate_id"] == candidates[1]["candidate_id"],
          patched)
    check(len(applied) == 1 and not warnings, (applied, warnings))


def test_editorial_drops_stale_fresh_selection() -> None:
    """A stale Fresh pick never ships under Fresh."""
    candidates = editorial_fixture()
    stale_day = (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%Y-%m-%d")
    stale = copy.deepcopy(candidates[0])
    stale["date_published"] = stale_day
    stale["date_confirmed"] = stale_day
    candidates = [stale, copy.deepcopy(candidates[1])]
    proposal = {
        "selected_fresh": [
            {"candidate_id": candidate["candidate_id"]} for candidate in candidates
        ],
    }
    validated, warnings = editorial.validate_editorial_proposal(proposal, candidates)
    check(len(validated["selected_fresh"]) == 1, validated["selected_fresh"])
    check(
        validated["selected_fresh"][0]["candidate_id"] == candidates[1]["candidate_id"],
        validated["selected_fresh"],
    )
    check(any("stale fresh selection" in warning for warning in warnings), warnings)


def test_freshness_gate_rejects_future_dates() -> None:
    """The freshness window has an upper bound: a future-dated
    candidate must never pass _is_fresh_eligible (digest-quality audit
    2026-08-14: a 2026-10-15-dated story rendered under "Fresh — Last 24 Hours"
    in the 2026-08-12 ai-tech digest)."""
    today = datetime(2026, 8, 14, tzinfo=timezone.utc).date()
    future = {"date_confirmed": "2026-10-15", "date_published": "2026-10-15"}
    check(not contracts.is_fresh_eligible(future, today),
          "future-dated candidate passed the freshness gate")
    fresh = {"date_confirmed": "2026-08-13"}
    check(contracts.is_fresh_eligible(fresh, today),
          "yesterday-dated candidate must stay fresh-eligible")
    same_day = {"date_confirmed": "2026-08-14"}
    check(contracts.is_fresh_eligible(same_day, today),
          "today-dated candidate must stay fresh-eligible")
    stale = {"date_confirmed": "2026-08-10"}
    check(not contracts.is_fresh_eligible(stale, today),
          "stale candidate passed the freshness gate")
    undated = {"date_confirmed": "", "date_published": ""}
    check(contracts.is_fresh_eligible(undated, today),
          "undated candidate must pass through")


def test_fresh_window_reaches_two_days_back_in_every_phase() -> None:
    """A story no section has run may be dated up to two days before the issue
    date; Phase 2, Phase 5 and the Phase 6 and publisher gate apply one rule
    (Carter, 2026-11-15: that Sunday's AI & Tech and Agents candidates were
    Friday stories Saturday's run had missed, and each section ran one story)."""
    issue = date(2026, 11, 15)
    check([contracts.date_freshness(date(2026, 11, day), issue) for day in (16, 15, 14, 13, 12)]
          == ["future", "fresh", "fresh", "fresh", "stale"], "date placement")
    check(contracts.is_fresh_eligible({"date_confirmed": "2026-11-13"}, issue), "Friday in a Sunday edition")
    check(not contracts.is_fresh_eligible({"date_confirmed": "2026-11-12"}, issue), "Thursday is too old")

    def finding(slug: str, day: str) -> dict:
        return {"title": f"{slug} story", "url": f"https://example.com/{slug}",
                "source_domain": "example.com", "date_published": day,
                "summary": "A source-grounded event.", "category": "Research",
                "editorial_significance": "medium", "event": f"{slug} event"}

    def approve_all(system: str, user: str, model: str | None = None) -> str:
        start = user.index("## Findings to evaluate")
        items = json.loads(user[user.index("[", start):user.index("\n\nEvaluate each finding")])
        return json.dumps({"approved": items, "rejected": []})

    with tempfile.TemporaryDirectory() as temporary:
        run_dir = Path(temporary) / "agentic-platform" / "2026-11-15"
        run_dir.mkdir(parents=True)
        with patch("daily_news.runtime._call_llm_proxy", side_effect=approve_all):
            fresh = research.phase_2_judge_research(
                catalog.TOPICS["agentic-platform"],
                [finding("friday", "2026-11-13"), finding("thursday", "2026-11-12")], run_dir)
        check([item["url"] for item in fresh] == ["https://example.com/friday"], fresh)
        artifact = json.loads((run_dir / "02-research-judged.json").read_text())
        check(artifact["pre_filter"]["too_old"] == 1, artifact["pre_filter"])

        # Research dated both Saturday; the fetched pages say Friday and Thursday.
        summaries = [
            {**finding(slug, "2026-11-14"), "date_confirmed": confirmed,
             "source_verdict": "fresh", "fetch_success": True}
            for slug, confirmed in (("friday", "2026-11-13"), ("thursday", "2026-11-12"))
        ]
        judgments = json.dumps([
            {"url": item["url"], "verdict": "keep", "issues": [], "fixed_summary": ""}
            for item in summaries
        ])
        with patch("daily_news.runtime._call_llm_proxy", return_value=judgments):
            judged = research.phase_5_judge_summaries(
                catalog.TOPICS["agentic-platform"], summaries, run_dir)
        by_slug = {item["url"].rsplit("/", 1)[1]: item for item in judged}
        check(by_slug["friday"]["judge_verdict"] == "keep", by_slug["friday"])
        check(by_slug["thursday"]["judge_verdict"] == "drop"
              and by_slug["thursday"]["judge_issues"][0].startswith("date_mismatch:"), by_slug["thursday"])


def test_freshness_gate_ignores_future_event_date_confirmed() -> None:
    """A date_confirmed in the future (an event/conference date pulled from the
    article) must not override a fresh date_published. The Hot Chips 08-17
    preview shipped its conference start date (08-24) as date_confirmed, which
    the previous preference logic treated as the best date and dropped as
    future-dated even though it was published within the 24h window
    (digest-quality audit 2026-08-17: ai-hardware shipped zero fresh stories)."""
    today = datetime(2026, 8, 17, tzinfo=timezone.utc).date()
    fresh_event = {"date_published": "2026-08-17", "date_confirmed": "2026-08-24"}
    check(contracts.is_fresh_eligible(fresh_event, today),
          "future event date_confirmed dropped a fresh-eligible candidate")
    # Regression guard: keep the genuine future-dated (publication) rejection.
    genuine_future = {"date_published": "2026-10-15", "date_confirmed": ""}
    check(not contracts.is_fresh_eligible(genuine_future, today),
          "genuine future-dated publication must still be rejected")


def test_editorial_caps_source_concentration() -> None:
    """A section takes at most SOURCE_DOMAIN_CAP stories from one publisher:
    lower-ranked same-source candidates are dropped with a warning instead of
    shipping a single-source section (digest-quality audit 2026-08-14: ai-tech
    shipped 5 TechCrunch stories, ai-hardware 4 Data Center Dynamics stories).
    The cap is 3 since 2026-11-15: at 2 it had dropped the ChatGPT Wallet
    launch as a third TechCrunch story."""
    cap = catalog.SOURCE_DOMAIN_CAP
    fresh_day = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
    candidates, _ = editorial.prepare_editorial_candidates([
        {
            "title": f"TechCrunch story {index}",
            "url": f"https://techcrunch.com/{index}",
            "source_domain": "techcrunch.com",
            "summary": f"Verified summary {index}.",
            "category": "Research",
            "editorial_significance": "high" if index == 0 else "medium",
            "date_published": fresh_day,
            "source_verdict": "fresh",
            "judge_verdict": "keep",
        }
        for index in range(cap + 1)
    ] + [
        {
            "title": "Other story",
            "url": "https://other.example/story",
            "source_domain": "other.example",
            "summary": "Verified other summary.",
            "category": "Policy",
            "editorial_significance": "medium",
            "date_published": fresh_day,
            "source_verdict": "fresh",
            "judge_verdict": "keep",
        },
    ], set())
    proposal = {
        "selected_fresh": [
            {"candidate_id": candidate["candidate_id"]}
            for candidate in candidates
        ],
        "gaps": "",
        "balance_summary": "",
    }
    validated, warnings = editorial.validate_editorial_proposal(proposal, candidates)
    selected = validated["selected_fresh"]
    domains = {
        candidate["candidate_id"]: candidate["source_domain"]
        for candidate in candidates
    }
    techcrunch_count = sum(
        1 for item in selected if domains[item["candidate_id"]] == "techcrunch.com"
    )
    check(len(selected) == cap + 1, f"expected {cap + 1} fresh after cap, got {len(selected)}")
    check(techcrunch_count == cap, f"techcrunch count after cap: {techcrunch_count}")
    check(any(f"source concentration above {cap}" in warning for warning in warnings),
          warnings)
    check(any("source concentration cap" in warning for warning in warnings),
          warnings)


def test_section_duplicates_need_shared_coverage_not_shared_words() -> None:
    """Two selections are one story only when Jev-judged coverage links them and
    their wording overlaps. The earlier headline-word test paired 15 unrelated
    stories in 16 days (2026-11-14 Agents: two different Show HN posts), because
    with a section's own candidates as corpus every shared word counted as rare."""
    fresh_day = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
    report = "https://www.cnbc.com/2026/11/10/anthropic-mythos-fable.html"

    def story(title: str, url: str, same_event: list[str]) -> dict:
        return {
            "title": title, "url": url, "source_domain": contracts.normalize_url(url).split("/")[0],
            "summary": "Verified summary.", "category": "Releases", "editorial_significance": "medium",
            "date_published": fresh_day, "source_verdict": "fresh", "judge_verdict": "keep",
            "attention": {"status": "ok", "evidence": {"same_event_keys": same_event}},
        }

    candidates, _ = editorial.prepare_editorial_candidates([
        story("Introducing Claude Fable 5.2 and Claude Mythos 5.2",
              "https://www.anthropic.com/news/claude-fable-5-2-mythos-5-2",
              [contracts.coverage_key(report)]),
        story("Anthropic releases new Mythos and Fable models amid RSI concerns", report, []),
        story("Show HN: Webcrawl, an open-source web crawling API and MCP server for agents",
              "https://news.ycombinator.com/item?id=50470001", []),
        story("Show HN: Browser Hands, Claude in Chrome for Codex, Cursor and any MCP agents",
              "https://news.ycombinator.com/item?id=50470002", []),
    ], set())
    proposal = {"selected_fresh": [{"candidate_id": candidate["candidate_id"]} for candidate in candidates]}
    validated, warnings = editorial.validate_editorial_proposal(proposal, candidates)
    kept = {candidate["candidate_id"]: candidate["title"] for candidate in candidates}
    titles = [kept[item["candidate_id"]] for item in validated["selected_fresh"]]
    check(sum("Show HN" in title for title in titles) == 2, titles)
    check(sum("Mythos" in title for title in titles) == 1, titles)
    check(sum("ignored same-event duplicate" in warning for warning in warnings) == 1, warnings)


def test_editorial_proposal_retries_with_freshness_hint() -> None:
    """A model proposal whose fresh picks were all dropped by the freshness gate
    is retried once with the window reinforced instead of dropping straight to
    raw fallback (digest-quality audit 2026-08-14: agentic-platform shipped
    deterministic raw fallback with no critic review)."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "agentic-platform" / "2026-08-14"
        run_dir.mkdir(parents=True)
        fresh_day = "2026-08-13"
        stale_day = "2026-08-09"

        def build(title: str, url: str, day: str, significance: str) -> dict:
            return {
                "title": title,
                "url": url,
                "source_domain": "example.com",
                "summary": f"{title} verified summary.",
                "category": "Research",
                "editorial_significance": significance,
                "date_published": day,
                "date_confirmed": day,
                "date_tag": "fresh",
                "source_verdict": "fresh",
                "judge_verdict": "keep",
            }

        stale_a = build("Stale story A", "https://example.com/stale-a", stale_day, "high")
        stale_b = build("Stale story B", "https://example.com/stale-b", stale_day, "medium")
        fresh_c = build("Fresh story C", "https://example.com/fresh-c", fresh_day, "medium")
        summaries = [stale_a, stale_b, fresh_c]
        stale_a_id = editorial.editorial_candidate_id(stale_a)
        stale_b_id = editorial.editorial_candidate_id(stale_b)
        fresh_c_id = editorial.editorial_candidate_id(fresh_c)

        stale_only = {
            "selected_fresh": [
                {"candidate_id": stale_a_id},
                {"candidate_id": stale_b_id},
            ],
            "gaps": "",
            "balance_summary": "",
        }
        fresh_proposal = {
            "selected_fresh": [{
                "candidate_id": fresh_c_id,
                "rank": 1,
                "editorial_summary": "Reviewed factual summary.",
                "selection_reason": "Only fresh-eligible candidate.",
            }],
            "rejected": [],
            "gaps": "",
            "balance_summary": "One fresh story.",
        }
        responses: list[object] = [
            json.dumps(stale_only),
            json.dumps(fresh_proposal),
            json.dumps({"verdict": "approve", "changes": [], "notes": "Sound."}),
        ]

        def fake_call(*_: object, **__: object) -> str:
            value = responses.pop(0)
            if isinstance(value, Exception):
                raise value
            return str(value)

        with patch.object(runtime, "DIGESTS_DIR", root), patch.object(
            runtime, "_call_llm_proxy", side_effect=fake_call
        ):
            fresh = editorial.phase_6_curate(
                catalog.TOPICS["agentic-platform"], summaries, run_dir
            )
        check(len(fresh) == 1, f"expected 1 fresh after hint retry, got {fresh}")
        check(fresh[0]["url"] == "https://example.com/fresh-c", fresh)
        check(not responses, f"unused model responses: {responses!r}")
        proposal_artifact = json.loads(
            (run_dir / "06a-editorial-proposal.json").read_text()
        )
        check(proposal_artifact["status"] == "model", proposal_artifact["status"])
        check(len(proposal_artifact["errors"]) == 1, proposal_artifact["errors"])
        check(
            "reinforced freshness hint" in proposal_artifact["errors"][0],
            proposal_artifact["errors"],
        )
        artifact = json.loads((run_dir / "06c-editorial-final.json").read_text())
        check(
            artifact["output"]["editorial"]["review_status"] == "reviewed",
            artifact,
        )
        check(
            artifact["output"]["editorial"]["proposal_model"] == runtime.MODEL,
            artifact,
        )
        check(
            "validation_warnings" in artifact,
            "06c must persist validation warnings for auditability",
        )


def test_critic_fresh_removal_honored_when_all_candidates_stale() -> None:
    """A critic that removes the last stale fresh story must be honored, not
    converted to review=unavailable with the invalid placement retained
    (digest-quality audit 2026-08-12: ai-hardware shipped a stale RTX story
    under Fresh because the 'removed every valid fresh story' guard fired)."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "ai-hardware" / "2026-08-12"
        run_dir.mkdir(parents=True)
        stale_day = "2026-08-08"
        summary = {
            "title": "RTX 50-series price spike",
            "url": "https://example.com/rtx-prices",
            "source_domain": "example.com",
            "summary": "Prices up as much as 39%.",
            "category": "GPUs",
            "editorial_significance": "high",
            "date_published": stale_day,
            "date_confirmed": stale_day,
            "date_tag": "fresh",
            "source_verdict": "fresh",
            "judge_verdict": "keep",
        }
        candidate_id = editorial.editorial_candidate_id(summary)
        proposal = {
            "selected_fresh": [{
                "candidate_id": candidate_id,
                "rank": 1,
                "editorial_summary": "Prices spiked 39%.",
                "selection_reason": "Consumer impact.",
            }],
            "rejected": [],
            "gaps": "",
            "balance_summary": "One lead story.",
        }
        responses: list[object] = [
            RuntimeError("primary unavailable"),
            RuntimeError("primary unavailable (retry)"),
            json.dumps(proposal),
            json.dumps({"verdict": "approve_with_changes", "changes": [{
                "operation": "remove_fresh",
                "candidate_id": candidate_id,
            }], "notes": "Sole candidate is outside the 24h freshness window."}),
        ]

        def fake_call(*_: object, **__: object) -> str:
            value = responses.pop(0)
            if isinstance(value, Exception):
                raise value
            return str(value)

        with patch.object(runtime, "DIGESTS_DIR", root), patch.object(
            runtime, "_call_llm_proxy", side_effect=fake_call
        ):
            fresh = editorial.phase_6_curate(
                catalog.TOPICS["ai-hardware"], [summary], run_dir
            )
        check(fresh == [], f"stale story shipped under Fresh: {fresh}")
        artifact = json.loads((run_dir / "06-curated.json").read_text())
        check(
            artifact["editorial"]["review_status"] == "reviewed",
            artifact["editorial"],
        )
        review_artifact = json.loads(
            (run_dir / "06b-editorial-review.json").read_text()
        )
        check(not review_artifact["errors"], review_artifact["errors"])
        check(not responses, f"unused model responses: {responses!r}")


def test_critic_emptying_valid_fresh_still_fails_closed() -> None:
    """The 'removed every valid fresh story' guard must still fire when
    genuinely fresh candidates exist, so a broken critic cannot empty the
    digest; the validated proposal is retained."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "ai-tech" / "2026-08-12"
        run_dir.mkdir(parents=True)
        candidates = editorial_fixture(run_dir.name)
        summaries = [
            {key: value for key, value in candidate.items() if key != "candidate_id"}
            for candidate in candidates
        ]
        proposal = {
            "selected_fresh": [
                {"candidate_id": candidates[0]["candidate_id"], "rank": 1,
                 "editorial_summary": "Fresh story one.", "selection_reason": "Top."},
                {"candidate_id": candidates[1]["candidate_id"], "rank": 2,
                 "editorial_summary": "Fresh story two.", "selection_reason": "Second."},
            ],
            "rejected": [],
            "gaps": "",
            "balance_summary": "Two fresh stories.",
        }
        responses: list[object] = [
            json.dumps(proposal),
            json.dumps({"verdict": "approve_with_changes", "changes": [
                {"operation": "remove_fresh",
                 "candidate_id": candidates[0]["candidate_id"]},
                {"operation": "remove_fresh",
                 "candidate_id": candidates[1]["candidate_id"]},
            ], "notes": "Removing all fresh."}),
        ]

        def fake_call(*_: object, **__: object) -> str:
            value = responses.pop(0)
            if isinstance(value, Exception):
                raise value
            return str(value)

        with patch.object(runtime, "DIGESTS_DIR", root), patch.object(
            runtime, "_call_llm_proxy", side_effect=fake_call
        ):
            fresh = editorial.phase_6_curate(
                catalog.TOPICS["ai-tech"], summaries, run_dir
            )
        artifact = json.loads((run_dir / "06-curated.json").read_text())
        check(artifact["editorial"]["review_status"] == "unavailable", artifact)
        check(len(fresh) == 2, f"valid fresh stories were lost: {fresh}")


def test_phase_six_fallback_and_review_chain() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "ai-tech" / "2026-08-10"
        run_dir.mkdir(parents=True)
        candidates = editorial_fixture(run_dir.name)
        summaries = [
            {key: value for key, value in candidate.items() if key != "candidate_id"}
            for candidate in candidates
        ]
        selected_id = candidates[0]["candidate_id"]
        proposal = {
            "selected_fresh": [{
                "candidate_id": selected_id,
                "rank": 1,
                "editorial_summary": "Reviewed factual summary.",
                "selection_reason": "Highest product priority.",
            }],
            "rejected": [],
            "gaps": "",
            "balance_summary": "One lead story.",
        }
        responses: list[object] = [
            RuntimeError("primary unavailable"),
            RuntimeError("primary unavailable (retry)"),
            json.dumps(proposal),
            json.dumps({"verdict": "approve", "changes": [], "notes": "Sound."}),
        ]

        def fake_call(*_: object, **__: object) -> str:
            value = responses.pop(0)
            if isinstance(value, Exception):
                raise value
            return str(value)

        with patch.object(runtime, "DIGESTS_DIR", root), patch.object(
            runtime, "_call_llm_proxy", side_effect=fake_call
        ):
            fresh = editorial.phase_6_curate(
                catalog.TOPICS["ai-tech"], summaries, run_dir
            )
        check(len(fresh) == 1, fresh)
        artifact = json.loads((run_dir / "06-curated.json").read_text())
        check(artifact["editorial"]["proposal_model"] == runtime.MODEL_FALLBACK, artifact)
        check(artifact["editorial"]["review_status"] == "reviewed", artifact)
        check(
            artifact["editorial"]["degraded"] is True,
            "fallback-model proposal must be flagged degraded (digest-quality audit)",
        )
        check(not responses, f"unused model responses: {responses!r}")


def test_editorial_proposal_retries_primary_before_fallback() -> None:
    """A single primary proposal failure must be retried, not degrade to fallback."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "ai-tech" / "2026-08-10"
        run_dir.mkdir(parents=True)
        candidates = editorial_fixture(run_dir.name)
        summaries = [
            {key: value for key, value in candidate.items() if key != "candidate_id"}
            for candidate in candidates
        ]
        selected_id = candidates[0]["candidate_id"]
        proposal = {
            "selected_fresh": [{
                "candidate_id": selected_id,
                "rank": 1,
                "editorial_summary": "Retried primary summary.",
                "selection_reason": "Highest product priority.",
            }],
            "rejected": [],
            "gaps": "",
            "balance_summary": "One lead story.",
        }
        responses: list[object] = [
            RuntimeError("Could not extract JSON from editorial proposal (primary). Raw text: ```json {"),
            json.dumps(proposal),
            json.dumps({"verdict": "approve", "changes": [], "notes": "Sound."}),
        ]

        def fake_call(*_: object, **__: object) -> str:
            value = responses.pop(0)
            if isinstance(value, Exception):
                raise value
            return str(value)

        with patch.object(runtime, "DIGESTS_DIR", root), patch.object(
            runtime, "_call_llm_proxy", side_effect=fake_call
        ):
            fresh = editorial.phase_6_curate(
                catalog.TOPICS["ai-tech"], summaries, run_dir
            )
        check(len(fresh) == 1, fresh)
        artifact = json.loads((run_dir / "06-curated.json").read_text())
        check(
            artifact["editorial"]["proposal_model"] == runtime.MODEL,
            artifact,
        )
        check(
            artifact["editorial"]["degraded"] is False,
            artifact["editorial"],
        )
        check(
            len(artifact["editorial"]["proposal_model"]) > 0,
            "proposal model missing",
        )
        check(not responses, f"unused model responses: {responses!r}")
        proposal_artifact = json.loads(
            (run_dir / "06a-editorial-proposal.json").read_text()
        )
        check(len(proposal_artifact["errors"]) == 1, proposal_artifact["errors"])


def test_editorial_critic_retries_primary_after_transient_error() -> None:
    """A transient primary critic error (proxy 500) must be retried once."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "ai-tech" / "2026-08-10"
        run_dir.mkdir(parents=True)
        candidates = editorial_fixture(run_dir.name)
        summaries = [
            {key: value for key, value in candidate.items() if key != "candidate_id"}
            for candidate in candidates
        ]
        selected_id = candidates[0]["candidate_id"]
        proposal = {
            "selected_fresh": [{
                "candidate_id": selected_id,
                "rank": 1,
                "editorial_summary": "Reviewed factual summary.",
                "selection_reason": "Highest product priority.",
            }],
            "rejected": [],
            "gaps": "",
            "balance_summary": "One lead story.",
        }
        responses: list[object] = [
            json.dumps(proposal),
            RuntimeError("deepseek-v4.1-flash: 500 Server Error: Internal Server Error for url: http://localhost:8082/v1/chat/completions"),
            json.dumps({"verdict": "approve", "changes": [], "notes": "Sound on retry."}),
        ]

        def fake_call(*_: object, **__: object) -> str:
            value = responses.pop(0)
            if isinstance(value, Exception):
                raise value
            return str(value)

        with patch.object(runtime, "DIGESTS_DIR", root), patch.object(
            runtime, "_call_llm_proxy", side_effect=fake_call
        ):
            fresh = editorial.phase_6_curate(
                catalog.TOPICS["ai-tech"], summaries, run_dir
            )
        check(len(fresh) == 1, (fresh,))
        artifact = json.loads((run_dir / "06-curated.json").read_text())
        check(
            artifact["editorial"]["review_model"] == runtime.MODEL_REVIEWER,
            artifact,
        )
        check(artifact["editorial"]["review_status"] == "reviewed", artifact)
        check(not responses, f"unused model responses: {responses!r}")
        review_artifact = json.loads(
            (run_dir / "06b-editorial-review.json").read_text()
        )
        check(len(review_artifact["errors"]) == 1, review_artifact["errors"])


def test_critic_fallback_verdict_spelling_normalized() -> None:
    """A semantically valid but non-canonical fallback critic verdict
    ('approve_with_these_changes') must not degrade review to unavailable
    (digest-quality audit 2026-08-31: world shipped review_status=unavailable
    because mimo-v2.5's verdict failed the strict parse)."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "world" / "2026-08-31"
        run_dir.mkdir(parents=True)
        candidates = editorial_fixture(run_dir.name)
        summaries = [
            {key: value for key, value in candidate.items() if key != "candidate_id"}
            for candidate in candidates
        ]
        selected_id = candidates[0]["candidate_id"]
        proposal = {
            "selected_fresh": [{
                "candidate_id": selected_id,
                "rank": 1,
                "editorial_summary": "Reviewed factual summary.",
                "selection_reason": "Highest product priority.",
            }],
            "rejected": [],
            "gaps": "",
            "balance_summary": "One lead story.",
        }
        responses: list[object] = [
            json.dumps(proposal),
            RuntimeError("deepseek-v4.1-flash: 500 Server Error: Internal Server Error for url: http://localhost:8082/v1/chat/completions"),
            RuntimeError("deepseek-v4.1-flash: HTTPConnectionPool(host='localhost', port=8082): Read timed out. (read timeout=300)"),
            RuntimeError("mimo-v2.5: 500 Server Error: Internal Server Error for url: http://localhost:8082/v1/chat/completions"),
            json.dumps({"verdict": "approve_with_these_changes", "changes": [], "notes": "Approved."}),
        ]

        def fake_call(*_: object, **__: object) -> str:
            value = responses.pop(0)
            if isinstance(value, Exception):
                raise value
            return str(value)

        with patch.object(runtime, "DIGESTS_DIR", root), patch.object(
            runtime, "_call_llm_proxy", side_effect=fake_call
        ):
            fresh = editorial.phase_6_curate(
                catalog.TOPICS["world"], summaries, run_dir
            )
        check(len(fresh) == 1, (fresh,))
        artifact = json.loads((run_dir / "06-curated.json").read_text())
        check(
            artifact["editorial"]["review_model"] == runtime.MODEL_FALLBACK,
            artifact,
        )
        check(artifact["editorial"]["review_status"] == "reviewed", artifact)
        check(not responses, f"unused model responses: {responses!r}")
        review_artifact = json.loads(
            (run_dir / "06b-editorial-review.json").read_text()
        )
        check(
            review_artifact["review"]["verdict"] == "approve_with_changes",
            review_artifact,
        )
        check(len(review_artifact["errors"]) == 3, review_artifact["errors"])
        check(
            all("unknown critic verdict" not in error for error in review_artifact["errors"]),
            review_artifact["errors"],
        )


def test_critic_rejection_fails_closed() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_dir = root / "ai-tech" / "2026-08-10"
        run_dir.mkdir(parents=True)
        candidates = editorial_fixture(run_dir.name)
        summaries = [
            {key: value for key, value in candidate.items() if key != "candidate_id"}
            for candidate in candidates
        ]
        selected_id = candidates[0]["candidate_id"]
        proposal = {
            "selected_fresh": [{
                "candidate_id": selected_id,
                "editorial_summary": "Proposed summary.",
            }],
        }
        responses = [
            json.dumps(proposal),
            json.dumps({"verdict": "reject", "changes": []}),
            json.dumps({"verdict": "reject", "changes": []}),
        ]
        with patch.object(runtime, "DIGESTS_DIR", root), patch.object(
            runtime, "_call_llm_proxy", side_effect=responses
        ):
            fresh = editorial.phase_6_curate(
                catalog.TOPICS["ai-tech"], summaries, run_dir
            )
        artifact = json.loads((run_dir / "06-curated.json").read_text())
        check(len(fresh) == 2, "critic rejection did not use source-ranked fallback")
        check(
            all(story.get("summary") != "Proposed summary." for story in fresh),
            "rejected proposal summary shipped",
        )
        check(
            artifact["editorial"]["review_status"] == "rejected_fallback",
            artifact,
        )


def test_standfirst_boundary_and_deterministic_render() -> None:
    stories = [{"title": "Safe <Title>", "summary": "Verified 12% result."}]
    valid, _ = copy_module.validate_standfirst(
        "Verified results reached 12%. The source-backed change reshapes the market.",
        stories,
    )
    check(valid, "source-backed newspaper standfirst was rejected")
    valid, reason = copy_module.validate_standfirst(
        "Verified results reached 99%. The change reshapes the market.", stories
    )
    check(not valid and "99" in reason, reason)
    valid, reason = copy_module.validate_standfirst(
        "Today’s digest leads with the verified 12% result. Read on for details.",
        stories,
    )
    check(not valid and "meta language" in reason, reason)
    valid, reason = copy_module.validate_standfirst(
        "Verified results reached 12% while the market", stories
    )
    check(not valid and "mid-sentence" in reason, reason)
    fallback = copy_module.fallback_standfirst(
        [{"summary": "A verified change occurred. Additional detail follows."}]
    )
    check(fallback == "A verified change occurred.", fallback)
    abbreviation_sentence = (
        "The U.S. military struck two tankers. Further details followed."
    )
    check(
        copy_module.first_complete_sentence(abbreviation_sentence)
        == "The U.S. military struck two tankers.",
        abbreviation_sentence,
    )
    garbled = (
        "The U.S. Nepal's Foreign Ministry said 324 foreign nationals were "
        "rescued and 590 from 39 countries remained missing after the Aug."
    )
    check(copy_module.first_complete_sentence(garbled) == "", garbled)
    valid, reason = copy_module.validate_standfirst(garbled, [])
    check(not valid and "abbreviation period" in reason, reason)
    fallback = copy_module.fallback_standfirst(
        [
            {
                "title": "Flood rescue remains incomplete",
                "summary": garbled,
            },
            {
                "title": "Evacuations continue",
                "summary": (
                    "Emergency crews moved residents to safer ground. "
                    "Officials opened more shelters."
                ),
            },
        ],
    )
    check(
        fallback == "Emergency crews moved residents to safer ground.",
        fallback,
    )
    initials = (
        "ElevenLabs is letting employees sell vested equity in a tender offer "
        "co-led by Wellington and T. Rowe Price. Flow Engineering raised a Series B."
    )
    check(
        copy_module.first_complete_sentence(initials)
        == initials.removesuffix(" Flow Engineering raised a Series B."),
        copy_module.first_complete_sentence(initials),
    )
    valid, reason = copy_module.validate_standfirst(
        "ElevenLabs runs a tender offer co-led by Wellington and T.", []
    )
    check(not valid and "abbreviation period" in reason, reason)
    clipped = editorial.clean_editorial_text("word " * 300, limit=80)
    check(clipped.endswith("word…") and len(clipped) <= 81, clipped)

    fresh = [{
        "title": "Safe <Title>",
        "url": "https://example.com/story?a=1&b=2",
        "category": "Research",
        "summary": "Verified & reviewed.",
    }]
    rendered = archive.render_digest_html(
        {"title": "Test Section"}, fresh, "Verified source-backed standfirst."
    )
    check("Safe &lt;Title&gt;" in rendered, "title was not escaped")
    check('href="https://example.com/story?a=1&amp;b=2"' in rendered,
          "URL was not safely rendered")
    check("{{FRESH_STORIES}}" not in rendered, "template placeholder remained")
    check("STORY BLOCK TEMPLATE" not in rendered, "template instructions leaked")


def test_phase_eight_publication_artifact() -> None:
    """Phase 8 publishes stable local data without private editorial fields."""
    with tempfile.TemporaryDirectory() as temporary:
        digest_dir = Path(temporary) / "world-digest"
        run_dir = digest_dir / f"{datetime.now():%Y-%m-%d}"
        digest_dir.mkdir(parents=True)
        run_dir.mkdir()
        (run_dir / "06-curated.json").write_text(json.dumps({"fresh": []}))
        fresh_story = {
            "title": "First",
            "url": "https://example.com/a",
            "summary": "First source-backed summary explains a consequential verified policy change.",
            "category": "Policy",
            "editorial_significance": "high",
            "priority_score": 91.5,
            "priority_explanation": "High significance and broad observed coverage.",
            "candidate_id": "private-editorial-id",
        }
        second_story = {
            "title": "Second",
            "url": "https://example.com/b",
            "summary": "Second source-backed summary.",
            "editorial_significance": "high",
            "priority_score": 100.0,
            "selection_reason": "private editorial reasoning",
        }
        stories = [fresh_story, second_story]
        standfirst = fresh_story["summary"]
        story_fingerprint = copy_module.standfirst_story_fingerprint(stories)
        standfirst_inputs = runtime.phase_inputs(
            "standfirst",
            topic=catalog.TOPICS["world"],
            upstream={"stories": runtime.canonical_fingerprint(stories)},
            policy={"prompt_version": catalog.STANDFIRST_PROMPT_VERSION},
        )
        standfirst_state = runtime.WorkflowState(
            run_dir, runtime.WORKFLOW_NAME, run_id=run_dir.name
        )
        standfirst_state.begin_phase(
            "standfirst",
            inputs=standfirst_inputs,
            artifact_path=run_dir / "07-standfirst.json",
            schema_version=catalog.STANDFIRST_PROMPT_VERSION,
        )
        standfirst_state.complete_json(
            "standfirst",
            {
                "prompt_version": catalog.STANDFIRST_PROMPT_VERSION,
                "story_fingerprint": story_fingerprint,
                "standfirst": standfirst,
                "status": "fixture",
                "model": "",
                "errors": [],
            },
        )

        with patch("daily_news.runtime.subprocess.run") as subprocess_run:
            publication_path = archive.phase_8_archive(
                catalog.TOPICS["world"],
                "<html>archive</html>",
                run_dir,
                digest_dir,
                fresh=stories,
            )
        check(not subprocess_run.called, "topic archive attempted to send email")
        check((digest_dir / f"{datetime.now():%Y-%m-%d}.html").exists(),
              "daily HTML archive missing")
        publication = json.loads(publication_path.read_text())
        check(publication["slug"] == "world", publication)
        check(publication["schema_version"] == 2, publication)
        check(publication["ranking_schema_version"] == catalog.RANKING_SCHEMA_VERSION, publication)
        check(publication["standfirst"] == standfirst, publication["standfirst"])
        check([story["url"] for story in publication["fresh"]]
              == [fresh_story["url"], second_story["url"]], publication)
        check("candidate_id" not in publication["fresh"][0], publication["fresh"][0])
        check("selection_reason" not in publication["fresh"][1], publication["fresh"][1])


def test_archive_index_urls_rejected() -> None:
    """Archive, pagination, and bare-date index pages are listings, not articles
    (digest-quality audit 2026-09-29: ai-hardware 09-28 published the
    TechPowerUp news archive index as a Fresh story). Every September URL the
    rule flags is one of these indexes; real article URLs stay eligible."""
    for listing in (
        "https://www.techpowerup.com/news-archive?month=0927",
        "https://github.blog/changelog/month/09-2026/",
        "https://www.climate.gov/news-features/category/news?page=3",
        "https://example.com/news/page/2/",
        "https://example.com/news/2026/09/28/",
        "https://www.theguardian.com/technology/2026/sep",
    ):
        check(contracts.is_listing_url(listing), f"index page not flagged: {listing}")
    for article in (
        "https://www.techpowerup.com/350844/nvidia-board-partners-receive-rtx-50-super-but-gddr7-pricing-holds-the-release-back",
        "https://github.blog/changelog/2026-09-22-opentelemetry-in-the-github-copilot-app/",
        "https://techcrunch.com/2026/09/28/spacexs-starship-rocket-reaches-orbit-for-the-first-time/",
        "https://www.gematsu.com/?p=1035212",
        "https://www.murata.com/en-us/news/event/other/2026/0928",
        "https://example.com/internet-archive-wins-appeal",
    ):
        check(not contracts.is_listing_url(article), f"article flagged as listing: {article}")


def test_listing_urls_rejected() -> None:
    """Section/date archive URLs (Guardian .../all) must never be selected into
    Fresh (digest-quality audit 2026-08-21: world-digest entries on 08-20 and
    08-21 were the same two Guardian .../all pages, which fetch as the section
    listing, not an article)."""
    listing = "https://www.theguardian.com/technology/2026/aug/18/all"
    check(contracts.is_listing_url(listing), listing)
    check(contracts.is_listing_url(listing + "?utm_source=x"), "query-suffixed listing")
    check(not contracts.is_listing_url("https://www.theguardian.com/world/article"),
          "normal article flagged")
    check(not contracts.is_listing_url("https://example.com/all-about-x"),
          "prefix segment flagged")

    fresh_day = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
    candidates, _ = editorial.prepare_editorial_candidates([
        {
            "title": "OpenAI listing page",
            "url": listing,
            "source_domain": "theguardian.com",
            "summary": "Search result title on the listing page.",
            "category": "Technology",
            "editorial_significance": "high",
            "date_published": fresh_day,
            "source_verdict": "fresh",
            "judge_verdict": "keep",
        },
    ], set())
    proposal = {
        "selected_fresh": [
            {"candidate_id": candidates[0]["candidate_id"]},
        ],
    }
    validated, warnings = editorial.validate_editorial_proposal(
        proposal, candidates, set(),
    )
    check(validated["selected_fresh"] == [], validated["selected_fresh"])
    check(any("listing URL fresh selection" in warning for warning in warnings), warnings)


def test_stub_retry_preserves_failed_attempt_artifacts() -> None:
    """Stub/fallback retries archive the failed attempt's phase JSON instead of deleting it."""
    with tempfile.TemporaryDirectory() as temporary:
        run_dir = Path(temporary)
        names = ["01-research-raw.json", "03-urls-ranked.json", "06-curated.json"]
        for name in names:
            (run_dir / name).write_text(json.dumps({"attempt": 1, "name": name}))
        archive.archive_stub_attempt(run_dir)
        archived = sorted(p.name for p in run_dir.glob("stub-attempt-*/*.json"))
        check(archived == names, f"archived={archived}")
        check(not list(run_dir.glob("0*-*.json")), "failed attempt artifacts not preserved")


def test_stub_attempts_cleaned_after_success() -> None:
    """Archived stub-attempt subdirs are removed once the final run completes so
    audits don't double-count partial runs (digest-quality audit 2026-08-24)."""
    with tempfile.TemporaryDirectory() as temporary:
        run_dir = Path(temporary)
        stub = run_dir / "stub-attempt-20260823-080644-765214"
        stub.mkdir()
        (stub / "01-research-raw.json").write_text("{}")
        keep = run_dir / "06-curated.json"
        keep.write_text("{}")
        archive.cleanup_stub_attempts(run_dir)
        check(not stub.exists(), "stub-attempt dir not removed")
        check(keep.exists(), "final-run artifact was removed")


def test_research_fallback_covers_only_its_research_pass() -> None:
    """A research fallback must not stay on for the rest of the run (2026-10-04/05:
    a stub retry ran research, editorial, and standfirst on the fallback model)."""
    story = {"title": "Story", "url": "https://example.com/story"}
    for scenario, reason in (("stub", "no-fresh-stories"), ("empty", "no-findings")):
        calls: list[tuple[str, str]] = []
        research_results = [[], [dict(story)]] if scenario == "empty" else [[dict(story)], [dict(story)]]
        curate_results = [[], [dict(story)]] if scenario == "stub" else [[dict(story)]]

        def recorded(name: str, result):
            def phase(*_args, **_kwargs):
                calls.append((name, runtime._effective_model(runtime.MODEL)))
                return result()
            return phase

        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            for owner, name, value in (
                (runtime, "DIGESTS_DIR", Path(temporary)),
                (runtime, "TEST_MODE", False),
                (runtime, "MODEL_OVERRIDE", None),
                (runtime, "check_search_health", lambda *_args: None),
                (workflow, "validate_runtime_contract", lambda: None),
                (workflow.signal, "signal", lambda *_args: None),
                (workflow.time, "sleep", lambda *_args: None),
                (archive, "cleanup_old_artifacts", lambda *_args: None),
                (research, "_UPSTREAM_OUTAGE", False),
                (research, "phase_1_research", recorded("research", lambda: research_results.pop(0))),
                (research, "phase_2_judge_research", recorded("judge", lambda: [dict(story)])),
                (research, "phase_2b_attention", recorded("attention", lambda: [dict(story)])),
                (research, "phase_3_rank", recorded("rank", lambda: [dict(story)])),
                (research, "phase_4_fetch", recorded("fetch", lambda: [dict(story)])),
                (research, "phase_5_judge_summaries", recorded("judge-summaries", lambda: [dict(story)])),
                (editorial, "phase_6_curate", recorded("curate", lambda: curate_results.pop(0))),
                (archive, "phase_7_write", lambda *_args, **_kwargs: "<html></html>"),
                (archive, "phase_8_archive", lambda *_args, **_kwargs: None),
                (archive, "phase_9_summary", lambda *_args, **_kwargs: None),
            ):
                stack.enter_context(patch.object(owner, name, value))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            workflow.run_digest("ai-tech")
            check(runtime.MODEL_OVERRIDE is None, f"{scenario}: override leaked: {runtime.MODEL_OVERRIDE}")
            run_record = (Path(temporary) / "ai-tech" / ".runs.log").read_text().splitlines()[-1]

        research_models = [model for name, model in calls if name == "research"]
        check(research_models == [runtime.MODEL, runtime.MODEL_FALLBACK], f"{scenario}: {calls}")
        later_models = {model for name, model in calls if name != "research"}
        check(later_models == {runtime.MODEL}, f"{scenario}: later phases ran on {later_models}")
        check(
            run_record.endswith(
                f" model={runtime.MODEL} research_model={runtime.MODEL_FALLBACK} research_fallback={reason}"
            ),
            run_record,
        )


def test_asset_cdn_urls_rejected() -> None:
    """Publisher asset-CDN hosts (assets.theregister.com) must never be selected
    into Fresh; they are not article hosts (digest-quality audit 2026-08-24:
    research invented assets.theregister.com links that 405'd)."""
    cdn = "https://assets.theregister.com/2026/08/19/20262/?td=keepreading&utm_source=openai"
    check(contracts.is_asset_cdn_url(cdn), cdn)
    check(contracts.is_asset_cdn_url(cdn + "?x=1"), "query-suffixed asset CDN")
    check(not contracts.is_asset_cdn_url(
        "https://www.theregister.com/systems/2026/08/19/story/1"),
        "article host flagged")

    fresh_day = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
    candidates, _ = editorial.prepare_editorial_candidates([
        {
            "title": "Baidu chips",
            "url": cdn,
            "source_domain": "theregister.com",
            "summary": "Baidu chip demand rising.",
            "category": "AI Infrastructure",
            "editorial_significance": "high",
            "date_published": fresh_day,
            "source_verdict": "fresh",
            "judge_verdict": "keep",
        },
    ], set())
    proposal = {
        "selected_fresh": [
            {"candidate_id": candidates[0]["candidate_id"]},
        ],
    }
    validated, warnings = editorial.validate_editorial_proposal(
        proposal, candidates, set(),
    )
    check(validated["selected_fresh"] == [], validated["selected_fresh"])
    check(any("asset-CDN fresh selection" in warning for warning in warnings), warnings)


def test_proxy_5xx_retry_with_backoff() -> None:
    """A transient proxy 503 must reuse one OpenCode session ID while retrying
    with backoff before the editorial stage falls back (digest-quality audit
    2026-08-24: both Mimo calls 503'd and the proposal skipped the critic)."""
    class FakeResponse:
        def __init__(self, status_code: int, body: dict | None = None) -> None:
            self.status_code = status_code
            self._body = body

        def raise_for_status(self) -> None:
            if self.status_code >= 400:
                raise requests.HTTPError(f"{self.status_code} Server Error")

        def json(self) -> dict:
            return self._body

    import requests  # noqa: PLC0415

    calls = []
    sleeps = []

    def fake_post(url, json=None, headers=None, timeout=None):
        calls.append((url, dict(headers or {})))
        if len(calls) <= 2:
            return FakeResponse(503)
        return FakeResponse(200, {"choices": [{"message": {"content": "reviewed ok"}}]})

    with patch("daily_news.runtime.requests.post", side_effect=fake_post), \
         patch("daily_news.runtime._detect_model_provider",
               return_value={"provider": "opencode-go",
                             "chat_url": "http://proxy.test/v1/chat/completions"}), \
         patch("daily_news.runtime.time.sleep", side_effect=lambda s: sleeps.append(s)):
        # Bare IDs are OpenCode Go models served through the :8082 proxy.
        content = runtime._call_llm_proxy("system", "user", model="mimo-v2.6-flash")
        check(content == "reviewed ok", content)
        check(len(calls) == 3, f"503 was not retried: {len(calls)} calls")
        check(len(sleeps) == 2, f"backoff sleeps={sleeps}")
        check(sleeps == [runtime.PROXY_5XX_BACKOFF_SECONDS,
                         runtime.PROXY_5XX_BACKOFF_SECONDS * 2], sleeps)
        session_ids = [
            headers.get("x-opencode-session") for _, headers in calls
        ]
        check(all(session_ids), f"missing OpenCode session header: {session_ids}")
        check(len(set(session_ids)) == 1,
              f"retry changed OpenCode session ID: {session_ids}")
        first_session_id = session_ids[0]
        uuid.UUID(first_session_id)

    # Exhausted 5xx retries still propagate so the stage-level fallback can act.
    calls.clear()
    def always_503(url, json=None, headers=None, timeout=None):
        calls.append((url, dict(headers or {})))
        return FakeResponse(503)

    with patch("daily_news.runtime.requests.post",
               side_effect=always_503), \
         patch("daily_news.runtime._detect_model_provider",
               return_value={"provider": "opencode-go",
                             "chat_url": "http://proxy.test/v1/chat/completions"}), \
         patch("daily_news.runtime.time.sleep"):
        raised = False
        try:
            runtime._call_llm_proxy("system", "user", model="mimo-v2.6-flash")
        except requests.HTTPError:
            raised = True
        check(raised, "exhausted 503 did not raise")
        check(len(calls) == runtime.PROXY_5XX_RETRIES + 1,
              f"503 retried {len(calls)} times")
        retry_session_ids = [
            headers.get("x-opencode-session") for _, headers in calls
        ]
        check(len(set(retry_session_ids)) == 1,
              f"exhausted retries changed session ID: {retry_session_ids}")
        check(retry_session_ids[0] != first_session_id,
              "separate proxy calls reused one global session ID")


def test_omp_login_models_never_post_to_proxy() -> None:
    """Qualified models whose provider has no declared OpenAI-compatible endpoint
    (anthropic/, openai-codex/) need omp's own login; POSTing them to the
    OpenCode proxy fails every editorial stage. Declared endpoints still POST."""
    providers = {
        "opencode-go": {"baseUrl": "http://proxy.test/v1", "models": {"deepseek-v4.1-flash"}},
        "local-llm": {"baseUrl": "http://local.test/v1", "models": set()},
    }
    omp_calls = []
    posts = []

    class FakeResponse:
        status_code = 200

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {"choices": [{"message": {"content": "via proxy"}}]}

    def fake_omp(system, user, model, timeout):
        omp_calls.append(model)
        return "via omp"

    def fake_post(url, json=None, headers=None, timeout=None):
        posts.append((url, json["model"]))
        return FakeResponse()

    with patch("daily_news.runtime._load_providers", return_value=providers), \
         patch("daily_news.runtime._MODEL_PROVIDER_CACHE", {}), \
         patch("daily_news.runtime._call_omp_no_tools", side_effect=fake_omp), \
         patch("daily_news.runtime.requests.post", side_effect=fake_post):
        for model in ("anthropic/claude-opus-5-5:medium", "openai-codex/gpt-5.6-luna"):
            check(runtime._call_llm_proxy("s", "u", model=model) == "via omp", model)
        check(omp_calls == ["anthropic/claude-opus-5-5:medium", "openai-codex/gpt-5.6-luna"],
              f"omp calls={omp_calls}")
        check(posts == [], f"omp-login models were POSTed: {posts}")

        check(runtime._call_llm_proxy("s", "u", model="deepseek-v4.1-flash") == "via proxy", "bare")
        check(runtime._call_llm_proxy("s", "u", model="local-llm/qwen") == "via proxy", "local")
        check(posts == [("http://proxy.test/v1/chat/completions", "deepseek-v4.1-flash"),
                        ("http://local.test/v1/chat/completions", "local-llm/qwen")],
              f"declared endpoints not POSTed: {posts}")
        check(len(omp_calls) == 2, f"declared endpoints went through omp: {omp_calls}")


def test_coverage_key_canonicalizes_percent_encoded_paths() -> None:
    """Encoded and literal forms of one URL share a coverage key.

    Regression for 2026-11-17/19: the oag.ca.gov OpenAI lawsuit release ran in
    AI & Tech with `%E2%80%99` and in Agents with a literal \u2019, so the
    recent-coverage ledger missed the repeat.
    """
    encoded = ("https://oag.ca.gov/news/press-releases/attorney-general-bonta-sues-openai-"
               "over-company%E2%80%99s-loss-of-control-incidents")
    literal = ("https://oag.ca.gov/news/press-releases/attorney-general-bonta-sues-openai-"
               "over-company\u2019s-loss-of-control-incidents")
    lower = encoded.replace("%E2%80%99", "%e2%80%99")
    check(contracts.coverage_key(encoded) == contracts.coverage_key(literal),
          f"{contracts.coverage_key(encoded)!r} != {contracts.coverage_key(literal)!r}")
    check(contracts.coverage_key(lower) == contracts.coverage_key(encoded), "hex case changed the key")
    check(contracts.normalize_url("https://example.com/a%2Fb") != contracts.normalize_url("https://example.com/a/b"),
          "encoded slash became a path separator")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        prior = root / catalog.TOPICS["ai-tech"]["category"] / "2026-11-17"
        prior.mkdir(parents=True)
        # A key stored before canonicalization holds the literal character.
        stored_key = literal.removeprefix("https://")
        (prior / "06-curated.json").write_text(json.dumps({"fresh": [{
            "url": "https://example.com/2026/11/17/california-sues-openai",
            "attention": {"status": "ok", "evidence": {"same_event_keys": [stored_key]}},
        }]}))
        ledger = contracts.load_recent_coverage_ledger(root, date(2026, 11, 19), research.CROSS_DAY_DEDUP_DAYS)
        index = contracts.dateless_coverage_index(ledger)
        check(contracts.recent_coverage_match(encoded, ledger, index), sorted(ledger))


def main() -> None:
    tests = [
        test_url_normalization,
        test_coverage_key_canonicalizes_percent_encoded_paths,
        test_search_health_uses_fresh_news_path,
        test_referenced_url_collection_uses_catalog_filters,
        test_tool_omp_uses_digest_specific_config,
        test_research_prompts_do_not_request_article_reads,
        test_test_mode_isolates_mutable_shared_state,
        test_attention_health_monitors_source_availability_and_jev,
        test_article_cache_contract,
        test_cross_topic_dedup_precedes_fetch_queue,
        test_cross_topic_same_event_referenced_url_dedup,
        test_rank_resume_fingerprint_includes_cross_topic_urls,
        test_phase_two_cross_day_dedup_window_contract,
        test_phase_two_forwards_undated_findings_for_confirmation,
        test_recent_coverage_ledger_blocks_other_section_repeats,
        test_recent_coverage_blocks_same_event_from_new_outlet,
        test_cross_topic_blocks_earlier_sections_same_event_evidence,
        test_recent_publication_blocks_same_event_without_shared_keys,
        test_roundup_evidence_key_does_not_bridge_distinct_events,
        test_evidence_key_rejects_restated_event_with_new_rare_term,
        test_cross_day_wording_dedup_keeps_new_events_in_continuing_topics,
        test_cross_day_wording_dedup_keeps_later_event_matched_to_live_blog,
        test_cross_day_wording_dedup_rejects_security_incident_rereport,
        test_cross_day_dedup_rejects_security_incident_naming_same_rare_entities,
        test_cross_day_dedup_rejects_launch_naming_same_rare_product_phrase,
        test_cross_day_dedup_rejects_rereport_naming_same_rare_term_and_event_date,
        test_cross_day_restatement_blocks_rerun_four_days_later,
        test_normalize_quantities_collapses_number_unit_spellings,
        test_cross_day_event_terms_match_number_unit_spellings,
        test_cross_day_wording_dedup_requires_shared_named_entity,
        test_cross_day_dedup_ignores_shared_funding_wording,
        test_recent_coverage_blocks_redated_url_of_same_article,
        test_recent_publication_blocks_repeat_named_by_event_terms,
        test_recent_publication_blocks_event_terms_repeat_beyond_date_gap,
        test_recent_publication_blocks_repeat_with_common_headline_words,
        test_world_continuation_naming_published_rare_entity_is_a_repeat,
        test_section_front_is_not_a_same_event_key,
        test_recent_publication_keeps_result_previewed_by_earlier_summary,
        test_recent_publication_blocks_repeat_of_announced_future_mandate,
        test_recent_publication_blocks_repeat_sharing_precise_figures,
        test_fetch_alternate_repeating_published_story_is_not_assigned,
        test_candidate_dropped_when_same_story_alternate_repeats_published_story,
        test_candidate_with_new_angle_dropped_when_corroborated_alternate_repeats,
        test_candidate_dropped_when_two_publishers_alternates_repeat_story,
        test_phase_two_ledger_drops_redated_url_of_covered_article,
        test_phase_two_shared_url_findings_keep_their_own_metadata,
        test_phase_two_drops_unidentified_shared_url_finding,
        test_phase_two_restores_approvals_with_altered_urls,
        test_phase_two_keeps_bare_string_id_approvals,
        test_phase_two_records_unmatched_judge_approval,
        test_phase_two_rejects_id_url_conflict,
        test_phase_two_applies_judge_significance,
        test_runtime_preflight_fails_closed_on_missing_symbol,
        test_model_credential_preflight_requires_a_usable_research_provider,
        test_omp_credential_probe_never_captures_the_token,
        test_preflight_entrypoint_fails_on_dead_model_login,
        test_phase_inputs_include_actual_code_hashes,
        test_empty_phase_has_explicit_durable_outcome,
        test_new_phase_attempt_clears_stale_empty_status_sidecar,
        test_attention_phase_persists_durable_observations,
        test_attention_phase_leaves_out_failed_sources_and_unadjudicated_stories,
        test_offline_attention_phase_never_reaches_the_network,
        test_phase_three_uses_product_priority,
        test_phase_three_ranks_date_unverified_after_dated,
        test_hard_paywall_story_never_reaches_fetch,
        test_hard_paywall_story_uses_alternate_source,
        test_hard_paywall_story_uses_same_event_attention_url,
        test_third_party_report_gives_way_to_an_established_outlet,
        test_attention_leads_add_relevant_stories_research_missed,
        test_judge_completes_a_lead_and_its_high_label_keeps_its_evidence,
        test_phase_four_concurrency_and_shared_cache,
        test_failed_fetch_uses_alternate_source,
        test_failed_fetch_alternates_exhausted,
        test_failed_fetch_same_story_substitutes_once,
        test_phase_five_backfills_date_confirmed_from_date_published,
        test_phase_five_gates_date_unverified_findings_on_fetched_date,
        test_cached_curation_regenerates_referenced_url_sidecar,
        test_phase_six_backfills_missing_date_confirmed_on_curated_fresh,
        test_phase_six_drops_candidate_citing_recent_coverage,
        test_editorial_validation,
        test_editorial_critic_patch_contract,
        test_editorial_drops_stale_fresh_selection,
        test_freshness_gate_rejects_future_dates,
        test_fresh_window_reaches_two_days_back_in_every_phase,
        test_section_duplicates_need_shared_coverage_not_shared_words,
        test_freshness_gate_ignores_future_event_date_confirmed,
        test_editorial_caps_source_concentration,
        test_editorial_proposal_retries_with_freshness_hint,
        test_critic_fresh_removal_honored_when_all_candidates_stale,
        test_critic_emptying_valid_fresh_still_fails_closed,
        test_phase_six_fallback_and_review_chain,
        test_stub_retry_preserves_failed_attempt_artifacts,
        test_editorial_proposal_retries_primary_before_fallback,
        test_editorial_critic_retries_primary_after_transient_error,
        test_critic_fallback_verdict_spelling_normalized,
        test_critic_rejection_fails_closed,
        test_standfirst_boundary_and_deterministic_render,
        test_phase_eight_publication_artifact,
        test_listing_urls_rejected,
        test_archive_index_urls_rejected,
        test_stub_attempts_cleaned_after_success,
        test_research_fallback_covers_only_its_research_pass,
        test_asset_cdn_urls_rejected,
        test_proxy_5xx_retry_with_backoff,
        test_omp_login_models_never_post_to_proxy,
        test_cross_day_dedup_keeps_event_previewed_by_published_agenda,
    ]
    for test in tests:
        test()
        print(f"OK  {test.__name__}")
    print("ALL PASSED")


if __name__ == "__main__":
    main()
