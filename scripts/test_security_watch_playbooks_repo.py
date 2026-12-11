import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import contextlib
import dataclasses
import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

from security_watch import config, model, net, playbooks_repo
from security_watch.model import Finding, Outcome, Package, Plan, Refusal
from security_watch.playbooks_repo import (
    RepoPrPlaybook, bump_base_digest, bump_go_toolchain, bump_golang_from, bump_pip_pin, escape_module_path,
    is_go_pseudo_version, refresh_arg, resolve_go_tag, runtime_base,
)

NOW = datetime(2026, 11, 3, 12, 0, tzinfo=timezone.utc)
OLD_DIGEST = "sha256:" + "f2" * 32
NEW_DIGEST = "sha256:" + "d2" * 32

BLOG_DOCKERFILE = f"""ARG RUBY_VERSION=3.4.11
FROM docker.io/library/ruby:$RUBY_VERSION-slim-bookworm AS base

WORKDIR /rails

# Install base packages and apply Debian security updates
RUN apt-get update -qq && \\
    apt-get upgrade -y --no-install-recommends && \\
    apt-get install --no-install-recommends -y ca-certificates curl libjemalloc2 libvips sqlite3 && \\
    rm -rf /var/lib/apt/lists /var/cache/apt/archives

ENV RAILS_ENV="production"

FROM docker.io/library/golang:1.27.3-alpine@{OLD_DIGEST} AS thrust
COPY Gemfile.lock ./
RUN CGO_ENABLED=0 GOBIN=/usr/local/bin go install -trimpath "github.com/basecamp/thruster/cmd/thrust@v1.0.0"

FROM base AS build
RUN apt-get update -qq && \\
    apt-get install --no-install-recommends -y build-essential git libyaml-dev pkg-config && \\
    rm -rf /var/lib/apt/lists /var/cache/apt/archives
COPY Gemfile Gemfile.lock ./
RUN bundle install

FROM base
COPY --from=build /rails /rails
USER 1000:1000
CMD ./bin/rails server -p $PORT
"""

BEATZ_DOCKERFILE = """FROM golang:1.26.10-alpine AS build

WORKDIR /src
COPY go.mod ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/beatz .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/beatz /beatz
ENTRYPOINT ["/beatz"]
"""

DASHBOARD_DOCKERFILE = f"""FROM golang:1.26.10-alpine@{OLD_DIGEST} AS go-build
ARG REVISION=dev
WORKDIR /src
RUN mkdir /out && chown 65534:65534 /out
RUN go build -o /out/homelab-dashboard-collector ./cmd/collector

FROM scratch AS collector
COPY --from=go-build /out/homelab-dashboard-collector /homelab-dashboard-collector

FROM oven/bun:1.3.14-alpine AS web-build
RUN bun install --frozen-lockfile --ignore-scripts

FROM nginx:1.31.6-alpine AS web
ARG REVISION=dev
# The nginx base trails Alpine security fixes; pick them up at build time.
RUN apk upgrade --no-cache
COPY deploy/nginx.conf /etc/nginx/nginx.conf
ENTRYPOINT ["nginx"]
"""

HERDR_GO_MOD = """module github.com/carter2099/herdr-web-client

go 1.27.0

toolchain go1.27.3

require (
\tgithub.com/creack/pty v1.1.24
\tgithub.com/gorilla/websocket v1.5.3
\tgolang.org/x/term v0.47.0
)

require golang.org/x/sys v0.49.0 // indirect
"""

PROMPT_GUARD_REQUIREMENTS = """fastapi==0.139.2
uvicorn==0.51.0
torch==2.13.0
transformers==5.14.1
pydantic==2.13.4
certifi==2026.10.19
"""

SPECS = {spec.id: spec for spec in config.load_components()}
# The blog's gems were owned by the dependabot-webhook until 2026-11-26; the pin_owner
# mechanism itself is exercised on a copy that still declares it.
PINNED_BLOG = dataclasses.replace(
    SPECS["blog"], extra={**SPECS["blog"].extra, "pin_owner": {"RubyGems": "dependabot-webhook owns blog bundler updates"}})


def finding(component, ecosystem, name, version, fixed, group="CVE-2026-111497", urgency="normal"):
    return Finding(
        key=f"{component}|{group}", component_id=component, group=group,
        package=Package(ecosystem, name, version), advisory_ids=[f"OSV-{group}"],
        cves=[group] if group.startswith("CVE-") else [], fixed_versions=list(fixed),
        fix_available=bool(fixed), urgency=urgency)


def completed(argv, rc=0, out=""):
    return subprocess.CompletedProcess(argv, rc, out, "")


class FakeRun:
    def __init__(self, responder=None):
        self.calls = []
        self.responder = responder or (lambda argv, kw: None)

    def __call__(self, argv, **kwargs):
        argv = list(argv)
        self.calls.append((argv, kwargs))
        result = self.responder(argv, kwargs)
        if result is None:
            return completed(argv)
        rc, out = result
        return completed(argv, rc, out)

    def find(self, *parts):
        return [(argv, kw) for argv, kw in self.calls if all(p in argv for p in parts)]


def json_response(url, payload, status=200):
    return net.Response(status=status, headers={}, body=json.dumps(payload).encode(), url=url)


class FakeStore:
    def __init__(self):
        self.updates = []

    def update_action(self, action_id, **kwargs):
        self.updates.append((action_id, kwargs))


def make_ctx(run, fetch=None, locks=None, store=None):
    held = locks if locks is not None else []

    @contextlib.contextmanager
    def lock(key, *, timeout=None, holder=""):
        held.append(key)
        yield

    def no_fetch(url, **kwargs):
        raise AssertionError(f"unexpected fetch {url}")

    return SimpleNamespace(
        store=store if store is not None else FakeStore(), policy=SimpleNamespace(lock_timeout_seconds=5),
        specs=SPECS, now=NOW, run=run, fetch=fetch or no_fetch, lock=lock, host_lock=None,
        steward_active=lambda: False, rescan=None, findings={})


class TempHomeTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        patcher = mock.patch.dict(os.environ, {"HOME": str(self.home),
                                               "SECURITY_WATCH_STATE_DIR": str(self.home / "state")})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)


class RefreshArgTests(unittest.TestCase):
    def test_inserts_before_the_upgrade_run_of_the_blog_base_stage(self):
        out = refresh_arg(BLOG_DOCKERFILE, "202611031200")
        lines = out.splitlines()
        index = lines.index("ARG SECURITY_REFRESH=202611031200")
        self.assertEqual(lines[index + 1], "RUN apt-get update -qq && \\")
        self.assertLess(index, lines.index(f"FROM docker.io/library/golang:1.27.3-alpine@{OLD_DIGEST} AS thrust"))
        self.assertEqual(out.count("SECURITY_REFRESH"), 1)
        self.assertEqual(out.replace(lines[index - 1] + "\n" + lines[index] + "\n", ""), BLOG_DOCKERFILE)

    def test_updates_an_existing_arg_in_place(self):
        seeded = BLOG_DOCKERFILE.replace("RUN apt-get update -qq && \\\n    apt-get upgrade",
                                         "ARG SECURITY_REFRESH=202601010000\nRUN apt-get update -qq && \\\n    apt-get upgrade", 1)
        out = refresh_arg(seeded, "202611031200")
        self.assertIn("ARG SECURITY_REFRESH=202611031200\nRUN apt-get update -qq", out)
        self.assertNotIn("202601010000", out)
        self.assertEqual(out.count("SECURITY_REFRESH"), 1)
        self.assertEqual(len(out.splitlines()), len(seeded.splitlines()))

    def test_inserts_in_the_dashboard_nginx_stage_with_apk_upgrade(self):
        out = refresh_arg(DASHBOARD_DOCKERFILE, "202611031200")
        lines = out.splitlines()
        index = lines.index("ARG SECURITY_REFRESH=202611031200")
        self.assertEqual(lines[index + 1], "RUN apk upgrade --no-cache")
        self.assertGreater(index, lines.index("FROM nginx:1.31.6-alpine AS web"))

    def test_returns_none_without_a_package_run(self):
        self.assertIsNone(refresh_arg(BEATZ_DOCKERFILE, "202611031200"))


class BumpTests(unittest.TestCase):
    def test_golang_from_keeps_prefix_stage_and_replaces_pinned_digest(self):
        out = bump_golang_from(BLOG_DOCKERFILE, "1.27.4", NEW_DIGEST)
        self.assertIn(f"FROM docker.io/library/golang:1.27.4-alpine@{NEW_DIGEST} AS thrust\n", out)
        self.assertNotIn(OLD_DIGEST, out)
        self.assertEqual(out.replace(f"1.27.4-alpine@{NEW_DIGEST}", f"1.27.3-alpine@{OLD_DIGEST}"),
                         BLOG_DOCKERFILE)

    def test_golang_from_does_not_add_a_digest_to_an_unpinned_line(self):
        out = bump_golang_from(BEATZ_DOCKERFILE, "1.26.11", NEW_DIGEST)
        self.assertTrue(out.startswith("FROM golang:1.26.11-alpine AS build\n"))
        self.assertNotIn("@sha256", out)

    def test_golang_from_refuses_pinned_line_without_digest_and_noop(self):
        self.assertIsNone(bump_golang_from(BLOG_DOCKERFILE, "1.27.4", None))
        self.assertIsNone(bump_golang_from(BEATZ_DOCKERFILE, "1.26.10", None))
        self.assertIsNone(bump_golang_from("FROM scratch\n", "1.27.4", None))

    def test_go_toolchain_bumps_only_the_toolchain_line(self):
        out = bump_go_toolchain(HERDR_GO_MOD, "1.27.4")
        self.assertEqual(out, HERDR_GO_MOD.replace("toolchain go1.27.3", "toolchain go1.27.4"))
        self.assertIn("\ngo 1.27.0\n", out)
        self.assertIsNone(bump_go_toolchain(HERDR_GO_MOD, "1.27.3"))
        self.assertIsNone(bump_go_toolchain("module x\n\ngo 1.27.0\n", "1.27.4"))

    def test_pip_pin_changes_exactly_the_named_pin(self):
        out = bump_pip_pin(PROMPT_GUARD_REQUIREMENTS, "transformers", "5.14.2")
        self.assertEqual(out, PROMPT_GUARD_REQUIREMENTS.replace("transformers==5.14.1", "transformers==5.14.2"))
        self.assertEqual(bump_pip_pin(PROMPT_GUARD_REQUIREMENTS, "Torch", "2.13.1"),
                         PROMPT_GUARD_REQUIREMENTS.replace("torch==2.13.0", "torch==2.13.1"))

    def test_pip_pin_uses_pep503_names_and_keeps_extras_and_markers(self):
        text = "PyYAML==6.0.1\nuvicorn[standard]==0.51.0 ; python_version >= '3.12'  # server\n"
        self.assertEqual(bump_pip_pin(text, "pyyaml", "6.0.2"), text.replace("6.0.1", "6.0.2"))
        self.assertEqual(bump_pip_pin(text, "Uvicorn", "0.51.1"), text.replace("0.51.0", "0.51.1"))

    def test_pip_pin_ignores_non_exact_pins_and_missing_names(self):
        self.assertIsNone(bump_pip_pin("requests>=2.31.0\n", "requests", "2.32.0"))
        self.assertIsNone(bump_pip_pin(PROMPT_GUARD_REQUIREMENTS, "numpy", "2.0.0"))


class PlanTests(TempHomeTestCase):
    @staticmethod
    def gemfile_responder(rack):
        lock = f"GEM\n  remote: https://rubygems.org/\n  specs:\n    rack ({rack})\n    rails (8.1.4.1)\n"

        def responder(argv, kw):
            if "show" in argv:
                path = argv[-1]
                return (0, lock) if path == "origin/main:Gemfile.lock" else (0, BLOG_DOCKERFILE)
            if "rev-parse" in argv:
                return 0, "mainsha1\n"
            if "ls-tree" in argv:
                return 0, ".github/workflows/ci.yml\n"
            return None
        return responder

    def test_pin_owner_fix_not_on_main_refuses_without_blocking_other_edits(self):
        rack = finding("blog", "RubyGems", "rack", "3.2.6", ["3.1.23", "3.2.8"], group="CVE-2026-125111",
                       urgency="urgent")
        run = FakeRun(self.gemfile_responder("3.2.6"))
        result = RepoPrPlaybook().plan([rack], PINNED_BLOG, make_ctx(run))
        self.assertIsInstance(result, Refusal)
        self.assertTrue(result.alert)
        self.assertIn("dependabot-webhook", result.reason)
        self.assertIn("origin/main still resolves rack 3.2.6 (fixed in 3.2.8)", result.reason)
        self.assertEqual(result.finding_keys, ["blog|CVE-2026-125111"])
        brotli = finding("blog", "Debian:12", "brotli", "1.0.9-2", ["1.0.9-2+deb12u1"])
        result = RepoPrPlaybook().plan([rack, brotli], PINNED_BLOG, make_ctx(FakeRun(self.gemfile_responder("3.2.6"))))
        self.assertIsInstance(result, Plan)
        self.assertEqual(result.state["edit"], "base-refresh")
        self.assertEqual(result.finding_keys, ["blog|CVE-2026-111497"])

    def test_pin_owner_fix_merged_on_main_plans_a_deploy_only_action(self):
        group = [finding("blog", "RubyGems", "rack", "3.2.6", ["2.2.25", "3.1.23", "3.2.8"], group=g, urgency=u)
                 for g, u in (("CVE-2026-125111", "urgent"), ("CVE-2026-125109", "normal"))]
        result = RepoPrPlaybook().plan(group, PINNED_BLOG, make_ctx(FakeRun(self.gemfile_responder("3.2.8"))))
        self.assertIsInstance(result, Plan)
        self.assertTrue(result.state["deploy_only"])
        self.assertEqual(result.finding_keys, ["blog|CVE-2026-125111", "blog|CVE-2026-125109"])
        self.assertEqual(result.target, "blog: redeploy origin/main mainsha (Gemfile.lock resolves rack 3.2.8)")
        self.assertIsNone(result.release_published)
        outcome = RepoPrPlaybook().apply(result, make_ctx(FakeRun()))
        self.assertEqual(outcome.status, "pending")
        self.assertEqual(outcome.state["stage"], "deploy")
        self.assertEqual(outcome.state["merge_sha"], "mainsha1")

    def test_refuses_an_edit_the_component_does_not_allow(self):
        run = FakeRun()
        result = RepoPrPlaybook().plan(
            [finding("beatz", "Go", "golang.org/x/net", "0.60.0", ["0.62.0"])], SPECS["beatz"], make_ctx(run))
        self.assertIsInstance(result, Refusal)
        self.assertTrue(result.alert)
        self.assertIn("needs edit go-module, not allowed for beatz", result.reason)
        self.assertEqual(run.calls, [])

    def test_plans_a_base_refresh_from_origin_main(self):
        def responder(argv, kw):
            if "show" in argv:
                self.assertEqual(argv[-1], "origin/main:Dockerfile")
                return 0, BLOG_DOCKERFILE
            return None
        run = FakeRun(responder)
        result = RepoPrPlaybook().plan(
            [finding("blog", "Debian:12", "brotli", "1.0.9-2", ["1.0.9-2+deb12u1"])], SPECS["blog"], make_ctx(run))
        self.assertIsInstance(result, Plan)
        self.assertEqual(result.target, "blog: Dockerfile ARG SECURITY_REFRESH (Debian security updates for brotli)")
        self.assertEqual(result.lock_keys, ["app-blog"])
        self.assertEqual(result.state["edit"], "base-refresh")
        self.assertEqual(result.state["params"], {"stamp": "202611031200"})
        self.assertTrue(run.find("fetch"))

    def test_plans_go_builder_on_the_same_minor_line(self):
        def responder(argv, kw):
            return (0, BEATZ_DOCKERFILE) if "show" in argv else None
        fetched = []

        def fetch(url, **kw):
            fetched.append(url)
            if url.endswith(".info"):
                return json_response(url, {"Version": "v0.0.1-go1.26.11.linux-amd64", "Time": RELEASE_TIME})
            return json_response(url, {"name": "1.26.11-alpine", "digest": NEW_DIGEST})
        result = RepoPrPlaybook().plan(
            [finding("beatz", "Go", "stdlib", "1.26.10", ["1.26.11", "1.27.4"], group="GO-2026-4001")],
            SPECS["beatz"], make_ctx(FakeRun(responder), fetch))
        self.assertIsInstance(result, Plan)
        self.assertEqual(result.target, "beatz: Dockerfile golang 1.26.10 -> 1.26.11")
        self.assertEqual(result.state["params"], {"version": "1.26.11", "digest": None})
        self.assertEqual(result.fixed_version, "1.26.11")
        self.assertEqual(result.release_published, "2026-10-20T10:00:00+00:00")
        self.assertEqual(fetched, [
            "https://hub.docker.com/v2/repositories/library/golang/tags/1.26.11-alpine",
            "https://proxy.golang.org/golang.org/toolchain/@v/v0.0.1-go1.26.11.linux-amd64.info"])

    def test_go_builder_without_a_release_date_is_a_transient_refusal(self):
        def responder(argv, kw):
            return (0, BEATZ_DOCKERFILE) if "show" in argv else None

        def fetch(url, **kw):
            if url.endswith(".info"):
                raise net.FetchError(url, 503, "unavailable")
            return json_response(url, {"name": "1.26.11-alpine", "digest": NEW_DIGEST})
        result = RepoPrPlaybook().plan(
            [finding("beatz", "Go", "stdlib", "1.26.10", ["1.26.11"], group="GO-2026-4001")],
            SPECS["beatz"], make_ctx(FakeRun(responder), fetch))
        self.assertIsInstance(result, Refusal)
        self.assertFalse(result.alert)
        self.assertIn("release date", result.reason)

    def test_go_builder_fixes_what_its_line_can_and_lists_the_rest(self):
        # 2026-12-10: CVE-2026-97050 had no 1.26 fix, and the whole beatz group (five findings
        # fixed in 1.26.12) was refused instead of bumped.
        def responder(argv, kw):
            return (0, BEATZ_DOCKERFILE) if "show" in argv else None

        def fetch(url, **kw):
            if url.endswith(".info"):
                return json_response(url, {"Version": "v0.0.1-go1.26.11.linux-amd64", "Time": RELEASE_TIME})
            return json_response(url, {"name": "1.26.11-alpine", "digest": NEW_DIGEST})
        same_line = finding("beatz", "Go", "stdlib", "1.26.10", ["1.26.11", "1.27.4"], group="GO-2026-4001")
        newer_only = finding("beatz", "Go", "stdlib", "1.26.10", ["1.27.4"], group="GO-2026-4002")
        result = RepoPrPlaybook().plan([same_line, newer_only], SPECS["beatz"],
                                       make_ctx(FakeRun(responder), fetch))
        self.assertIsInstance(result, Plan)
        self.assertEqual(result.target, "beatz: Dockerfile golang 1.26.10 -> 1.26.11")
        self.assertEqual(result.finding_keys, ["beatz|GO-2026-4001"])
        self.assertEqual(result.state["not_addressed"],
                         ["GO-2026-4002: no fixed Go release on the 1.26 line (fixed: 1.27.4)"])
        only = RepoPrPlaybook().plan([newer_only], SPECS["beatz"], make_ctx(FakeRun(responder), fetch))
        self.assertIsInstance(only, Refusal)
        self.assertEqual(only.reason, "GO-2026-4002: no fixed Go release on the 1.26 line (fixed: 1.27.4)")


CRYPTO = "golang.org/x/crypto"
PSEUDO = "0.58.1-0.20261009181718-" + "2f1f" * 3
BACKUP_GO_MOD = f"""module github.com/carter2099/homelab-backup

go 1.27.0

require (
\t{CRYPTO} v0.57.0
\tgithub.com/BurntSushi/toml v1.4.0
)
"""


RELEASE_TIME = "2026-10-20T10:00:00Z"


def proxy_fetch(listing, fetched, info_time=RELEASE_TIME):
    def fetch(url, **kw):
        fetched.append(url)
        if url.endswith(".info"):
            return json_response(url, {"Version": url.rsplit("/", 1)[1][:-5], "Time": info_time})
        return net.Response(status=200, headers={}, body=listing.encode(), url=url)
    return fetch


class GoModuleVersionTests(TempHomeTestCase):
    def plan_backup(self, fixed, listing, fetched):
        def responder(argv, kw):
            return (0, BACKUP_GO_MOD) if "show" in argv else None
        return RepoPrPlaybook().plan(
            [finding("homelab-backup", "Go", CRYPTO, "0.57.0", fixed)], SPECS["homelab-backup"],
            make_ctx(FakeRun(responder), proxy_fetch(listing, fetched) if listing is not None else None))

    def test_recognises_pseudo_version_forms(self):
        self.assertTrue(is_go_pseudo_version("v" + PSEUDO))
        self.assertTrue(is_go_pseudo_version(PSEUDO))
        self.assertTrue(is_go_pseudo_version("v1.2.3-rc.1.0.20261009181718-" + "2f1f" * 3))
        self.assertTrue(is_go_pseudo_version("v0.0.0-20261009181718-" + "2f1f" * 3))
        self.assertFalse(is_go_pseudo_version("v0.58.1"))
        self.assertFalse(is_go_pseudo_version("v0.59.0-rc.1"))

    def test_pseudo_version_resolves_to_the_next_tag(self):
        fetched = []
        listing = "v0.57.0\nv0.58.0\nv0.59.0-rc.1\nv0.59.0\nv0.60.0\n"
        self.assertEqual(resolve_go_tag(CRYPTO, PSEUDO, proxy_fetch(listing, fetched)), "0.59.0")
        self.assertEqual(fetched, ["https://proxy.golang.org/golang.org/x/crypto/@v/list"])
        self.assertEqual(resolve_go_tag(CRYPTO, PSEUDO, proxy_fetch("v0.58.1\nv0.59.0\n", [])), "0.58.1")

    def test_plan_pins_the_tag_instead_of_the_pseudo_version(self):
        fetched = []
        result = self.plan_backup([PSEUDO], "v0.57.0\nv0.58.0\nv0.59.0\n", fetched)
        self.assertIsInstance(result, Plan)
        self.assertEqual(result.state["params"], {"modules": [[CRYPTO, "0.59.0"]]})
        self.assertEqual(result.target, f"homelab-backup: go.mod {CRYPTO} v0.57.0 -> v0.59.0")
        self.assertNotIn(PSEUDO, " ".join(result.steps))
        self.assertEqual(fetched, ["https://proxy.golang.org/golang.org/x/crypto/@v/list",
                                   "https://proxy.golang.org/golang.org/x/crypto/@v/v0.59.0.info"])
        self.assertEqual(result.release_published, "2026-10-20T10:00:00+00:00")
        self.assertEqual(result.fixed_version, "0.59.0")

    def test_untagged_fix_pins_the_advisory_pseudo_version(self):
        fetched = []
        result = self.plan_backup([PSEUDO], "v0.57.0\nv0.58.0\nv0.59.0-rc.1\n", fetched)
        self.assertIsInstance(result, Plan)
        self.assertEqual(result.state["params"], {"modules": [[CRYPTO, PSEUDO]]})
        self.assertEqual(result.target, f"homelab-backup: go.mod {CRYPTO} v0.57.0 -> v{PSEUDO}")
        self.assertEqual(fetched, ["https://proxy.golang.org/golang.org/x/crypto/@v/list",
                                   f"https://proxy.golang.org/golang.org/x/crypto/@v/v{PSEUDO}.info"])
        self.assertEqual(result.release_published, "2026-10-20T10:00:00+00:00")
        self.assertEqual(result.fixed_version, PSEUDO)

    def test_tagged_fixed_version_skips_the_proxy_listing(self):
        fetched = []
        result = self.plan_backup(["0.58.0"], "", fetched)
        self.assertIsInstance(result, Plan)
        self.assertEqual(result.state["params"], {"modules": [[CRYPTO, "0.58.0"]]})
        self.assertEqual(fetched, ["https://proxy.golang.org/golang.org/x/crypto/@v/v0.58.0.info"])

    def test_module_path_escapes_upper_case_letters(self):
        self.assertEqual(escape_module_path("github.com/BurntSushi/toml"), "github.com/!burnt!sushi/toml")
        fetched = []
        resolve_go_tag("github.com/BurntSushi/toml", "1.4.1-0.20261009181718-" + "2f1f" * 3,
                       proxy_fetch("v1.4.0\nv1.5.0\n", fetched))
        self.assertEqual(fetched, ["https://proxy.golang.org/github.com/!burnt!sushi/toml/@v/list"])


def blog_plan():
    return Plan(playbook="repo-pr", component_id="blog", finding_keys=["blog|CVE-2026-111497"],
                target="blog: Dockerfile ARG SECURITY_REFRESH (Debian security updates for brotli)",
                lock_keys=["app-blog"], steps=["edit"], undo="gh pr close",
                state={"edit": "base-refresh", "path": "Dockerfile", "params": {"stamp": "202611031200"},
                       "repo": "blog", "github": "carter2099/blog", "cves": ["CVE-2026-111497"],
                       "group": "CVE-2026-111497", "packages": ["brotli"]})


class ApplyTests(TempHomeTestCase):
    def responder(self, dockerfile):
        self.worktree = None
        self.committed = None

        def respond(argv, kw):
            if "worktree" in argv and "add" in argv:
                self.worktree = Path(argv[6])
                (self.worktree / "Dockerfile").write_text(dockerfile)
                (self.worktree / ".github" / "workflows").mkdir(parents=True)
                (self.worktree / ".github" / "workflows" / "ci.yml").write_text("on: push\n")
                return None
            if "status" in argv:
                return 0, " M Dockerfile\n"
            if "add" in argv and "--" in argv:
                self.committed = (self.worktree / "Dockerfile").read_text()
                return None
            if "rev-parse" in argv:
                return 0, "headsha1\n"
            if argv[:3] == ["gh", "pr", "list"]:
                return 0, "[]"
            if argv[:3] == ["gh", "pr", "create"]:
                return 0, "https://github.com/carter2099/blog/pull/42\n"
            return None
        return respond

    def test_opens_a_labelled_pr_and_removes_the_worktree(self):
        run = FakeRun(self.responder(BLOG_DOCKERFILE))
        outcome = RepoPrPlaybook().apply(blog_plan(), make_ctx(run))
        self.assertEqual(outcome.status, "pending", outcome.detail)
        self.assertEqual(outcome.state["stage"], "ci")
        self.assertEqual(outcome.state["pr"], 42)
        self.assertEqual(outcome.state["branch"], "secwatch/blog-cve-2026-111497-202611031200")
        self.assertFalse(outcome.state["production_touched"])
        self.assertTrue(outcome.state["has_ci"])
        self.assertIn("ARG SECURITY_REFRESH=202611031200\nRUN apt-get update -qq", self.committed)
        commit = run.find("commit")[0][0]
        self.assertIn("security: base-refresh for CVE-2026-111497", commit)
        self.assertTrue(run.find("push", "origin", "HEAD:refs/heads/secwatch/blog-cve-2026-111497-202611031200"))
        create = run.find("gh", "pr", "create")[0][0]
        self.assertEqual(create[create.index("--label") + 1], "security-watch")
        self.assertTrue(run.find("worktree", "remove", "--force", str(self.worktree)))
        self.assertFalse(self.worktree.exists())

    def test_removes_the_worktree_when_the_edit_fails(self):
        run = FakeRun(self.responder(BEATZ_DOCKERFILE))
        outcome = RepoPrPlaybook().apply(blog_plan(), make_ctx(run))
        self.assertEqual(outcome.status, "failed")
        self.assertFalse(outcome.state["production_touched"])
        self.assertTrue(run.find("worktree", "remove", "--force", str(self.worktree)))
        self.assertFalse(self.worktree.exists())
        self.assertEqual(run.find("push"), [])
        self.assertEqual(run.find("gh", "pr", "create"), [])

    def test_title_of_a_75_finding_group_stays_short_and_bodies_list_everything(self):
        plan = blog_plan()
        cves = ["CVE-2026-111497"] + [f"CVE-2026-{200000 + i}" for i in range(74)]
        plan.finding_keys = [f"blog|{cve}" for cve in cves]
        plan.state.update(cves=sorted(cves), lead="CVE-2026-111497")
        run = FakeRun(self.responder(BLOG_DOCKERFILE))
        outcome = RepoPrPlaybook().apply(plan, make_ctx(run))
        self.assertEqual(outcome.status, "pending", outcome.detail)
        create = run.find("gh", "pr", "create")[0][0]
        title = create[create.index("--title") + 1]
        self.assertEqual(title, "security: base-refresh (75 findings incl. CVE-2026-111497)")
        self.assertLessEqual(len(title), 100)
        self.assertEqual(outcome.state["title"], title)
        commit = run.find("commit")[0][0]
        self.assertEqual(commit[commit.index("-m") + 1], title)
        self.assertTrue(all(cve in commit[-1] for cve in cves))
        body = create[create.index("--body") + 1]
        self.assertTrue(all(f"blog|{cve}" in body for cve in cves))

    def test_pr_title_is_capped_at_100_characters(self):
        self.assertEqual(len(playbooks_repo.pr_title("go-module", 3, "GHSA-" + "x" * 200)), 100)
        self.assertEqual(playbooks_repo.pr_title("pip-pin", 1, "CVE-2026-1"), "security: pip-pin for CVE-2026-1")

    def test_refuses_with_an_alert_while_a_security_watch_pr_is_open(self):
        base = self.responder(BLOG_DOCKERFILE)

        def respond(argv, kw):
            if argv[:3] == ["gh", "pr", "list"]:
                return 0, json.dumps([{"number": 41, "url": "https://github.com/carter2099/blog/pull/41",
                                       "headRefName": "secwatch/blog-old", "labels": [{"name": "security-watch"}]}])
            return base(argv, kw)
        run = FakeRun(respond)
        outcome = RepoPrPlaybook().apply(blog_plan(), make_ctx(run))
        self.assertEqual(outcome.status, "refused")
        self.assertTrue(outcome.state["alert"])
        self.assertFalse(outcome.state["production_touched"])
        self.assertIn("#41", outcome.detail)
        self.assertEqual(run.find("worktree"), [])
        self.assertEqual(run.find("gh", "pr", "create"), [])

    def backup_responder(self, *, verify=False):
        self.worktree = None

        def respond(argv, kw):
            if "worktree" in argv and "add" in argv:
                self.worktree = Path(argv[6])
                self.worktree.mkdir(exist_ok=True)
                (self.worktree / "go.mod").write_text(BACKUP_GO_MOD)
                if verify:
                    (self.worktree / "verify.sh").write_text("#!/bin/sh\n")
                return None
            if "status" in argv:
                return 0, " M go.mod\n"
            if "rev-parse" in argv:
                return 0, "headsha1\n"
            if argv[:3] == ["gh", "pr", "list"]:
                return 0, "[]"
            if argv[:3] == ["gh", "pr", "create"]:
                return 0, "https://github.com/carter2099/homelab-backup/pull/9\n"
            return None
        return respond

    def test_ci_less_repo_fails_untouched_when_its_checks_fail_before_push(self):
        scripts = FakeRun(lambda argv, kw: (1, "undefined: foo") if argv[:2] == ["go", "build"] else None)
        run = FakeRun(self.backup_responder())
        outcome = RepoPrPlaybook(script_run=scripts).apply(backup_plan(), make_ctx(run))
        self.assertEqual(outcome.status, "failed")
        self.assertFalse(outcome.state["production_touched"])
        self.assertIn("no CI", outcome.detail)
        self.assertEqual([argv for argv, _ in scripts.calls], [["go", "build", "./..."]])
        self.assertEqual(scripts.calls[0][1]["cwd"], str(self.worktree))
        self.assertEqual(run.find("push"), [])
        self.assertEqual(run.find("gh", "pr", "create"), [])

    def test_ci_less_repo_runs_its_verify_script_before_pushing(self):
        order = []
        scripts = FakeRun(lambda argv, kw: order.append("checks"))
        base = self.backup_responder(verify=True)

        def respond(argv, kw):
            if "push" in argv:
                order.append("push")
            return base(argv, kw)
        outcome = RepoPrPlaybook(script_run=scripts).apply(backup_plan(), make_ctx(FakeRun(respond)))
        self.assertEqual(outcome.status, "pending", outcome.detail)
        self.assertFalse(outcome.state["has_ci"])
        self.assertEqual([argv for argv, _ in scripts.calls], [["bash", "verify.sh"]])
        self.assertEqual(order, ["checks", "push"])

    def test_untagged_fix_is_applied_with_go_get_of_the_pseudo_version(self):
        plan = backup_plan()
        plan.state["params"] = {"modules": [[CRYPTO, PSEUDO]]}
        run = FakeRun(self.backup_responder())
        outcome = RepoPrPlaybook(script_run=FakeRun()).apply(plan, make_ctx(run))
        self.assertEqual(outcome.status, "pending", outcome.detail)
        self.assertEqual([argv for argv, _ in run.find("go", "get")], [["go", "get", f"{CRYPTO}@v{PSEUDO}"]])

    def test_go_modules_are_raised_one_at_a_time_and_never_downgraded(self):
        # homelab-backup 2026-12-11 (action #109): one `go get` of x/crypto@v0.59.0 and
        # x/net@v0.64.0 failed because x/net v0.64.0 requires x/crypto v0.60.0.
        text, net_mod = "golang.org/x/text", "golang.org/x/net"
        plan = backup_plan()
        plan.state["params"] = {"modules": [[CRYPTO, "0.59.0"], [net_mod, "0.64.0"], [text, "0.30.0"]]}
        base = self.backup_responder()

        def respond(argv, kw):
            if argv == ["go", "get", f"{net_mod}@v0.64.0"]:
                # MVS raises x/crypto and x/text past their own fixes
                (self.worktree / "go.mod").write_text(BACKUP_GO_MOD.replace(
                    f"{CRYPTO} v0.57.0", f"{CRYPTO} v0.60.0\n\t{net_mod} v0.64.0\n\t{text} v0.31.0"))
                return None
            if argv == ["go", "get", f"{CRYPTO}@v0.59.0"]:
                (self.worktree / "go.mod").write_text(BACKUP_GO_MOD.replace(f"{CRYPTO} v0.57.0", f"{CRYPTO} v0.59.0"))
                return None
            return base(argv, kw)
        run = FakeRun(respond)
        outcome = RepoPrPlaybook(script_run=FakeRun()).apply(plan, make_ctx(run))
        self.assertEqual(outcome.status, "pending", outcome.detail)
        self.assertEqual([argv for argv, _ in run.find("go", "get")],
                         [["go", "get", f"{CRYPTO}@v0.59.0"], ["go", "get", f"{net_mod}@v0.64.0"]])
        self.assertEqual(len(run.find("go", "mod", "tidy")), 1)


def backup_plan():
    net_mod = "golang.org/x/net"
    return Plan(playbook="repo-pr", component_id="homelab-backup", finding_keys=["homelab-backup|GO-2026-5001"],
                target=f"homelab-backup: go.mod {net_mod} v0.60.0 -> v0.62.0", lock_keys=["homelab-backup"],
                steps=["edit"], undo="",
                state={"edit": "go-module", "path": "go.mod", "params": {"modules": [[net_mod, "0.62.0"]]},
                       "repo": "homelab-backup", "github": "carter2099/homelab-backup", "cves": [],
                       "group": "GO-2026-5001", "lead": "GO-2026-5001", "packages": [net_mod]})


MIXED_GO_MOD = f"""module github.com/carter2099/homelab-backup

go 1.27.0

require (
\t{CRYPTO} v0.57.0
\tgolang.org/x/net v0.60.0
)
"""


class SubsetAndDeployOnlyPlanTests(TempHomeTestCase):
    def test_mixed_go_module_group_plans_the_fixable_subset(self):
        def responder(argv, kw):
            return (0, MIXED_GO_MOD) if "show" in argv else None
        fetched = []
        group = [finding("homelab-backup", "Go", "golang.org/x/text", "0.20.0", ["0.21.0"],
                         group="GO-2026-5000", urgency="urgent"),
                 finding("homelab-backup", "Go", "golang.org/x/net", "0.60.0", ["0.62.0"], group="GO-2026-5001")]
        ctx = make_ctx(FakeRun(responder), proxy_fetch("v0.57.0\nv0.58.0\n", fetched))
        playbook = RepoPrPlaybook()
        result = playbook.plan(group, SPECS["homelab-backup"], ctx)
        self.assertIsInstance(result, Plan)
        self.assertEqual(result.finding_keys, ["homelab-backup|GO-2026-5001"])
        self.assertEqual(result.state["params"], {"modules": [["golang.org/x/net", "0.62.0"]]})
        self.assertEqual(result.fixed_version, "0.62.0")
        self.assertEqual(result.release_published, "2026-10-20T10:00:00+00:00")
        self.assertIn("https://proxy.golang.org/golang.org/x/net/@v/v0.62.0.info", fetched)
        [note] = result.state["not_addressed"]
        self.assertEqual(note, "golang.org/x/text is not required in homelab-backup/go.mod")
        body = playbook._pr_body(result, ctx, SPECS["homelab-backup"])
        self.assertIn("Not addressed by this PR", body)
        self.assertIn("golang.org/x/text", body)

    def test_go_module_without_a_proxy_release_date_is_a_transient_refusal(self):
        def responder(argv, kw):
            return (0, MIXED_GO_MOD) if "show" in argv else None

        def fetch(url, **kw):
            raise net.FetchError(url, 502, "bad gateway")
        result = RepoPrPlaybook().plan(
            [finding("homelab-backup", "Go", "golang.org/x/net", "0.60.0", ["0.62.0"], group="GO-2026-5001")],
            SPECS["homelab-backup"], make_ctx(FakeRun(responder), fetch))
        self.assertIsInstance(result, Refusal)
        self.assertFalse(result.alert)

    def test_mixed_pip_group_plans_the_pinned_subset(self):
        def responder(argv, kw):
            return (0, PROMPT_GUARD_REQUIREMENTS) if "show" in argv else None
        group = [finding("prompt-guard", "PyPI", "pip", "24.0", ["25.3"], group="CVE-2026-6000", urgency="urgent"),
                 finding("prompt-guard", "PyPI", "transformers", "5.14.1", ["5.14.2"], group="CVE-2026-6001")]
        result = RepoPrPlaybook().plan(group, SPECS["prompt-guard"], make_ctx(FakeRun(responder)))
        self.assertIsInstance(result, Plan)
        self.assertEqual(result.finding_keys, ["prompt-guard|CVE-2026-6001"])
        self.assertEqual(result.state["params"], {"pins": [["transformers", "5.14.2"]]})
        self.assertIsNone(result.release_published)
        self.assertEqual(result.state["not_addressed"],
                         ["pip is not pinned with == in prompt-guard/requirements.txt"])

    def test_main_already_fixed_plans_a_deploy_only_action(self):
        def responder(argv, kw):
            if "show" in argv:
                return 0, BACKUP_GO_MOD
            if "rev-parse" in argv:
                return 0, "mainsha1\n"
            if "ls-tree" in argv:
                return 0, ""
            return None
        result = RepoPrPlaybook().plan(
            [finding("homelab-backup", "Go", CRYPTO, "0.56.0", ["0.57.0"], group="GO-2026-5002")],
            SPECS["homelab-backup"], make_ctx(FakeRun(responder)))
        self.assertIsInstance(result, Plan)
        self.assertTrue(result.state["deploy_only"])
        self.assertFalse(result.state["has_ci"])
        self.assertEqual(result.finding_keys, ["homelab-backup|GO-2026-5002"])
        self.assertTrue(result.target.startswith("homelab-backup: redeploy origin/main mainsha"))
        self.assertIsNone(result.release_published)
        run = FakeRun()
        outcome = RepoPrPlaybook().apply(result, make_ctx(run))
        self.assertEqual(outcome.status, "pending")
        self.assertEqual(outcome.state["stage"], "deploy")
        self.assertEqual(outcome.state["merge_sha"], "mainsha1")
        self.assertFalse(outcome.state["has_ci"])
        self.assertFalse(outcome.state["production_touched"])
        self.assertEqual(run.calls, [])


DISTROLESS = "gcr.io/distroless/static-debian13:nonroot"
PINNED_BEATZ_DOCKERFILE = BEATZ_DOCKERFILE.replace("FROM gcr.io/distroless/static-debian12:nonroot",
                                                   f"FROM {DISTROLESS}@{OLD_DIGEST}")
FIXED_TZDATA, OLD_TZDATA = "2026f-0+deb13u1", "2026b-0+deb12u1"


class BaseDigestTests(TempHomeTestCase):
    """beatz: distroless runtime, OS findings fixed by moving the pinned base digest."""

    def plan(self, tzdata_by_digest, latest=NEW_DIGEST):
        created = {}

        def responder(argv, kw):
            if "show" in argv:
                return 0, PINNED_BEATZ_DOCKERFILE
            if "rev-parse" in argv:
                return 0, "mainsha1\n"
            if "ls-tree" in argv:
                return 0, ".github/workflows/ci.yml\n"
            if argv[:3] == ["docker", "image", "inspect"]:
                return 0, "sha256:local\n"
            if argv[:2] == ["docker", "create"]:
                cid = f"cid{len(created)}"
                created[cid] = argv[2].rsplit("@", 1)[1]
                return 0, cid + "\n"
            if argv[:2] == ["docker", "cp"]:
                dest = Path(argv[-1])
                dest.mkdir()
                version = tzdata_by_digest[created[argv[3].split(":", 1)[0]]]
                (dest / "tzdata").write_text(f"Package: tzdata\nVersion: {version}\n")
                (dest / "tzdata.md5sums").write_text("x  /usr/share/zoneinfo/UTC\n")
                return 0, ""
            if "imagetools" in argv:
                return 0, json.dumps(latest) + "\n"
            return None

        def querybatch(packages, *, fetch):
            return {p: [("OSV-DLA-4867-1", None)] for p in packages if p.version == OLD_TZDATA}

        self.run = FakeRun(responder)
        group = [finding("beatz", "Debian:12", "tzdata", OLD_TZDATA, ["2026f-0+deb12u1"], group="DLA-4867-1")]
        return RepoPrPlaybook(querybatch=querybatch).plan(group, SPECS["beatz"], make_ctx(self.run))

    def test_runtime_base_reads_only_the_final_stage(self):
        base = runtime_base(PINNED_BEATZ_DOCKERFILE)
        self.assertEqual((base["image"], base["tag"], base["digest"]),
                         ("gcr.io/distroless/static-debian13", "nonroot", OLD_DIGEST))
        self.assertIsNone(runtime_base(BLOG_DOCKERFILE))              # final stage is `FROM base`
        self.assertEqual(runtime_base(BEATZ_DOCKERFILE)["digest"], "")

    def test_bump_rewrites_only_the_final_stage_digest(self):
        out = bump_base_digest(PINNED_BEATZ_DOCKERFILE, NEW_DIGEST)
        self.assertEqual(out, PINNED_BEATZ_DOCKERFILE.replace(OLD_DIGEST, NEW_DIGEST))
        self.assertIsNone(bump_base_digest(PINNED_BEATZ_DOCKERFILE, OLD_DIGEST))
        self.assertIsNone(bump_base_digest(BEATZ_DOCKERFILE, NEW_DIGEST))     # unpinned: never adds a pin
        self.assertIsNone(bump_base_digest(PINNED_BEATZ_DOCKERFILE, "sha256:short"))

    def test_newer_digest_that_clears_the_findings_plans_a_pr(self):
        result = self.plan({OLD_DIGEST: OLD_TZDATA, NEW_DIGEST: FIXED_TZDATA})
        self.assertIsInstance(result, Plan)
        self.assertEqual(result.state["edit"], "base-digest")
        self.assertEqual(result.state["params"], {"digest": NEW_DIGEST})
        self.assertEqual(result.finding_keys, ["beatz|DLA-4867-1"])
        self.assertIsNone(result.release_published)
        self.assertEqual(len(self.run.find("docker", "rm")), 2)       # both checked images cleaned up

    def test_pinned_digest_that_already_clears_is_deploy_only(self):
        result = self.plan({OLD_DIGEST: FIXED_TZDATA})
        self.assertIsInstance(result, Plan)
        self.assertTrue(result.state["deploy_only"])
        self.assertTrue(result.target.startswith("beatz: redeploy origin/main mainsha"))
        self.assertFalse(self.run.find("imagetools"))

    def test_no_newer_digest_is_an_alert_refusal(self):
        result = self.plan({OLD_DIGEST: OLD_TZDATA}, latest=OLD_DIGEST)
        self.assertIsInstance(result, Refusal)
        self.assertTrue(result.alert)
        self.assertIn(f"no newer {DISTROLESS} than the pinned digest", result.reason)
        self.assertIn(f"tzdata {OLD_TZDATA}", result.reason)


THRUST = "/usr/local/bundle/ruby/3.4.0/gems/thruster-0.1.27-x86_64-linux/exe/x86_64-linux/thrust"


class GemGoModuleTests(TempHomeTestCase):
    """blog: Go modules inside thrust move with the thruster gem."""

    def plan(self, compress_required):
        lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n    thruster (0.1.28)\n    thruster (0.1.28-x86_64-linux)\n"
        go_mod = f"module github.com/basecamp/thruster\n\nrequire (\n\tgithub.com/klauspost/compress v{compress_required}\n)\n"

        def responder(argv, kw):
            if "show" in argv:
                return (0, lock) if argv[-1] == "origin/main:Gemfile.lock" else (0, BLOG_DOCKERFILE)
            if "rev-parse" in argv:
                return 0, "mainsha1\n"
            if "ls-tree" in argv:
                return 0, ".github/workflows/ci.yml\n"
            return None
        self.fetched = []

        def fetch(url, **kw):
            self.fetched.append(url)
            return net.Response(status=200, headers={}, body=go_mod.encode(), url=url)
        compress = Finding(
            key="blog|CVE-2026-116591", component_id="blog", group="CVE-2026-116591",
            package=Package("Go", "github.com/klauspost/compress", "1.20.0", location=f"blog-web-1:{THRUST}"),
            advisory_ids=["GO-2026-6865"], cves=["CVE-2026-116591"], fixed_versions=["1.20.2"], fix_available=True)
        return RepoPrPlaybook().plan([compress], SPECS["blog"], make_ctx(FakeRun(responder), fetch))

    def test_gem_version_on_main_that_requires_the_fix_is_deploy_only(self):
        result = self.plan("1.20.4")
        self.assertIsInstance(result, Plan)
        self.assertTrue(result.state["deploy_only"])
        self.assertEqual(result.target, "blog: redeploy origin/main mainsha (Gemfile.lock resolves thruster 0.1.28, "
                                        "whose go.mod requires github.com/klauspost/compress v1.20.4)")
        self.assertEqual(self.fetched, ["https://proxy.golang.org/github.com/basecamp/thruster/@v/v0.1.28.mod"])

    def test_gem_version_still_requiring_the_affected_module_needs_a_gem_bump(self):
        result = self.plan("1.20.0")
        self.assertIsInstance(result, Refusal)
        self.assertTrue(result.alert)
        self.assertIn("comes from the thruster gem's go.mod (needs a thruster gem bump)", result.reason)
        self.assertIn("origin/main resolves thruster 0.1.28, whose go.mod requires "
                      "github.com/klauspost/compress v1.20.0 (fixed in 1.20.2)", result.reason)


class CommitCiVerdictTests(unittest.TestCase):
    def verdict(self, runs, statuses=()):
        return playbooks_repo.commit_ci_verdict({"total_count": len(runs), "check_runs": list(runs)},
                                                {"statuses": list(statuses)})[0]

    def test_steward_ci_green_semantics(self):
        self.assertTrue(self.verdict(GREEN_RUNS))
        self.assertIsNone(self.verdict([]))
        self.assertIsNone(self.verdict([{"name": "verify", "status": "queued", "conclusion": None}]))
        self.assertIsNone(self.verdict([{"name": "verify", "status": "completed", "conclusion": "cancelled"}]))
        self.assertFalse(self.verdict([{"name": "verify", "status": "completed", "conclusion": "failure"}]))
        self.assertFalse(self.verdict(GREEN_RUNS, [{"context": "lint", "state": "error"}]))


GREEN_RUNS = [{"name": "verify", "status": "completed", "conclusion": "success"}]


def pr_json(*, state="OPEN", labels=(), rollup=None, mergeable="MERGEABLE", head="headsha1", merge_oid=None):
    return json.dumps({
        "state": state, "mergeable": mergeable, "mergeStateStatus": "CLEAN", "headRefOid": head,
        "labels": [{"name": name} for name in labels],
        "statusCheckRollup": rollup if rollup is not None else [
            {"__typename": "CheckRun", "name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "mergeCommit": {"oid": merge_oid} if merge_oid else None,
    })


def action(component="blog", **state):
    base = {"stage": "ci", "repo": component, "github": f"carter2099/{component}", "branch": "secwatch/x",
            "pr": 42, "url": "https://github.com/carter2099/x/pull/42", "edit": "base-refresh",
            "head": "headsha1", "has_ci": True, "created_at": model.iso(NOW - timedelta(hours=1)),
            "production_touched": False}
    base.update(state)
    return {"id": 7, "component_id": component, "state": base}


class AdvanceTests(TempHomeTestCase):
    def setUp(self):
        super().setUp()
        self.deploys = []

        def app_deploy(service, spec, dry_run=False, *, sleep):
            self.deploys.append((service, spec, dry_run))
            return self.deploy_row
        self.deploy_row = {"status": "ok", "reason": "CI-green origin/main", "revert": "git revert it"}
        self.registry = {"blog": {"repo": "~/dev/blog", "github": "carter2099/blog"}}
        self.script_out = lambda argv, kw: (0, "deployed\n")
        self.scripts = FakeRun(lambda argv, kw: self.script_out(argv, kw))
        # Health goes through the shared health.check_health with a fake probe and clock:
        # no test may reach a live loopback service.
        self.probe = lambda url, host: 200
        self.probed = []
        self.clock = [0.0]

        def probe(url, host):
            self.probed.append((url, host))
            return self.probe(url, host)

        def sleep(seconds):
            self.clock[0] += seconds
        self.playbook = RepoPrPlaybook(app_deploy=app_deploy, deploy_registry=self.registry,
                                       auto_merge_repos={"blog"}, sleep=sleep, clock=lambda: self.clock[0],
                                       health_probe=probe, script_run=self.scripts)

    def release_run(self, check_runs=None, statuses=None, inspect=None, dirty=""):
        """ctx.run for a release deploy: main checkout, HEAD deployhead1, CI payloads, docker inspect."""
        runs = GREEN_RUNS if check_runs is None else check_runs

        def respond(argv, kw):
            if "symbolic-ref" in argv:
                return 0, "main\n"
            if argv[:2] == ["git", "-C"] and "status" in argv:
                return 0, dirty
            if argv[:2] == ["git", "-C"] and "rev-parse" in argv:
                return 0, "deployhead1\n"
            if argv[:2] == ["gh", "api"] and argv[2].endswith("/check-runs?per_page=100"):
                return 0, json.dumps({"total_count": len(runs), "check_runs": runs})
            if argv[:2] == ["gh", "api"] and argv[2].endswith("/status?per_page=100"):
                return 0, json.dumps({"statuses": statuses or []})
            if argv[:2] == ["docker", "inspect"] and inspect is not None:
                return 0, inspect
            return None
        return FakeRun(respond)

    def gh(self, view, repo_view=None):
        def respond(argv, kw):
            if argv[:3] == ["gh", "pr", "view"]:
                return 0, view
            if argv[:3] == ["gh", "repo", "view"]:
                return 0, repo_view or json.dumps(
                    {"rebaseMergeAllowed": True, "squashMergeAllowed": True, "mergeCommitAllowed": True})
            return None
        return FakeRun(respond)

    def test_hold_label_refuses_with_an_alert(self):
        outcome = self.playbook.advance(action(), make_ctx(self.gh(pr_json(labels=["hold"]))))
        self.assertEqual(outcome.status, "refused")
        self.assertEqual(outcome.detail, "held by Carter: https://github.com/carter2099/x/pull/42")
        self.assertTrue(outcome.state["alert"])

    def test_closed_pr_with_hold_label_is_cancelled_and_its_branch_deleted(self):
        run = self.gh(pr_json(state="CLOSED", labels=["hold"]))
        outcome = self.playbook.advance(action(), make_ctx(run))
        self.assertEqual(outcome.status, "failed")
        self.assertIn("closed without merge", outcome.detail)
        self.assertFalse(outcome.state["production_touched"])
        self.assertTrue(run.find("gh", "api", "-X", "DELETE", "repos/carter2099/blog/git/refs/heads/secwatch/x"))
        self.assertEqual(run.find("gh", "pr", "close"), [])

    def test_failed_check_closes_the_pr_and_deletes_the_branch(self):
        rollup = [{"__typename": "CheckRun", "name": "test", "status": "COMPLETED", "conclusion": "FAILURE"}]
        run = self.gh(pr_json(rollup=rollup))
        outcome = self.playbook.advance(action(), make_ctx(run))
        self.assertEqual(outcome.status, "failed")
        self.assertFalse(outcome.state["production_touched"])
        [(close, _)] = run.find("gh", "pr", "close", "42")
        self.assertIn("--delete-branch", close)
        self.assertIn("checks failed", close[close.index("--comment") + 1])
        self.assertIn("closed PR #42 and deleted its branch", outcome.detail)
        self.assertEqual(run.find("gh", "pr", "merge"), [])

    def test_changed_head_closes_the_pr_but_keeps_the_branch(self):
        run = self.gh(pr_json(head="otherhead"))
        outcome = self.playbook.advance(action(), make_ctx(run))
        self.assertEqual(outcome.status, "failed")
        [(close, _)] = run.find("gh", "pr", "close", "42")
        self.assertNotIn("--delete-branch", close)

    def test_pending_checks_wait_then_give_up_after_a_day(self):
        rollup = [{"__typename": "CheckRun", "name": "test", "status": "IN_PROGRESS", "conclusion": ""}]
        run = self.gh(pr_json(rollup=rollup))
        self.assertEqual(self.playbook.advance(action(), make_ctx(run)).status, "pending")
        late = action(created_at=model.iso(NOW - timedelta(hours=25)))
        self.assertEqual(self.playbook.advance(late, make_ctx(run)).status, "failed")
        self.assertEqual(run.find("gh", "pr", "merge"), [])
        self.assertTrue(run.find("gh", "pr", "close", "42", "--delete-branch"))

    def test_green_pr_merges_with_the_allowed_method(self):
        run = self.gh(pr_json(), json.dumps(
            {"rebaseMergeAllowed": False, "squashMergeAllowed": True, "mergeCommitAllowed": True}))
        outcome = self.playbook.advance(action(), make_ctx(run))
        self.assertEqual(outcome.status, "pending")
        self.assertEqual(outcome.state["stage"], "merging")
        merge = run.find("gh", "pr", "merge")[0][0]
        self.assertIn("--squash", merge)
        self.assertIn("--auto", merge)
        self.assertNotIn("--admin", merge)
        self.assertIn("--delete-branch", merge)
        self.assertEqual(merge[merge.index("--match-head-commit") + 1], "headsha1")

    def test_merge_without_auto_outside_the_candidates(self):
        run = self.gh(pr_json())
        outcome = self.playbook.advance(action("beatz"), make_ctx(run))
        self.assertEqual(outcome.state["stage"], "merging")
        merge = run.find("gh", "pr", "merge")[0][0]
        self.assertIn("--rebase", merge)
        self.assertNotIn("--auto", merge)

    def test_merged_pr_moves_to_deploy(self):
        run = self.gh(pr_json(state="MERGED", merge_oid="mergesha1"))
        outcome = self.playbook.advance(action(stage="merging", merge_requested_at=model.iso(NOW)), make_ctx(run))
        self.assertEqual(outcome.status, "pending")
        self.assertEqual(outcome.state["stage"], "deploy")
        self.assertEqual(outcome.state["merge_sha"], "mergesha1")
        self.assertIn("revert --no-edit mergesha1", outcome.undo)

    def test_deploy_runs_steward_app_deploy_under_the_lock(self):
        locks = []
        store = FakeStore()
        outcome = self.playbook.advance(
            action(stage="deploy", merge_sha="mergesha1", merged_at=model.iso(NOW)),
            make_ctx(FakeRun(), None, locks, store))
        self.assertEqual(outcome.status, "done", outcome.detail)
        self.assertTrue(outcome.verify)
        self.assertTrue(outcome.state["production_touched"])
        self.assertEqual(locks, ["app-blog"])
        self.assertEqual(self.deploys, [("blog", self.registry["blog"], False)])
        self.assertEqual(outcome.undo, "git revert it")
        [(action_id, journal)] = store.updates
        self.assertEqual(action_id, 7)
        self.assertEqual(journal["state"]["stage"], "deploying")
        self.assertTrue(journal["state"]["production_touched"])

    def test_deploy_health_sends_the_components_health_host(self):
        # herdr-web-client routes by Host and answers 404 to bare 127.0.0.1: action #65 (2026-11-24)
        # failed its health check after a good deploy and opened the breaker for two days.
        self.registry["herdr-web-client"] = {"repo": "~/dev/herdr-web-client"}
        self.probe = lambda url, host: 200 if host == "remote.carter2099.com" else 404
        outcome = self.playbook.advance(
            action("herdr-web-client", stage="deploy", merge_sha="mergesha1", merged_at=model.iso(NOW)),
            make_ctx(FakeRun()))
        self.assertEqual(outcome.status, "done", outcome.detail)
        self.assertIn("health OK", outcome.detail)
        self.assertEqual(self.probed, [("http://127.0.0.1:30145/", "remote.carter2099.com")])

    def test_deploy_health_failure_gives_up_after_its_budget(self):
        self.probe = lambda url, host: 502
        outcome = self.playbook.advance(
            action(stage="deploy", merge_sha="mergesha1", merged_at=model.iso(NOW)), make_ctx(FakeRun()))
        self.assertEqual(outcome.status, "failed")
        self.assertIn("health failed: http://127.0.0.1:33099/up answered 502 within 30s", outcome.detail)
        self.assertGreaterEqual(self.clock[0], 30)

    def test_deploy_skipped_until_ci_is_green_stays_pending(self):
        self.deploy_row = {"status": "skipped", "reason": "origin/main abc1234 is not CI-green: pending"}
        outcome = self.playbook.advance(
            action(stage="deploy", merge_sha="mergesha1", merged_at=model.iso(NOW)), make_ctx(FakeRun()))
        self.assertEqual(outcome.status, "pending")
        self.assertEqual(outcome.state["stage"], "deploy")
        self.assertFalse(outcome.state["production_touched"])

    def test_rolled_back_app_deploy_is_reported(self):
        self.deploy_row = {"status": "rolled_back", "error": "deploy exited 1; production verified back"}
        outcome = self.playbook.advance(
            action(stage="deploy", merge_sha="mergesha1", merged_at=model.iso(NOW)), make_ctx(FakeRun()))
        self.assertEqual(outcome.status, "rolled_back")
        self.assertTrue(outcome.state["production_touched"])

    def test_release_deploy_pulls_waits_for_green_ci_and_runs_the_script(self):
        run = self.release_run()
        locks = []
        outcome = self.playbook.advance(
            action("beatz", stage="deploy", merge_sha="mergesha1", merged_at=model.iso(NOW)),
            make_ctx(run, None, locks))
        self.assertEqual(outcome.status, "done", outcome.detail)
        self.assertTrue(outcome.state["production_touched"])
        self.assertEqual(locks, ["app-beatz"])
        self.assertTrue(run.find("pull", "--ff-only", "origin", "main"))
        self.assertTrue(run.find("gh", "api", "repos/carter2099/beatz/commits/deployhead1/check-runs?per_page=100"))
        self.assertEqual(run.find("bash"), [])
        [(argv, kw)] = self.scripts.calls
        self.assertEqual(argv, ["bash", "release.sh"])
        self.assertEqual(kw["cwd"], str(self.home / "dev" / "beatz"))
        self.assertEqual(kw["timeout"], 1800)
        self.assertTrue(kw["env"]["PATH"].startswith(str(self.home / ".local/go/bin") + ":"))

    def test_release_deploy_waits_while_merge_commit_ci_is_pending(self):
        pending = [{"name": "verify", "status": "in_progress", "conclusion": None}]
        store = FakeStore()
        outcome = self.playbook.advance(
            action("homelab-dashboard", stage="deploy", merge_sha="mergesha1", merged_at=model.iso(NOW)),
            make_ctx(self.release_run(pending), store=store))
        self.assertEqual(outcome.status, "pending")
        self.assertIn("waiting for CI on deployh before bash release.sh", outcome.detail)
        self.assertFalse(outcome.state["production_touched"])
        self.assertEqual(self.scripts.calls, [])
        self.assertEqual(store.updates, [])

    def test_release_deploy_waits_on_red_main_ci_and_gives_up_untouched_after_a_day(self):
        red = [{"name": "verify", "status": "completed", "conclusion": "failure"}]
        outcome = self.playbook.advance(
            action("homelab-dashboard", stage="deploy", merge_sha="mergesha1",
                   merged_at=model.iso(NOW - timedelta(hours=25))),
            make_ctx(self.release_run(red)))
        self.assertEqual(outcome.status, "failed")
        self.assertIn("is red", outcome.detail)
        self.assertFalse(outcome.state["production_touched"])
        self.assertEqual(self.scripts.calls, [])

    def test_deploying_stage_is_journaled_before_the_script_runs(self):
        store = FakeStore()
        seen = []

        def script(argv, kw):
            seen.append([dict(update[1]) for update in store.updates])
            return 0, "deployed\n"
        self.script_out = script
        outcome = self.playbook.advance(
            action("beatz", stage="deploy", merge_sha="mergesha1", merged_at=model.iso(NOW)),
            make_ctx(self.release_run(), store=store))
        self.assertEqual(outcome.status, "done", outcome.detail)
        [[journal]] = seen
        self.assertEqual(journal["status"], "pending")
        self.assertEqual(journal["state"]["stage"], "deploying")
        self.assertTrue(journal["state"]["production_touched"])
        self.assertIn("bash release.sh", journal["detail"])

    def test_deploying_stage_without_an_outcome_is_not_rerun(self):
        outcome = self.playbook.advance(
            action("beatz", stage="deploying", deploying_at=model.iso(NOW), production_touched=True),
            make_ctx(FakeRun()))
        self.assertEqual(outcome.status, "refused")
        self.assertEqual(self.scripts.calls, [])

    def test_prompt_guard_deploy_runs_the_promoting_script(self):
        self.assertEqual(SPECS["prompt-guard"].get("deploy"), "release:deploy.sh")
        run = self.release_run()
        outcome = self.playbook.advance(
            action("prompt-guard", stage="deploy", merge_sha="mergesha1", has_ci=False, edit="pip-pin",
                   merged_at=model.iso(NOW)),
            make_ctx(run))
        self.assertEqual(outcome.status, "done", outcome.detail)
        [(argv, kw)] = self.scripts.calls
        self.assertEqual(argv, ["bash", "deploy.sh"])
        self.assertEqual(kw["cwd"], str(self.home / "dev" / "prompt-guard"))
        self.assertEqual(run.find("gh", "api"), [])

    def test_homelab_backup_deploy_waits_out_its_nightly_run_window(self):
        store = FakeStore()
        ctx = make_ctx(self.release_run(), store=store)
        ctx.now = datetime(2026, 11, 3, 2, 40, tzinfo=timezone.utc)
        outcome = self.playbook.advance(
            action("homelab-backup", stage="deploy", merge_sha="mergesha1", has_ci=False, edit="go-module",
                   merged_at=model.iso(ctx.now - timedelta(hours=30))), ctx)
        self.assertEqual(outcome.status, "pending")
        self.assertIn("not running bash release.sh", outcome.detail)
        self.assertIn("03:00 UTC", outcome.detail)
        self.assertFalse(outcome.state["production_touched"])
        self.assertEqual(outcome.state["stage"], "deploy")
        self.assertEqual(self.scripts.calls, [])
        self.assertEqual(store.updates, [])

    def test_release_script_dying_in_its_preconditions_is_untouched(self):
        inspect = json.dumps({"image_id": "sha256:" + "cd" * 32, "image": "carter-monitor:x",
                              "running": True, "status": "running"}) + "\n"
        self.script_out = lambda argv, kw: (1, "error: another release is in progress\n")
        outcome = self.playbook.advance(
            action("homelab-dashboard", stage="deploy", merge_sha="mergesha1", merged_at=model.iso(NOW)),
            make_ctx(self.release_run(inspect=inspect)))
        self.assertEqual(outcome.status, "failed")
        self.assertFalse(outcome.state["production_touched"])
        self.assertIn("before changing production", outcome.detail)

        self.script_out = lambda argv, kw: (1, "==> promoting deployhead1\n[release] rolled back to releases/a\n")
        outcome = self.playbook.advance(
            action("homelab-dashboard", stage="deploy", merge_sha="mergesha1", merged_at=model.iso(NOW)),
            make_ctx(self.release_run(inspect=inspect)))
        self.assertEqual(outcome.status, "rolled_back")
        self.assertTrue(outcome.state["production_touched"])

    def test_release_deploy_waits_for_a_dirty_checkout(self):
        outcome = self.playbook.advance(
            action("beatz", stage="deploy", merge_sha="mergesha1", merged_at=model.iso(NOW)),
            make_ctx(self.release_run(dirty=" M notes.txt\n")))
        self.assertEqual(outcome.status, "pending")
        self.assertFalse(outcome.state["production_touched"])
        self.assertEqual(self.scripts.calls, [])


class RegistryTests(unittest.TestCase):
    def test_exports_the_multi_tick_repo_pr_playbook(self):
        playbook = playbooks_repo.PLAYBOOKS["repo-pr"]
        self.assertEqual(playbook.id, "repo-pr")
        self.assertTrue(playbook.multi_tick)


if __name__ == "__main__":
    unittest.main()
