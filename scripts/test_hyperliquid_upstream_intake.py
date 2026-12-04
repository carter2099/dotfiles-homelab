import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import json  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

import hyperliquid_upstream_intake as intake  # noqa: E402

API = intake.DOCS_BASE + "for-developers/api/"
INDEX = f"- [Info]({API}info-endpoint.md)\n- [Exchange]({API}exchange-endpoint.md)\n- [Other]({intake.DOCS_BASE}trading/fees.md)\n"


class FakeDocs:
    def __init__(self, pages):
        self.pages = dict(pages)
        self.index = INDEX

    def __call__(self, url):
        if url == intake.INDEX_URL:
            return self.index
        if url not in self.pages:
            raise OSError(f"404 {url}")
        return self.pages[url]


class DocsIntakeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.snapshot = self.tmp / "snapshot"

    def run_intake(self, fetch, name):
        manifest = self.tmp / f"{name}.json"
        docs = intake.docs_intake(self.snapshot, Path(str(manifest) + ".pages"), fetch)
        manifest.write_text(json.dumps({"docs": docs}))
        return docs, manifest

    def test_first_run_lists_every_api_page_then_diffs_against_the_accepted_snapshot(self):
        fetch = FakeDocs({f"{API}info-endpoint.md": "type: meta\n", f"{API}exchange-endpoint.md": "order\n"})
        docs, manifest = self.run_intake(fetch, "first")
        self.assertFalse(docs["baseline_present"])
        self.assertEqual(sorted(docs["added"]), [f"{API}exchange-endpoint.md", f"{API}info-endpoint.md"])
        intake.accept_docs(manifest, self.snapshot)

        fetch.pages[f"{API}info-endpoint.md"] = "type: meta\ntype: userStarState\n"
        fetch.pages[f"{API}priority-fees.md"] = "priority fee\n"
        fetch.index += f"- [Fees]({API}priority-fees.md)\n"
        docs, _ = self.run_intake(fetch, "second")
        self.assertTrue(docs["baseline_present"])
        self.assertEqual(docs["added"], [f"{API}priority-fees.md"])
        [changed] = docs["changed"]
        self.assertEqual(changed["url"], f"{API}info-endpoint.md")
        self.assertIn("+type: userStarState", Path(changed["diff_path"]).read_text())
        self.assertEqual(docs["removed"], [])

    def test_unaccepted_changes_are_reported_again(self):
        fetch = FakeDocs({f"{API}info-endpoint.md": "a\n", f"{API}exchange-endpoint.md": "b\n"})
        _, manifest = self.run_intake(fetch, "first")
        intake.accept_docs(manifest, self.snapshot)
        fetch.pages[f"{API}info-endpoint.md"] = "a2\n"
        self.run_intake(fetch, "second")           # the agent never accepted this one
        docs, _ = self.run_intake(fetch, "third")
        self.assertEqual([c["url"] for c in docs["changed"]], [f"{API}info-endpoint.md"])

    def test_fetch_failure_is_recorded_and_cannot_be_accepted(self):
        docs, manifest = self.run_intake(FakeDocs({}), "broken")
        self.assertEqual(docs["status"], "error")
        self.assertIn("404", docs["error"])
        with self.assertRaises(SystemExit):
            intake.accept_docs(manifest, self.snapshot)
        self.assertFalse((self.snapshot / "index.json").exists())


class GemAuditTests(unittest.TestCase):
    def test_advisories_are_normalized_and_failures_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Gemfile.lock").write_text("GEM\n  specs:\n    httpx (1.7.2)\n")
            result = {"gem": {"name": "httpx", "version": "1.7.2"},
                      "advisory": {"id": "CVE-2026-129784", "cve": "2026-129784", "ghsa": "jgqw-w3x2-9h6q",
                                   "criticality": "high", "patched_versions": [">= 1.9.1"], "title": "RCE"}}
            seen = []
            audit = intake.gem_audit(repo, audit=lambda text: seen.append(text) or [result])
            self.assertEqual(audit["status"], "ok")
            self.assertIn("httpx (1.7.2)", seen[0])
            self.assertEqual(audit["advisories"][0]["cve"], "CVE-2026-129784")
            self.assertEqual(audit["advisories"][0]["ghsa"], "GHSA-jgqw-w3x2-9h6q")

            def broken(text):
                raise RuntimeError("bundle-audit check exited 127")
            failed = intake.gem_audit(repo, audit=broken)
            self.assertEqual((failed["status"], failed["advisories"]), ("error", []))
            self.assertIn("exited 127", failed["error"])


if __name__ == "__main__":
    unittest.main()
