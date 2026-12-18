"""SHARD subscription source contracts: no retained configs, ever.

These are structural checks, not Kotlin/network/device execution. Reintroducing
conditional GET, a fallback source, a stored pool, or an automatic refresh must
fail here. Fresh nodes/counts travel together in the per-request result.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "app/src/main/java/com/msnguard/vpn"
SUB = (SRC / "ShardSubscription.kt").read_text()
MAIN = (SRC / "MainActivity.kt").read_text()
JOB = (SRC / "ShardRefreshJob.kt").read_text()


def code_only(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return "\n".join(line for line in text.splitlines()
                     if not line.lstrip().startswith("//"))


CODE = code_only(SUB)


class FreshSubscriptionContract(unittest.TestCase):
    def test_result_owns_nodes_and_parse_counts_not_a_global_pool(self):
        result = CODE.split("data class ConnectRefresh(", 1)[1].split("private fun prefs", 1)[0]
        self.assertIn("val nodes: List<ShardNode>", result)
        self.assertIn("val counts: ShardImport.Counts?", result)
        self.assertIn("get() = nodes.size", result)
        self.assertNotIn("lastCountsValue", CODE)
        self.assertNotRegex(CODE, r"(?:private\s+)?var\s+\w+\s*:\s*List<ShardNode>")

    def test_only_publisher_is_requested_and_every_non_200_is_failure(self):
        self.assertEqual(CODE.count(".openConnection()"), 1)
        self.assertIn("URL(SUBSCRIPTION_URL).openConnection()", CODE)
        self.assertNotIn("MIRROR_URL", CODE)
        self.assertIn("if (status != HttpURLConnection.HTTP_OK)", CODE)
        self.assertIn('reason = "HTTP $status: fresh subscription body required"', CODE)
        self.assertNotIn("HTTP_NOT_MODIFIED", CODE)
        self.assertNotIn("If-None-Match", CODE)
        self.assertNotIn("If-Modified-Since", CODE)
        self.assertNotIn('getHeaderField("ETag")', CODE)

    def test_request_explicitly_disables_http_cache_and_reads_complete_body(self):
        self.assertIn("connection.useCaches = false", CODE)
        self.assertIn('setRequestProperty("Cache-Control", "no-cache, no-store, max-age=0")', CODE)
        self.assertIn('setRequestProperty("Pragma", "no-cache")', CODE)
        self.assertIn('setRequestProperty("Connection", "close")', CODE)
        self.assertIn("connection.inputStream.use { it.readBytes() }", CODE)
        self.assertIn("connection.contentLengthLong", CODE)
        self.assertIn("bytes.size.toLong() != expectedLength", CODE)
        self.assertIn("ShardConfigs.parseCounted(body)", CODE)
        self.assertIn("connection?.disconnect()", CODE)

    def test_no_config_persistence_seed_or_cached_reader(self):
        for forbidden in (".writeText(", ".readText(", "assets.open(", "seedNodes(",
                          "cacheFile(", "lastFetchError", "AtomicBoolean", "MIN_INTERVAL_MS"):
            self.assertNotIn(forbidden, CODE)
        self.assertIn('File(context.filesDir, "shard-configs.txt")', CODE)
        self.assertIn("!legacy.delete()", CODE)
        self.assertIn('.remove("shard_etag")', CODE)
        self.assertNotRegex(CODE, r"\.putString\(")

    def test_failure_returns_no_nodes_and_no_old_count(self):
        fetch = CODE.split("fun refreshForConnect(context: Context): ConnectRefresh", 1)[1]
        self.assertIn("if (parsed.isEmpty())", fetch)
        self.assertIn('reason = "subscription parsed to 0 configs"', fetch)
        self.assertIn("nodes = parsed, counts = counts", fetch)
        self.assertIn("ConnectRefresh(reason =", fetch)
        self.assertNotIn("cachedCount(context)", fetch)
        self.assertNotIn("rawLineCount(context)", fetch)
        self.assertIn("subscription update failed", SUB)

    def test_compatibility_nodes_api_also_requires_fresh_fetch(self):
        self.assertRegex(CODE, r"fun nodes\(context: Context\): List<ShardNode>\s*=\s*refreshForConnect\(context\)\.nodes")

    def test_no_automatic_subscription_fetch_or_replacement_job(self):
        self.assertNotIn("fun refreshIfDue(", CODE)
        self.assertNotIn("ShardSubscription.refreshIfDue(", code_only(MAIN))
        launch = MAIN.split("ShardRefreshJob.cancel(this)", 1)[1].split("// Orbit console", 1)[0]
        self.assertIn("ShardSubscription.clearLegacyCache(this)", launch)
        self.assertNotIn("ShardSubscription.refreshForConnect", launch)
        self.assertIn("RemotePolicy.refreshIfDue(this)", launch)
        self.assertIn("SmartSplitSub.refreshIfDue(this)", launch)
        self.assertIn("scheduler.cancel(JOB_ID)", JOB)
        self.assertNotIn("setPeriodic", JOB)

    def test_manual_check_reports_this_request_failure_not_previous_metadata(self):
        hook = MAIN.split('shardPoolRow = navRow(Strings.t("Node list")', 1)[1].split("body.addView(shardPoolRow", 1)[0]
        self.assertIn("ShardSubscription.checkFresh(this@MainActivity) { result ->", hook)
        self.assertIn("if (result.ok)", hook)
        self.assertIn("result.reason", hook)
        self.assertNotIn("if (count > 0)", hook)
        self.assertIn("fun checkFresh(", CODE)


if __name__ == "__main__":
    unittest.main()
