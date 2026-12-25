"""3.5.54 bug 5: the DNS page's Active/Valid cards refresh with no configs.

RED on 087e576: rebuildMasterDnsCards() builds the two pool cards and then
returns on `if (configs.isEmpty())` BEFORE refreshMasterDnsResolverCards(),
so with every config deleted the cards keep whatever numbers they last showed
(a stale session's pool) instead of painting again.

The user's rule: with no configs and no session the two cards keep their dash
(MASTERDNS_POOL_NONE), never 0 — only the cards are repainted so no stale
state stays on screen. The dash itself (refreshMasterDnsResolverCards) is not
changed by this item; these tests pin that it is left as a dash and that the
empty-configs branch now reaches it.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text(encoding="utf-8")


def block(marker):
    at = UI.index(marker)
    m = re.compile(r"\n    (private |internal |override )?fun ").search(UI, at + 10)
    return UI[at:m.start() if m else len(UI)]


class EmptyConfigsStillPaintTheCards(unittest.TestCase):

    def test_the_empty_configs_branch_refreshes_before_it_returns(self):
        rebuild = block("private fun rebuildMasterDnsCards(")
        empty = rebuild.index("if (configs.isEmpty())")
        refresh = rebuild.index("refreshMasterDnsResolverCards()", empty)
        # The refresh sits inside the branch, before the loop over configs.
        loop = rebuild.find("for (config in configs)", empty)
        self.assertTrue(loop == -1 or refresh < loop,
                        "the refresh must stay inside the empty-configs branch")
        between = rebuild[empty:refresh]
        # Comment prose is not a statement: the branch's comments may name the
        # old behaviour ("used to return before the refresh").
        code = "\n".join(line.split("//")[0] for line in between.splitlines())
        self.assertNotIn("return", code,
                         "the early return must come after the refresh, not before it")

    def test_the_dash_stays_a_dash_with_no_pool(self):
        refresh = block("private fun refreshMasterDnsResolverCards(")
        self.assertIn('active.text = pool?.active?.toString() ?: MASTERDNS_POOL_NONE', refresh)
        self.assertIn('valid.text = pool?.valid?.toString() ?: MASTERDNS_POOL_NONE', refresh)

    def test_no_zero_is_painted_when_no_session_reports_a_pool(self):
        refresh = block("private fun refreshMasterDnsResolverCards(")
        self.assertNotIn('?: "0"', refresh)
        self.assertNotIn("?: 0", refresh)
        self.assertIn("val pool = if (MasterDnsEngine.isRunning) MasterDnsStats.resolvers() else null", refresh)

    def test_the_pool_cards_are_built_before_the_empty_branch(self):
        rebuild = block("private fun rebuildMasterDnsCards(")
        self.assertLess(rebuild.index("masterDnsPoolCards()"), rebuild.index("if (configs.isEmpty())"))


if __name__ == "__main__":
    unittest.main()
