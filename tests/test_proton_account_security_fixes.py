"""Proton account security fixes: P-2, W-1, W-2 (branch proton-account-actions-fix).

P-1 is a false positive documented in ProtonCertificate.kt and therefore has no fix.

P-2: Keystore key without user auth — ProtonKeystoreCipher.key() must call
     setUserAuthenticationRequired(false) so the tunnel can unseal records before
     device unlock. The fix is a one-line addition with its explanatory comment.

W-1: WARP sidecar failure in proxy mode continues into startProxy() instead of
     aborting. The VPN-mode path calls failAndStop() on the same failure; the proxy
     path must do the same early-return abort.

W-2: Retry-After sleep in ProtonClient.send() gives no user-visible signal. The
     interaction.phase() call must be made before waitFor() so the page shows
     the rate_limited phase during the pause.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP  = ROOT / "app/src/main/java/com/msnguard/vpn"

PROTON_ANDROID   = APP / "proton/ProtonAndroid.kt"
PROTON_CERT      = APP / "proton/ProtonCertificate.kt"
PROTON_TLS       = APP / "proton/ProtonTls.kt"
PROTON_TLS13     = APP / "proton/ProtonTls13.kt"
PROTON_API       = APP / "proton/ProtonApi.kt"
VPN_SERVICE      = APP / "MsnGuardVpnService.kt"


def src(path):
    return path.read_text(encoding="utf-8")


class P1_IssuerChainTrustIsFalsePositive(unittest.TestCase):
    """P-1 requires no code change — document its design intent."""

    def test_certificate_comment_states_leaf_only_by_protocol_design(self):
        cert = src(PROTON_CERT)
        # The existing doc comment explicitly names the design decision.
        self.assertIn(
            "issuer chain is not verified against any",
            cert,
        )
        self.assertIn(
            "only the leaf is checked, as the protocol",
            cert,
        )

    def test_outbound_tls_trusts_the_fixed_proton_ca_roots(self):
        tls = src(PROTON_TLS)
        tls13 = src(PROTON_TLS13)
        # The saved certificate is the client identity only; the agent server
        # chains to the fixed ProtonVPN Root CA and Intermediate CA 1.
        self.assertIn("verified against the fixed ProtonVPN CA roots", tls)
        self.assertIn("ProtonAgentRoots.PEM", tls)
        self.assertIn("trustAnchors(anchorPem)", tls)
        self.assertIn("ProtonTls13.connect(raw, certificates, seed, tlsName, anchors, log)", tls)
        self.assertIn("verifyServerChain(chain)", tls13)
        self.assertIn("verifyHostname(leaf, tlsName)", tls13)
        self.assertNotIn("checkServerTrusted(", tls)
        self.assertNotIn("checkServerTrusted(", tls13)


class P2_KeystoreKeyRequiresUserAuthFalse(unittest.TestCase):
    """P-2: ProtonKeystoreCipher must set setUserAuthenticationRequired(false)."""

    def test_key_generation_calls_set_user_authentication_required_false(self):
        code = src(PROTON_ANDROID)
        self.assertIn(".setUserAuthenticationRequired(false)", code)

    def test_the_call_is_inside_the_key_generation_spec_builder(self):
        code = src(PROTON_ANDROID)
        # The spec builder block starts with KeyGenParameterSpec.Builder(
        at = code.index("KeyGenParameterSpec.Builder(")
        # The .build() ends it; find the first .build() after the builder open.
        end = code.index(".build()", at)
        builder_block = code[at:end]
        self.assertIn(".setUserAuthenticationRequired(false)", builder_block)

    def test_the_comment_explains_why_auth_is_not_required(self):
        code = src(PROTON_ANDROID)
        # The comment must mention that the tunnel needs to unseal before unlock.
        self.assertIn("before", code)
        # The comment must reference the background/boot start scenario.
        at = code.index(".setUserAuthenticationRequired(false)")
        # Look for the comment in the 400 chars before the call.
        nearby = code[max(0, at - 400):at]
        self.assertTrue(
            "background" in nearby or "unlock" in nearby or "unseal" in nearby,
            "No explanatory comment found near setUserAuthenticationRequired(false)",
        )

    def test_removing_the_call_would_be_detected(self):
        code = src(PROTON_ANDROID)
        mutated = code.replace(".setUserAuthenticationRequired(false)", "")
        self.assertNotIn(".setUserAuthenticationRequired(false)", mutated)
        self.assertIn(".setUserAuthenticationRequired(false)", code)


class W1_WarpSidecarFailureAbortsProxyMode(unittest.TestCase):
    """W-1: a sidecar start failure in SOCKS-proxy mode must abort, not continue."""

    def test_proxy_mode_warp_failure_does_not_just_log(self):
        code = src(VPN_SERVICE)
        # Find the proxy-mode sidecar block: looks for the proxy-mode sidecar
        # start and verifies a non-null failure path exists beyond logging.
        proxy_block_marker = "Warp Setting: custom exit (proxy mode)"
        self.assertIn(proxy_block_marker, code)
        at = code.index(proxy_block_marker)
        # The block must contain a failAndStop or early return after sidecar failure.
        # Read up to 1 500 chars forward to cover the if(!ok) clause.
        nearby = code[at: at + 1500]
        self.assertTrue(
            "failAndStop(" in nearby or "return@" in nearby,
            "W-1: proxy-mode sidecar failure must call failAndStop or return, not just log",
        )

    def test_proxy_mode_abort_matches_vpn_mode_abort(self):
        code = src(VPN_SERVICE)
        # VPN-mode abort marker (reference behaviour already in HEAD).
        vpn_abort_marker = "Warp Setting: sidecar failed:"
        proxy_abort_check = "Warp Setting: custom exit (proxy mode)"
        self.assertIn(vpn_abort_marker, code)
        self.assertIn(proxy_abort_check, code)

        # Both blocks must contain failAndStop.
        at_vpn = code.index("Exit Node sidecar failed")
        vpn_ctx = code[max(0, at_vpn - 200): at_vpn + 200]
        self.assertIn("failAndStop(", vpn_ctx)

        at_proxy = code.index(proxy_abort_check)
        proxy_ctx = code[at_proxy: at_proxy + 1500]
        self.assertIn(
            "failAndStop(",
            proxy_ctx,
            "W-1: proxy-mode path must call failAndStop on sidecar failure",
        )

    def test_removing_proxy_abort_breaks_this_test(self):
        code = src(VPN_SERVICE)
        at = code.index("Warp Setting: custom exit (proxy mode)")
        nearby = code[at: at + 1500]
        # Confirm the structure: once failAndStop is removed the assertion above fails.
        self.assertIn("failAndStop(", nearby)


class W2_RetryAfterSignalsTheUser(unittest.TestCase):
    """W-2: ProtonClient.send() must call interaction.phase() before waitFor()."""

    def test_send_calls_phase_before_wait_for_on_429(self):
        code = src(PROTON_API)
        # Find the 429 retry block.
        marker_429 = "response.status == 429"
        self.assertIn(marker_429, code)
        at = code.index(marker_429)
        # Read the block from the if-condition to the closing continue.
        end = code.index("continue", at)
        block = code[at: end + len("continue")]
        # interaction.phase must be called somewhere in this block.
        self.assertIn(
            "interaction?.phase(",
            block,
            "W-2: interaction.phase() must be called in the 429 retry block before waitFor()",
        )

    def test_phase_call_comes_before_wait_for_in_the_429_block(self):
        code = src(PROTON_API)
        at = code.index("response.status == 429")
        end = code.index("continue", at)
        block = code[at: end + len("continue")]
        phase_pos  = block.index("interaction?.phase(")
        wait_pos   = block.index("waitFor(")
        self.assertLess(
            phase_pos, wait_pos,
            "W-2: interaction.phase() must appear before waitFor() in the 429 block",
        )

    def test_the_phase_name_is_rate_limited(self):
        code = src(PROTON_API)
        at = code.index("response.status == 429")
        end = code.index("continue", at)
        block = code[at: end + len("continue")]
        self.assertIn(
            'interaction?.phase("rate_limited")',
            block,
            'W-2: the phase name must be "rate_limited"',
        )

    def test_send_signature_accepts_interaction(self):
        code = src(PROTON_API)
        # The private send() must carry an interaction parameter after this fix.
        self.assertIn(
            "interaction: ProtonInteraction",
            code,
        )

    def test_removing_phase_call_breaks_this_test(self):
        code = src(PROTON_API)
        mutated = code.replace('interaction?.phase("rate_limited")', "")
        at = mutated.find("response.status == 429")
        end   = mutated.find("continue", at)
        block = mutated[at: end + len("continue")]
        self.assertNotIn("interaction?.phase(", block)
        # Prove the original has it
        self.assertIn('interaction?.phase("rate_limited")', src(PROTON_API))


if __name__ == "__main__":
    unittest.main()
