"""The engine loads: no hard reference to a symbol this BoringSSL lacks.

3.5.11 died before its first frame with

    UnsatisfiedLinkError: dlopen failed: cannot locate symbol
    "SSL_CTX_set_grease_sigalgs_enabled" referenced by ".../libaether.so"

The engine's `tls.rs` declares the BoringSSL calls the `boring` crate does not
wrap. All of them but one resolve against the BoringSSL that crate links into the
library; `SSL_CTX_set_grease_sigalgs_enabled` was added to BoringSSL after that
revision, so the linker left it undefined in the cdylib, and the library is
linked `-z now`, which makes the loader resolve it eagerly and refuse to load the
library at all.

What this pins:
  * the name is never a plain extern in the engine any more;
  * it is looked up at run time, once, inside this very library;
  * the lookup cannot bind a foreign copy (RTLD_NOLOAD, not RTLD_DEFAULT);
  * the lookup name matches the library's own SONAME;
  * the call site is guarded, and the ordinary GREASE toggle still happens;
  * the build is 3.5.13 / 614.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TLS = (ROOT / "core/aether/src/tls.rs").read_text()
BUILD_SH = (ROOT / "core/build-android.sh").read_text()
GRADLE = (ROOT / "app/build.gradle.kts").read_text()

SYMBOL = "SSL_CTX_set_grease_sigalgs_enabled"


class NoHardReference(unittest.TestCase):
    def test_the_symbol_is_not_declared_as_an_extern(self):
        # A declaration like this is what the linker turned into an undefined
        # name in the cdylib.
        self.assertIsNone(
            re.search(r"fn\s+%s\s*\(\s*ctx:\s*\*mut\s+c_void" % SYMBOL, TLS),
            "the engine must not declare this BoringSSL call as a plain extern",
        )

    def test_it_is_not_called_bare(self):
        # Every mention has to be a string the run-time lookup asks for.
        code = [line for line in TLS.splitlines() if SYMBOL in line]
        self.assertTrue(code)
        for line in code:
            self.assertIn('b"%s' % SYMBOL, line, line)


class RuntimeLookup(unittest.TestCase):
    def test_the_lookup_exists_and_is_cached(self):
        self.assertIn("fn grease_sigalgs_toggle()", TLS)
        block = TLS[TLS.index("fn grease_sigalgs_toggle()"):]
        block = block[: block.index("\n}")]
        self.assertIn("OnceLock", block)
        self.assertIn("libc::dlsym", block)

    def test_one_missing_symbol_can_never_fail_the_load(self):
        # Jump-slot resolution only breaks a load when the name is undefined in
        # the object; a pointer obtained with dlsym is data, so a build whose
        # BoringSSL lacks the name still loads.
        block = TLS[TLS.index("fn grease_sigalgs_toggle()"):]
        block = block[: block.index("\n}")]
        self.assertIn("libc::dlopen", block)
        self.assertIn("libc::RTLD_NOLOAD", block)
        self.assertNotIn("libc::RTLD_DEFAULT", TLS)

    def test_the_lookup_is_scoped_to_this_library(self):
        # RTLD_NOLOAD returns a handle to an already-mapped object and never
        # loads one, so dlsym searches libaether.so and its dependencies only —
        # never a platform libssl that happens to export the name.
        block = TLS[TLS.index("fn grease_sigalgs_toggle()"):]
        block = block[: block.index("\n}")]
        self.assertIn('b"libaether.so\\0"', block)
        self.assertIn("-Wl,-soname,libaether.so", BUILD_SH)

    def test_a_null_lookup_is_not_an_error(self):
        block = TLS[TLS.index("fn grease_sigalgs_toggle()"):]
        block = block[: block.index("\n}")]
        self.assertIn("if symbol.is_null()", block)
        self.assertIn("return None;", block)


class CallSite(unittest.TestCase):
    def test_the_call_site_is_guarded(self):
        self.assertIn(
            "if let Some(set_grease_sigalgs) = grease_sigalgs_toggle() {", TLS
        )
        apply_ = TLS[TLS.index("pub fn apply(&self, builder: &mut SslContextBuilder"):]
        apply_ = apply_[: apply_.index("builder.set_permute_extensions")]
        self.assertIn("if let Some(set_grease_sigalgs) = grease_sigalgs_toggle()", apply_)
        # The toggle still happens; only the extra GREASE-sigalgs switch is
        # conditional.
        self.assertIn("builder.set_grease_enabled(self.grease);", apply_)

    def test_the_option_it_serves_is_still_there(self):
        self.assertIn('grease_sigalgs: on("AETHER_ENABLE_GREASE_SIGALGS")', TLS)


class Version(unittest.TestCase):
    def test_the_build_is_3_5_12(self):
        self.assertIn("versionCode = 615", GRADLE)
        self.assertIn('versionName = "3.5.13"', GRADLE)


if __name__ == "__main__":
    unittest.main()
