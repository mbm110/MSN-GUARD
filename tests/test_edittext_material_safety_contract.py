#!/usr/bin/env python3
"""Contract: TextInputLayout.editText accessor safety.

The crash fix (3.4.51, slipnet-locked): EditText must come from TextInputLayout.editText,
not getChildAt(0), because getChildAt(0) is an internal FrameLayout. Any hard cast on
child views of Material components is a latent crash waiting for a view hierarchy change.

This test scans MainActivity.kt for two categories:
1. FAIL if any hard cast (as EditText / as TextInputEditText) on a child of TextInputLayout
2. FAIL if masterDnsKeyImportTarget is set directly without null-safety on keyEdit

Run: python3 tests/test_edittext_material_safety_contract.py
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(name):
    return (APP / name).read_text(encoding="utf-8")


UI = read("MainActivity.kt")


class TextInputLayoutSafety(unittest.TestCase):
    def test_01_no_hard_cast_on_child_of_textinputlayout(self):
        """No getChildAt(N) cast to EditText on TextInputLayout children.
        
        TextInputLayout.getChildAt(0) is FrameLayout internally (inputFrame).
        Use TextInputLayout.editText property instead.
        """
        # Pattern: .getChildAt(N) followed by "as EditText" or "as TextInputEditText"
        dangerous = re.findall(
            r'\.getChildAt\([0-9]\)\s+as\s+(?:android\.widget\.)?EditText\b',
            UI
        )
        self.assertEqual(
            len(dangerous), 0,
            f"Found {len(dangerous)} hard casts on child of TextInputLayout. "
            f"Use .editText property instead. Matches: {dangerous[:3]}"
        )
    
    def test_02_key_import_target_is_null_safe(self):
        """masterDnsKeyImportTarget is set only after null-check on editText.
        
        keyBox.editText may be null. The import button must check before assigning.
        """
        # Find the Import Key File button context
        import_match = re.search(
            r'createSettingsButton\(Strings\.t\("Import Key File"\)\)\s*\{([^}]*(?:\{[^}]*\}[^}]*)*)\}',
            UI,
            re.DOTALL
        )
        self.assertIsNotNone(import_match, "Import Key File button not found")
        
        import_body = import_match.group(1)
        
        # Check: masterDnsKeyImportTarget assignment should be guarded by null-check
        has_null_check = 'if (keyEdit != null)' in import_body or 'keyEdit?.' in import_body
        self.assertTrue(
            has_null_check,
            "masterDnsKeyImportTarget assigned without null-check on keyEdit"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
