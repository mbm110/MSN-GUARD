"""CI: compile the production policy with the Android setting, without a network.

3.5.32: the FOREIGN fallback ("exit must not be Iran") moved into WarpParams,
so the setting is read from the rule that now owns it — and the script also
checks, without rustc, that CoreConfig really applies that rule's value and
refuses an explicit IR on FOREIGN.
"""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
params = (root / 'app/src/main/java/com/msnguard/vpn/WarpParams.kt').read_text()
config = (root / 'app/src/main/java/com/msnguard/vpn/CoreConfig.kt').read_text()

# The one rule FOREIGN keeps when the link names no exit location.
setting, = re.findall(
    r'if \(foreign\) return Rule\("([!A-Z,]+)", true, "exit must not be Iran"\)', params)
assert setting == '!IR', setting
# An explicit IR on FOREIGN is refused and turned back into the same rule.
refused, = re.findall(
    r'if \(foreign && v\.trimStart\([^)]*\)\.split\(\',\'\)\.any \{ it\.trim\(\) == "IR" \}\) \{\s*'
    r'return Rule\("([!A-Z,]+)", true, "exit must not be Iran"\)', params)
assert refused == setting, (refused, setting)
# And the env applies whatever the rule returned, never a hardcoded string.
assert 'WarpParams.exitLoc(' in config, 'env does not ask the rule'
assert 'exitRule.value?.let { out["AETHER_EXIT_LOC"] = it }' in config, 'env ignores the rule'
assert 'out["AETHER_EXIT_LOC"] = "!IR"' not in config, 'a second, hardcoded policy came back'

if shutil.which('rustc') is None:
    # Local machines without rustc still get the checks above; CI has rustc and
    # runs the compiled policy below.
    print('policy default:', setting, '- rustc not present, compiled policy skipped')
    sys.exit(0)

code = (root / 'core/aether/src/exitloc.rs').read_text()
policy = code[code.index('const DEFAULT_INTERVAL_SECS'):code.index('pub fn parse_trace')]
source = """
use std::time::Duration;
mod settings { pub use std::env::var; }
""" + policy + """
#[test]
fn reported_exit_after_handoff() {
    let policy = Policy::from_env().expect("missing exit policy");
    assert!(!policy.accepts(" ir "));
    for a in 'A'..='Z' {
        for b in 'A'..='Z' {
            let code = format!("{a}{b}");
            assert_eq!(policy.accepts(&code), code != "IR", "{code}");
        }
    }
}
"""
with tempfile.TemporaryDirectory() as folder:
    binary = Path(folder) / "policy"
    subprocess.run(["rustc", "--edition=2021", "--test", "-", "-o", binary],
                   input=source, text=True, check=True)
    subprocess.run([binary], env={"AETHER_EXIT_LOC": setting}, check=True)
