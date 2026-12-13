"""CI: compile the production policy with the Android setting, without a network."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
config = (root / 'app/src/main/java/com/msnguard/vpn/CoreConfig.kt').read_text()
setting, = re.findall(r'out\["AETHER_EXIT_LOC"\] = "([!A-Z,]+)"', config)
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
