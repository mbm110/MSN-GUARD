"""Android 8 platform-pool crash: the keep-alive pool must stay empty.

Field report: on a Galaxy A7 (2017) / Android 8 the app closes about five
minutes after connecting, on WireGuard 3.3.0 and MASQUE 3.4.5 alike, and the
phone's internet works again afterwards. The bug report carries:

    FATAL EXCEPTION: OkHttp ConnectionPool
    java.lang.NullPointerException ... InetAddress.toString() on a null object
      at com.android.okhttp.internal.Util.closeQuietly(Util.java:95)
      at com.android.okhttp.ConnectionPool.cleanup(ConnectionPool.java:282)

`com.android.okhttp` is the platform's own OkHttp behind HttpURLConnection, and
its cleanup thread runs every five minutes — hence the timing. The thread dies
on a framework frame, so the only fix available to us is to stop the pool from
holding idle connections at all.

This contract pins that fix. It is a source contract on purpose: a JVM unit
test cannot start Android 8's platform pool, so what is checkable is that the
property is applied at process start and that the management requests never ask
for a reusable connection.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "app/src/main/java/com/msnguard/vpn"
MANIFEST = (ROOT / "app/src/main/AndroidManifest.xml").read_text()
BUILD = (ROOT / "app/build.gradle.kts").read_text()
APP = (SRC / "MsnGuardApp.kt").read_text()
KEEP_ALIVE = (SRC / "HttpKeepAlive.kt").read_text()
POLICY = (SRC / "RemotePolicy.kt").read_text()
SUB = (SRC / "ShardSubscription.kt").read_text()
UPDATER = (SRC / "AppUpdater.kt").read_text()

# 1. The application class is declared, or onCreate never runs.
application_tag = MANIFEST.split("<application", 1)[1].split(">", 1)[0]
assert 'android:name=".MsnGuardApp"' in application_tag, "MsnGuardApp is not the application class"

# 2. It turns the pool off before anything else can open a connection. Setting
#    the property after super.onCreate would leave the window where a service
#    probe could already have pooled one.
app_on_create = APP.split("override fun onCreate()", 1)[1].split("\n    }", 1)[0]
assert "HttpKeepAlive.disablePlatformPool()" in app_on_create
assert app_on_create.index("HttpKeepAlive.disablePlatformPool()") < app_on_create.index("super.onCreate()")

# 3. The property is the one the platform stack reads, and it is 'false'.
assert 'const val PROPERTY = "http.keepAlive"' in KEEP_ALIVE
assert 'const val DISABLED = "false"' in KEEP_ALIVE
assert "System.setProperty(PROPERTY, DISABLED)" in KEEP_ALIVE

# 4. It is set in exactly one place: a second copy would drift.
setters = [p.name for p in SRC.glob("*.kt") if "http.keepAlive" in p.read_text() and p.name not in ("HttpKeepAlive.kt",)]
assert not setters, f"http.keepAlive is also set in {setters}"

# 5. The three management requests ask for a non-reusable connection. The
#    process-wide property already covers them; this survives a platform build
#    that ignores it.
for name, text, marker in (
    ("RemotePolicy", POLICY, "URL(POLICY_URL).openConnection()"),
    ("ShardSubscription", SUB, "URL(SUBSCRIPTION_URL).openConnection()"),
    ("AppUpdater", UPDATER, "URL(RELEASE_URL).openConnection()"),
):
    body = text.split(marker, 1)[1][:1600]
    assert 'setRequestProperty("Connection", "close")' in body, f"{name} still pools its connection"

# 6. The crash is hidden by no handler: the trigger is removed instead. Only
#    prose may name the platform class — it must appear in no import, no cast,
#    and no catch clause.
for path in SRC.glob("*.kt"):
    for number, line in enumerate(path.read_text().splitlines(), 1):
        bare = line.strip()
        if bare.startswith(("*", "//", "/*")):
            continue
        assert "com.android.okhttp" not in bare, f"{path.name}:{number} names the platform class in code"

# 7. No new dependency was needed for this fix.
assert BUILD.count('"com.squareup.okhttp3:okhttp:') == 1, "okhttp must stay a single declaration"

# 8. Version bump rides along with the fix.
assert "versionCode = 566" in BUILD
assert 'versionName = "3.4.58"' in BUILD

print("PASS Android 8 platform pool disabled at process start; 3 management requests never pool; 3.4.58")
