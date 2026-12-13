package com.msnguard.vpn;

import java.util.HashMap;
import java.util.Map;

/** One value per fixed event kind, owned by one helper session. */
final class ForeignNoticeLog {
    private final Map<String, String> last = new HashMap<>();

    synchronized boolean changed(String kind, String text) {
        return !text.equals(last.put(kind, text));
    }
}
