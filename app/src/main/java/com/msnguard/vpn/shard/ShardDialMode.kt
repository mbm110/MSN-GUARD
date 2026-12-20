package com.msnguard.vpn.shard

/**
 * 3.5.44: the pinned core's own dialMode grammar, ported from the fork
 * (`transport/internet/dialmode.go` parseDialMode and
 * `transport/internet/decoy/decoy.go` Parse), so the editor refuses a broken
 * text at save with the core's reason instead of storing a value the core
 * rejects before any dial.
 *
 * Blank is valid: the core only parses a non-empty dialMode (system_dialer.go).
 */
internal object ShardDialMode {

    private const val DECOY = "Decoy222"
    private const val PASSTHROUGH = "_"
    /** decoy.go's tlsRecordHeader: hex decoys must be longer than this. */
    private const val TLS_RECORD_HEADER = 5

    /**
     * Null when [text] is a dialMode the core accepts (blank included), else
     * the core's own message, word for word.
     */
    fun problem(text: String?): String? {
        val d = text?.trim().orEmpty()
        if (d.isEmpty()) return null
        val seen = HashSet<String>()
        var decoy = false
        for (entry in d.split(";")) {
            if (entry.startsWith("$DECOY.")) {
                if (decoy || !decoyParse(entry.substring(DECOY.length + 1))) {
                    return "invalid dialMode, want \"Decoy222.[strict.][transmitfile.][hello|swap|hex|get|post|embed.]" +
                        "[1..255|ipopt|md5.]<name or hex>\" once: $d"
                }
                decoy = true
                continue
            }
            val dot = entry.indexOf('.')
            if (dot < 0) return "unsupported dialMode: $d"
            val head = entry.substring(0, dot)
            val list = entry.substring(dot + 1)
            val name = when (head) {
                "oob", "oob4", "oob6" -> "oob"
                "ttl", "ttl4", "ttl6" -> "ttl"
                else -> return "unsupported dialMode: $d"
            }
            val family = head.removePrefix(name)
            if (!seen.add(name + family)) return "duplicate $name$family option in dialMode: $d"
            if (list.isEmpty()) return "invalid dialMode: $d"
            val min = if (name == "ttl") 1 else 0
            for (part in list.split(",")) {
                if (part == PASSTHROUGH) continue
                val n = part.toIntOrNull() ?: return "invalid dialMode: $d"
                if (n < min || n > 255) return "invalid dialMode: $d"
            }
        }
        for (name in listOf("oob", "ttl")) {
            if (name in seen && ("${name}4" in seen || "${name}6" in seen)) {
                return "dialMode: \"$name\" can't be combined with \"${name}4\"/\"${name}6\": $d"
            }
        }
        if (decoy && seen.isNotEmpty()) return "dialMode: \"$DECOY\" can't be combined with \"oob\" or \"ttl\": $d"
        return null
    }

    /** `strings.Cut(s, ".")`: before, after (after is "" when there is no dot). */
    private fun cut(s: String): Pair<String, String> {
        val i = s.indexOf('.')
        return if (i < 0) s to "" else s.substring(0, i) to s.substring(i + 1)
    }

    /** decoy.Parse(spec), the part after "Decoy222.". */
    private fun decoyParse(spec: String): Boolean {
        var method = "hello"
        var dropKind = "auto"
        var (word, rest) = cut(spec)
        if (word == "strict") {
            val c = cut(rest); word = c.first; rest = c.second
        }
        if (word == "transmitfile" && rest.contains('.')) {
            val c = cut(rest); word = c.first; rest = c.second
        }
        if ((word == "hellostart" || word == "hostname") && rest.contains('.')) return false
        val m = methodByWord(word)
        if (m != null && (m == "hex" || rest.contains('.'))) {
            method = m
            val c = cut(rest); word = c.first; rest = c.second
        }
        var name = word
        var explicitDrop = false
        if (rest != "") {
            name = "$word.$rest"
            if (word == "auto-ipopt") return false
            val d = parseDrop(word)
            if (d != null) {
                if (d.first == "ttl" && (d.second < 1 || d.second > 255 || d.second.toString() != word)) return false
                dropKind = d.first
                name = rest
                explicitDrop = true
            }
        }
        if (method == "embed" && dropKind != "auto" && dropKind != "ttl") return false
        if (method == "hex") {
            val hex = if (name.startsWith("0x")) name.substring(2) else name
            val raw = decodeHex(hex) ?: return false
            return raw.size > TLS_RECORD_HEADER
        }
        if (!validName(name) || (!explicitDrop && !name.contains('.'))) return false
        return true
    }

    private fun methodByWord(word: String): String? = when (word) {
        "hello", "clienthello" -> "hello"
        "swap", "fullhello" -> "swap"
        "hex" -> "hex"
        "get" -> "get"
        "post" -> "post"
        "embed" -> "embed"
        else -> null
    }

    /** decoy.go's parseDrop: auto / ipopt / md5, or a TTL number. */
    private fun parseDrop(word: String): Pair<String, Int>? = when (word) {
        "auto" -> "auto" to 0
        "ipopt" -> "ipopt" to 0
        "md5" -> "md5" to 0
        else -> word.toIntOrNull()?.let { "ttl" to it }
    }

    /** decoy.go's validName: 1..253, labels 1..63, [A-Za-z0-9.-], and not an IP literal. */
    private fun validName(name: String): Boolean {
        if (name.isEmpty() || name.length > 253) return false
        if (isIPv4Literal(name)) return false
        for (label in name.split('.')) if (label.isEmpty() || label.length > 63) return false
        for (c in name) {
            if (!(c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c == '.' || c == '-')) return false
        }
        return true
    }

    /**
     * net.ParseIP(name) != nil for the only shape that passes [validName]:
     * an IPv4 literal (an IPv6 literal carries ':', which the charset check
     * rejects first).
     */
    private fun isIPv4Literal(name: String): Boolean {
        val parts = name.split('.')
        if (parts.size != 4) return false
        return parts.all { p ->
            p.isNotEmpty() && p.all { it in '0'..'9' } && p.toIntOrNull()?.let { it in 0..255 } == true
        }
    }

    /** encoding/hex.DecodeString: even length, hex digits only. */
    private fun decodeHex(s: String): ByteArray? {
        if (s.length % 2 != 0) return null
        val out = ByteArray(s.length / 2)
        for (i in out.indices) {
            val hi = hexVal(s[i * 2])
            val lo = hexVal(s[i * 2 + 1])
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    private fun hexVal(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> -1
    }
}
