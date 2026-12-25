"""Bug 2 (3.5.54): a comma or semicolon INSIDE a V2 link's own value must not
cut the link. The reference (PattNG V2rayNG, AngConfigManager.parseBatchConfig,
handler/AngConfigManager.kt:245-262) reads one line at a time and hands the
whole line to the parser: it never splits a link at , or ;.

RED on 087e576: V2Configs.linksInText stops at ',' and ';' via isLinkBreak
(app/src/main/java/com/msnguard/vpn/V2Configs.kt:568-569), so every parameter
after the first comma in alpn / mport / reserved / address / dns is lost.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
V2 = (ROOT / "app/src/main/java/com/msnguard/vpn/V2Configs.kt").read_text(encoding="utf-8")
SCHEMES = ["vless://", "vmess://", "trojan://", "ss://", "socks5://", "socks4://", "socks://",
           "hysteria2://", "hy2://", "wireguard://", "masque://"]


def linksInText(text):
    """Port of V2Configs.linksInText + isLinkBreak at the 3.5.54 fix."""
    out, lower, frm = [], text.lower(), 0

    def is_break(text, i, link_start):
        c = text[i]
        if c.isspace() or c in "\"'()[]<>":
            return True
        if c not in ",;":
            return False
        q = text.find("?", link_start)
        h = text.find("#", link_start)
        in_query = 0 <= q < i and (h < 0 or i < h)
        if not in_query:
            return True
        after = text[i + 1:]
        return any(after.lower().startswith(s) for s in SCHEMES)

    while frm < len(text):
        hit, hl = -1, 0
        for s in SCHEMES:
            at = lower.find(s, frm)
            if at < 0:
                continue
            if hit < 0 or at < hit or (at == hit and len(s) > hl):
                hit, hl = at, len(s)
        if hit < 0:
            break
        before = " " if hit == 0 else lower[hit - 1]
        if before.isalnum() or before in "_-":
            frm = hit + hl
            continue
        end = hit + hl
        while end < len(text) and not is_break(text, end, hit):
            end += 1
        link = text[hit:end].rstrip(".!?")
        if any(link.lower().startswith(s) for s in SCHEMES):
            out.append(link)
        frm = end
    return out


class TheLinkKeepsItsOwnSeparators(unittest.TestCase):

    def test_a_comma_inside_alpn_keeps_the_link_whole(self):
        link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?type=ws&security=tls&alpn=h2,http/1.1#a"
        self.assertEqual([link], linksInText(link))

    def test_a_comma_inside_mport_keeps_the_link_whole(self):
        link = "hysteria2://pw@192.0.2.1:443?security=tls&mport=443,5000-6000#b"
        self.assertEqual([link], linksInText(link))

    def test_a_comma_inside_reserved_keeps_the_link_whole(self):
        link = "wireguard://PRIV@192.0.2.1:2408?publickey=PUB&reserved=1,2,3#c"
        self.assertEqual([link], linksInText(link))

    def test_a_comma_inside_address_keeps_the_link_whole(self):
        link = "wireguard://PRIV@192.0.2.1:2408?address=10.0.0.2/32,fd00::2/128#d"
        self.assertEqual([link], linksInText(link))

    def test_a_comma_inside_dns_keeps_the_link_whole(self):
        link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&dns=1.1.1.1,8.8.8.8#e"
        self.assertEqual([link], linksInText(link))

    def test_a_semicolon_inside_plugin_keeps_the_link_whole(self):
        link = "ss://YWVzLTI1Ni1nY206cGFzcw==@192.0.2.1:8388?plugin=obfs-local;obfs=http#f"
        self.assertEqual([link], linksInText(link))

    def test_two_links_glued_by_a_separator_are_still_two(self):
        a = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?type=ws&security=tls#a"
        b = "trojan://pw@192.0.2.2:443?type=tcp&security=tls#b"
        self.assertEqual([a, b], linksInText(a + ";" + b))

    def test_the_kotlin_source_is_the_one_under_test(self):
        # Guard against the probe drifting from the shipped code: the break set,
        # the query test and the second-link test must be the ones the port
        # above assumes.
        self.assertIn('c in "\\"\'()[]<>"', V2)
        self.assertIn("val inQuery = queryAt in 0 until i && (hashAt < 0 || i < hashAt)", V2)
        self.assertIn("return SCHEMES_IN_TEXT.any { after.startsWith(it, ignoreCase = true) }", V2)
        self.assertIn("if (c != ',' && c != ';') return false", V2)


if __name__ == "__main__":
    unittest.main()
