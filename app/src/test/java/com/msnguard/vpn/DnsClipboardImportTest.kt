package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class DnsClipboardImportTest {
    @Test fun dnsSchemesKeepExistingImporterIncludingMalformedPayload() {
        for (scheme in listOf("masterdns://", "stormdns://", "cottendns://", "slipnet://")) {
            assertEquals(scheme, DnsClipboardImport.Target.Dns,
                DnsClipboardImport.detect(scheme + "payload-abcdefghijklmnop"))
        }
    }
    @Test fun warpSettingsFromChatTextUsePreview() {
        val link = AetherLink.build(AetherLink.Settings())
        assertEquals(DnsClipboardImport.Target.Settings(link, "shared settings\n$link"), DnsClipboardImport.detect("shared settings\n$link"))
    }
    @Test fun invalidClipboardIsNotSentToEitherImporter() {
        for (text in listOf("", "hello", "https://example.org/profile", "not a link")) {
            assertEquals(DnsClipboardImport.Target.Unrecognized, DnsClipboardImport.detect(text))
        }
    }
    @Test fun dnsStillWinsForMixedTextAsBefore() {
        val text = "masterdns://payload-abcdefghijklmnop\n" + AetherLink.build(AetherLink.Settings())
        assertEquals(DnsClipboardImport.Target.Dns, DnsClipboardImport.detect(text))
    }
}
