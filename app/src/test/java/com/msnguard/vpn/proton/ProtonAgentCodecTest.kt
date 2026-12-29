package com.msnguard.vpn.proton

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtonAgentCodecTest {

    private fun obj(text: String): JSONObject = JSONObject(text)

    private fun failure(block: () -> Unit): ProtonFailure =
        assertThrows(ProtonFailure::class.java) { block() }

    private fun assertProtocol(block: () -> Unit) {
        assertEquals("local_agent_protocol", failure(block).reason)
    }

    private fun assertRejected(code: Int, block: () -> Unit) {
        val thrown = failure(block)
        assertEquals("local_agent_rejected", thrown.reason)
        assertEquals(code, thrown.code)
    }

    // ---- framing: encode ----

    @Test
    fun encodeWritesFourByteBigEndianLengthThenBody() {
        val body = "{\"a\":1}".toByteArray(Charsets.UTF_8)
        val frame = ProtonAgentCodec.encodeFrame(body)
        assertEquals(4 + body.size, frame.size)
        assertEquals(listOf<Byte>(0, 0, 0, 7), frame.copyOfRange(0, 4).toList())
        assertEquals(body.toList(), frame.copyOfRange(4, frame.size).toList())
    }

    @Test
    fun encodeLengthIsBigEndian() {
        val frame = ProtonAgentCodec.encodeFrame(ByteArray(258) { 0x41 })
        assertEquals(listOf<Byte>(0, 0, 1, 2), frame.copyOfRange(0, 4).toList())
    }

    @Test
    fun encodeRejectsEmptyBody() {
        assertProtocol { ProtonAgentCodec.encodeFrame(ByteArray(0)) }
    }

    @Test
    fun encodeAcceptsExactlyMaxFrameAndRejectsOneMore() {
        assertEquals(4 + ProtonAgentCodec.MAX_FRAME, ProtonAgentCodec.encodeFrame(ByteArray(ProtonAgentCodec.MAX_FRAME)).size)
        assertProtocol { ProtonAgentCodec.encodeFrame(ByteArray(ProtonAgentCodec.MAX_FRAME + 1)) }
    }

    // ---- framing: header decode ----

    @Test
    fun headerDecodesBigEndianLength() {
        assertEquals(0x0102, ProtonAgentCodec.frameLength(byteArrayOf(0, 0, 1, 2)))
        assertEquals(ProtonAgentCodec.MAX_FRAME, ProtonAgentCodec.frameLength(byteArrayOf(0, 0, 0x80.toByte(), 0)))
    }

    @Test
    fun headerRejectsZeroOversizeAndMaxUnsigned() {
        assertProtocol { ProtonAgentCodec.frameLength(byteArrayOf(0, 0, 0, 0)) }
        assertProtocol { ProtonAgentCodec.frameLength(byteArrayOf(0, 0, 0x80.toByte(), 1)) }
        assertProtocol { ProtonAgentCodec.frameLength(byteArrayOf(-1, -1, -1, -1)) }
    }

    @Test
    fun headerMustBeExactlyFourBytes() {
        assertProtocol { ProtonAgentCodec.frameLength(byteArrayOf(0, 0, 1)) }
        assertProtocol { ProtonAgentCodec.frameLength(byteArrayOf(0, 0, 1, 2, 3)) }
    }

    // ---- body parse ----

    @Test
    fun bodyParsesToJsonObject() {
        assertEquals("connected", ProtonAgentCodec.decodeBody("{\"status\":{\"state\":\"connected\"}}".toByteArray()).getJSONObject("status").getString("state"))
    }

    @Test
    fun malformedOrNonObjectBodyIsProtocol() {
        assertProtocol { ProtonAgentCodec.decodeBody("not json".toByteArray()) }
        assertProtocol { ProtonAgentCodec.decodeBody("{".toByteArray()) }
        assertProtocol { ProtonAgentCodec.decodeBody("[1]".toByteArray()) }
        assertProtocol { ProtonAgentCodec.decodeBody(ByteArray(0)) }
    }

    // ---- requests ----

    @Test
    fun statusGetRequestIsExact() {
        assertEquals("{\"status-get\":{\"features-statistics\":false}}", ProtonAgentCodec.requestStatusGet().toString())
    }

    @Test
    fun featuresSetWithoutLabelHasNoBouncingKey() {
        val features = ProtonAgentCodec.requestFeaturesSet(null).getJSONObject("features-set")
        assertEquals(0, features.getInt("netshield-level"))
        assertFalse(features.getBoolean("randomized-nat"))
        assertFalse(features.getBoolean("split-tcp"))
        assertFalse(features.has("bouncing"))
    }

    @Test
    fun featuresSetWithLabelCarriesBouncing() {
        val features = ProtonAgentCodec.requestFeaturesSet("0").getJSONObject("features-set")
        assertEquals("0", features.getString("bouncing"))
        assertEquals(0, features.getInt("netshield-level"))
    }

    // ---- status ----

    @Test
    fun connectedIsTrueJailedIsFalse() {
        assertTrue(ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"connected\",\"reason\":null},\"error\":null}")))
        assertFalse(ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"jailed\",\"reason\":null}}")))
    }

    @Test
    fun hardJailedWithoutReasonIsRejectedWithCodeZero() {
        assertRejected(0) { ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"hard-jailed\",\"reason\":null}}")) }
    }

    @Test
    fun unknownStateOrMissingStatusIsProtocol() {
        assertProtocol { ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"unknown\"}}")) }
        assertProtocol { ProtonAgentCodec.status(obj("{}")) }
        assertProtocol { ProtonAgentCodec.status(obj("{\"status\":{}}")) }
    }

    @Test
    fun ignoredRestrictedCodeReturnsFalseInEveryState() {
        for (state in listOf("jailed", "hard-jailed", "connected")) {
            assertFalse(ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"$state\",\"reason\":{\"code\":86104,\"final\":false}}}")))
            assertFalse(ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"$state\",\"reason\":{\"code\":99000,\"final\":false}}}")))
        }
    }

    @Test
    fun reasonCodesInErrorRangesAreRejectedWithTheCode() {
        val codes = listOf(86100, 86101, 86102, 86103, 86105, 86106, 86110, 86111, 86115, 86120, 86121, 86122, 86150, 86151, 86153, 86154)
        for (code in codes) {
            assertRejected(code) { ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"hard-jailed\",\"reason\":{\"code\":$code,\"final\":false}}}")) }
        }
    }

    @Test
    fun codesOutsideListedRangesAreNotRejected() {
        for (code in listOf(86107, 86116, 86149, 86155, 99000)) {
            assertFalse(ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"connected\",\"reason\":{\"code\":$code,\"final\":false}}}")))
        }
    }

    @Test
    fun finalTrueRejectsAnyCodeInReasonPath() {
        assertRejected(99000) { ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"hard-jailed\",\"reason\":{\"code\":99000,\"final\":true}}}")) }
    }

    @Test
    fun errorObjectIgnoresFinalFlag() {
        assertFalse(ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"connected\"},\"error\":{\"code\":99000,\"final\":true}}")))
    }

    @Test
    fun errorObjectWithListedCodeIsRejectedEvenWhenStatusIsConnected() {
        assertRejected(86100) { ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"connected\"},\"error\":{\"code\":86100}}")) }
    }

    @Test
    fun reasonCodeZeroIsRejected() {
        assertRejected(0) { ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"connected\",\"reason\":{\"code\":0,\"final\":false}}}")) }
    }

    @Test
    fun malformedReasonIsProtocolAndNeverAuthorizes() {
        val bad = listOf(
            "{\"code\":-1}",
            "{\"code\":4294967296}",
            "{\"code\":86102.0}",
            "{\"code\":\"86102\"}",
            "{\"code\":86104,\"final\":\"false\"}",
            "\"secret\""
        )
        for (reason in bad) {
            assertProtocol { ProtonAgentCodec.status(obj("{\"status\":{\"state\":\"connected\",\"reason\":$reason}}")) }
        }
    }

    // ---- reason code classification ----

    @Test
    fun failureKindFollowsCodeTable() {
        for (code in listOf(86100, 86106, 86120, 86121, 86122)) assertEquals(AgentFailureKind.Authentication, ProtonAgentCodec.failureKind(code))
        for (code in listOf(86101, 86102, 86105)) assertEquals(AgentFailureKind.Certificate, ProtonAgentCodec.failureKind(code))
        assertEquals(AgentFailureKind.KeyReused, ProtonAgentCodec.failureKind(86103))
        assertEquals(AgentFailureKind.Restricted, ProtonAgentCodec.failureKind(86104))
        assertEquals(AgentFailureKind.MaxSessions, ProtonAgentCodec.failureKind(86110))
        assertEquals(AgentFailureKind.MaxSessions, ProtonAgentCodec.failureKind(86115))
        assertEquals(AgentFailureKind.Policy, ProtonAgentCodec.failureKind(86151))
        assertEquals(AgentFailureKind.Policy, ProtonAgentCodec.failureKind(86154))
        for (code in listOf(0, 86116, 99000)) assertEquals(AgentFailureKind.Server, ProtonAgentCodec.failureKind(code))
    }

    // ---- authorization features ----

    @Test
    fun missingOrNullFeaturesAuthorizeOnlyWithoutLabel() {
        for (json in listOf("{\"status\":{\"state\":\"connected\"}}", "{\"status\":{\"state\":\"connected\",\"features\":null}}")) {
            assertTrue(ProtonAgentCodec.authorizationFeatures(obj(json), null))
            assertFalse(ProtonAgentCodec.authorizationFeatures(obj(json), "0"))
        }
    }

    @Test
    fun ordinaryPreferenceEchoesDoNotBlockWithoutLabel() {
        for (features in listOf("{}", "{\"netshield-level\":0}")) {
            val json = obj("{\"status\":{\"state\":\"connected\",\"features\":$features}}")
            assertTrue(ProtonAgentCodec.authorizationFeatures(json, null))
            assertFalse(ProtonAgentCodec.authorizationFeatures(json, "0"))
        }
    }

    @Test
    fun matchingBouncingLabelAuthorizesAndOtherLabelDoesNot() {
        assertTrue(ProtonAgentCodec.authorizationFeatures(obj("{\"status\":{\"features\":{\"bouncing\":\"0\"}}}"), "0"))
        assertFalse(ProtonAgentCodec.authorizationFeatures(obj("{\"status\":{\"features\":{\"bouncing\":\"1\"}}}"), "0"))
    }

    @Test
    fun absentOrNullBouncingIsNotAuthorizedWhenLabelled() {
        assertFalse(ProtonAgentCodec.authorizationFeatures(obj("{\"status\":{\"features\":{}}}"), "0"))
        assertFalse(ProtonAgentCodec.authorizationFeatures(obj("{\"status\":{\"features\":{\"bouncing\":null}}}"), "0"))
    }

    @Test
    fun jailTrueIsNotAuthorizedAndJailFalseIsAllowed() {
        assertFalse(ProtonAgentCodec.authorizationFeatures(obj("{\"status\":{\"features\":{\"jail\":true}}}"), null))
        assertTrue(ProtonAgentCodec.authorizationFeatures(obj("{\"status\":{\"features\":{\"jail\":false}}}"), null))
    }

    @Test
    fun malformedFeaturesAreProtocol() {
        val bad = listOf(
            "{\"status\":{\"features\":\"invalid\"}}",
            "{\"status\":{\"features\":[]}}",
            "{\"status\":{\"features\":{\"jail\":\"false\"}}}",
            "{\"status\":{\"features\":{\"jail\":null}}}",
            "{\"status\":{\"features\":{\"bouncing\":0}}}",
            "{\"status\":{\"features\":{\"bouncing\":\"a b\"}}}"
        )
        for (json in bad) {
            assertProtocol { ProtonAgentCodec.authorizationFeatures(obj(json), "0") }
        }
    }

    // ---- gate decision ----

    @Test
    fun gateOpensOnlyForConnectedAndAuthorized() {
        assertTrue(ProtonAgentCodec.gateOpens(obj("{\"status\":{\"state\":\"connected\"}}"), null))
        assertFalse(ProtonAgentCodec.gateOpens(obj("{\"status\":{\"state\":\"jailed\"}}"), null))
        assertFalse(ProtonAgentCodec.gateOpens(obj("{\"status\":{\"state\":\"connected\",\"features\":{\"jail\":true}}}"), null))
        assertFalse(ProtonAgentCodec.gateOpens(obj("{\"status\":{\"state\":\"connected\",\"features\":{\"bouncing\":\"1\"}}}"), "0"))
        assertTrue(ProtonAgentCodec.gateOpens(obj("{\"status\":{\"state\":\"connected\",\"features\":{\"bouncing\":\"0\"}}}"), "0"))
    }

    @Test
    fun gateRejectsOnAgentErrorAndNeverOpens() {
        assertRejected(86100) { ProtonAgentCodec.gateOpens(obj("{\"status\":{\"state\":\"connected\"},\"error\":{\"code\":86100}}"), null) }
    }

    // ---- labels ----

    @Test
    fun labelRulesMatchTheReferenceBounds() {
        assertTrue(ProtonAgentCodec.validLabel("abc"))
        assertTrue(ProtonAgentCodec.validLabel("a-b_c.d"))
        assertTrue(ProtonAgentCodec.validLabel("a".repeat(64)))
        assertFalse(ProtonAgentCodec.validLabel(""))
        assertFalse(ProtonAgentCodec.validLabel("a".repeat(65)))
        assertFalse(ProtonAgentCodec.validLabel("a b"))
        assertFalse(ProtonAgentCodec.validLabel("a/b"))
        assertFalse(ProtonAgentCodec.validLabel("\u00e9"))
    }

    // ---- certificate recovery decision ----

    @Test
    fun certificateRecoveryRunsAtMostOnceForTheThreeCodes() {
        for (code in listOf(86101, 86102, 86105)) {
            assertTrue(ProtonAgentCodec.certificateRecoveryAllowed(code, alreadyRecovered = false))
            assertFalse(ProtonAgentCodec.certificateRecoveryAllowed(code, alreadyRecovered = true))
        }
        assertFalse(ProtonAgentCodec.certificateRecoveryAllowed(86100, alreadyRecovered = false))
        assertFalse(ProtonAgentCodec.certificateRecoveryAllowed(86103, alreadyRecovered = false))
    }
}
