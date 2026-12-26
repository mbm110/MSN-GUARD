package com.msnguard.vpn

import android.content.Context

/**
 * 3.5.60 item 3: `ShardConfigs.echHelperProblem` is gone — the single path is
 * the one build every connect runs ([ShardManager.checkAndBuild]). Tests that
 * used to ask the helper-only shell ask the one build through this, so the same
 * promises (the core's own words, verbatim; null when it loads) stay pinned on
 * the path that survives.
 */
internal fun singlePathProblem(
    context: Context,
    node: ShardNode,
    cancel: () -> Boolean = { false },
): String? = ShardManager.checkAndBuild(
    context, node, "127.0.0.1", 10808, "warning", cancel = cancel,
).problem
