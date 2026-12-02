package com.vulninc.vdpi.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
import android.content.Intent
import android.os.Build
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.WindowCompat
import com.vulninc.vdpi.engine.AutoProbeHostResult
import com.vulninc.vdpi.engine.AutoProbeReport
import com.vulninc.vdpi.engine.DoctorCheck
import com.vulninc.vdpi.engine.DoctorReport
import com.vulninc.vdpi.engine.EngineEvent
import com.vulninc.vdpi.engine.NativeEngine
import com.vulninc.vdpi.ui.DoctorUiState
import com.vulninc.vdpi.ui.components.HairlineRule
import com.vulninc.vdpi.ui.components.InsetGroupedCard
import com.vulninc.vdpi.ui.components.SectionFooter
import com.vulninc.vdpi.ui.components.SectionOverline
import com.vulninc.vdpi.ui.components.sculptedDarkCardBorder
import com.vulninc.vdpi.ui.i18n.LocalVdpiStrings
import com.vulninc.vdpi.ui.i18n.VdpiStrings
import com.vulninc.vdpi.ui.theme.GeistMono
import com.vulninc.vdpi.ui.theme.GeistSans
import com.vulninc.vdpi.ui.theme.VdpiTextStyles
import com.vulninc.vdpi.ui.theme.VdpiThemeTokens
import com.vulninc.vdpi.util.formatEventTime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

private val DarkLogWellBackground = Color(0xFF0D0D0F)

// ── System Bar Sync ──

@Composable
internal fun SyncModalSheetSystemBars(isDark: Boolean) {
    val view = LocalView.current
    SideEffect {
        val window = (view.parent as? DialogWindowProvider)?.window ?: return@SideEffect
        WindowCompat.getInsetsController(window, view).apply {
            isAppearanceLightNavigationBars = !isDark
            isAppearanceLightStatusBars = !isDark
        }
        @Suppress("DEPRECATION")
        window.navigationBarColor = android.graphics.Color.TRANSPARENT
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            window.isNavigationBarContrastEnforced = false
        }
    }
}

// ── Shared Sheet Chrome ──

@Composable
internal fun SheetGrabber(compact: Boolean = false) {
    val palette = VdpiThemeTokens.palette
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(
                top = if (compact) 6.dp else 10.dp,
                bottom = if (compact) 4.dp else 6.dp,
            ),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .size(width = 36.dp, height = 5.dp)
                .clip(CircleShape)
                .background(palette.inkMuted.copy(alpha = 0.45f)),
        )
    }
}

@Composable
internal fun SheetTextButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    emphasized: Boolean = false,
    enabled: Boolean = true,
) {
    val palette = VdpiThemeTokens.palette
    val haptic = LocalHapticFeedback.current
    val interaction = remember { MutableInteractionSource() }

    Box(
        modifier = modifier
            .widthIn(min = 44.dp)
            .heightIn(min = 44.dp)
            .alpha(if (enabled) 1f else 0.4f)
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled,
                role = Role.Button,
            ) {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onClick()
            }
            .padding(horizontal = 4.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            fontFamily = GeistSans,
            fontWeight = if (emphasized) FontWeight.SemiBold else FontWeight.Normal,
            fontSize = 16.sp,
            color = palette.accent,
            maxLines = 1,
        )
    }
}

@Composable
private fun SheetHeaderBar(
    title: String,
    leadingLabel: String,
    leadingEnabled: Boolean,
    onLeadingClick: () -> Unit,
    onDismiss: () -> Unit,
    leadingExtra: (@Composable () -> Unit)? = null,
) {
    val palette = VdpiThemeTokens.palette
    val strings = LocalVdpiStrings.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 44.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
        ) {
            SheetTextButton(
                label = leadingLabel,
                enabled = leadingEnabled,
                onClick = onLeadingClick,
            )
            if (leadingExtra != null) {
                leadingExtra()
            }
        }
        Text(
            text = title,
            style = VdpiTextStyles.sheetTitle,
            color = palette.inkPrimary,
            textAlign = TextAlign.Center,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier
                .weight(1f)
                .padding(horizontal = 8.dp),
        )
        SheetTextButton(
            label = strings.actionDone,
            emphasized = true,
            onClick = onDismiss,
        )
    }
}

@Composable
private fun SheetIconButton(
    contentDescription: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    content: @Composable () -> Unit,
) {
    val haptic = LocalHapticFeedback.current
    val interaction = remember { MutableInteractionSource() }

    Box(
        modifier = modifier
            .size(44.dp)
            .alpha(if (enabled) 1f else 0.4f)
            .semantics { this.contentDescription = contentDescription }
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled,
                role = Role.Button,
            ) {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onClick()
            },
        contentAlignment = Alignment.Center,
    ) {
        content()
    }
}

// ── Diagnostics Sheet ──

@Composable
internal fun DoctorSheetContent(
    doctorState: DoctorUiState,
    isLandscape: Boolean,
    onRerun: () -> Unit,
    onFormatDiagnosticsReport: () -> String,
    onDismiss: () -> Unit,
    onRunAutoProbe: () -> Unit = {},
) {
    val palette = VdpiThemeTokens.palette
    val strings = LocalVdpiStrings.current
    val context = LocalContext.current
    val cardBackground = if (palette.isDark) palette.surfaceRaised else palette.surface
    val report = doctorState.report
    val autoProbeReport = doctorState.autoProbeReport
    val canShare = !doctorState.running &&
        !doctorState.autoProbeRunning &&
        (report != null || autoProbeReport != null)

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .then(
                if (isLandscape) {
                    Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))
                } else {
                    Modifier
                },
            )
            .verticalScroll(rememberScrollState()),
        contentAlignment = Alignment.TopCenter,
    ) {
        Column(
            modifier = Modifier
                .then(if (isLandscape) Modifier.widthIn(max = 580.dp) else Modifier)
                .fillMaxWidth()
                .then(
                    if (isLandscape) {
                        Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom))
                    } else {
                        Modifier.navigationBarsPadding()
                    },
                )
                .padding(horizontal = 16.dp)
                .padding(bottom = if (isLandscape) 14.dp else 24.dp),
        ) {
            SheetHeaderBar(
                title = strings.diagnosticsTitle,
                leadingLabel = strings.actionRerun,
                leadingEnabled = !doctorState.running,
                onLeadingClick = onRerun,
                onDismiss = onDismiss,
                leadingExtra = {
                    SheetIconButton(
                        contentDescription = strings.cdShareDiagnostics,
                        enabled = canShare,
                        onClick = {
                            shareDiagnosticsReport(
                                context = context,
                                reportText = onFormatDiagnosticsReport(),
                                strings = strings,
                            )
                        },
                    ) {
                        ShareGlyph(tint = palette.accent)
                    }
                },
            )

            Spacer(Modifier.height(if (isLandscape) 8.dp else 14.dp))

            if (!doctorState.running && report != null && report.checks.isNotEmpty()) {
                DoctorSummaryStrip(
                    report = report,
                    isLandscape = isLandscape,
                )
                Spacer(Modifier.height(if (isLandscape) 10.dp else 14.dp))
            }

            SectionOverline(text = strings.diagnosticsChecksHeader)

            InsetGroupedCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .sculptedDarkCardBorder(16.dp),
                radius = 16.dp,
                backgroundColor = cardBackground,
            ) {
                when {
                    doctorState.running -> {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = if (isLandscape) 46.dp else 54.dp)
                                .padding(
                                    horizontal = 16.dp,
                                    vertical = if (isLandscape) 10.dp else 14.dp,
                                ),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = palette.inkSecondary,
                            )
                            Spacer(Modifier.width(12.dp))
                            Text(
                                text = strings.diagnosticsRunning,
                                style = VdpiTextStyles.body,
                                color = palette.inkSecondary,
                            )
                        }
                    }

                    report != null && report.checks.isNotEmpty() -> {
                        report.checks.forEachIndexed { idx, check ->
                            if (idx > 0) {
                                HairlineRule(startIndent = 48.dp)
                            }
                            DoctorCheckRow(
                                check = check,
                                isLandscape = isLandscape,
                            )
                        }
                    }

                    report != null -> {
                        DoctorMessageBox(
                            message = strings.diagnosticsEmptyReturned,
                            isLandscape = isLandscape,
                        )
                    }

                    else -> {
                        DoctorMessageBox(
                            message = strings.diagnosticsTapToRun,
                            isLandscape = isLandscape,
                        )
                    }
                }
            }

            if (!doctorState.running && report != null && report.checks.isNotEmpty()) {
                SectionFooter(text = formatDoctorFooter(report, strings))
            }

            Spacer(Modifier.height(if (isLandscape) 14.dp else 20.dp))

            AutoProbeSection(
                running = doctorState.autoProbeRunning,
                report = autoProbeReport,
                isLandscape = isLandscape,
                cardBackground = cardBackground,
                onRunAutoProbe = onRunAutoProbe,
            )
        }
    }
}

@Composable
private fun AutoProbeSection(
    running: Boolean,
    report: AutoProbeReport?,
    isLandscape: Boolean,
    cardBackground: Color,
    onRunAutoProbe: () -> Unit,
) {
    val palette = VdpiThemeTokens.palette
    val strings = LocalVdpiStrings.current
    val haptic = LocalHapticFeedback.current
    val actionInteraction = remember { MutableInteractionSource() }

    SectionOverline(text = strings.autoProbe.sectionTitle)

    if (!running && report != null) {
        AutoProbeSummaryStrip(
            report = report,
            isLandscape = isLandscape,
        )
        Spacer(Modifier.height(if (isLandscape) 8.dp else 10.dp))
    }

    InsetGroupedCard(
        modifier = Modifier
            .fillMaxWidth()
            .sculptedDarkCardBorder(16.dp),
        radius = 16.dp,
        backgroundColor = cardBackground,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = if (isLandscape) 46.dp else 52.dp)
                .alpha(if (running) 0.55f else 1f)
                .clickable(
                    interactionSource = actionInteraction,
                    indication = null,
                    enabled = !running,
                    role = Role.Button,
                ) {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onRunAutoProbe()
                }
                .padding(
                    horizontal = 16.dp,
                    vertical = if (isLandscape) 10.dp else 13.dp,
                ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = if (report != null) strings.autoProbe.actionRerun else strings.autoProbe.actionRun,
                style = VdpiTextStyles.rowTitle.copy(fontWeight = FontWeight.Medium),
                color = palette.accent,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(12.dp))
            if (running) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                    color = palette.accent,
                )
            } else {
                val winningNum = report?.winningStage?.takeIf { it in 1..11 }
                val badgeText = if (winningNum != null) {
                    strings.stageShort(winningNum, report.stageLabel.orEmpty())
                } else if (strings.isTurkish) {
                    "5sn"
                } else {
                    "5s"
                }
                Text(
                    text = badgeText,
                    style = VdpiTextStyles.caption.copy(fontFeatureSettings = "tnum"),
                    color = palette.inkSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        HairlineRule(startIndent = 16.dp)

        when {
            running -> {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = if (isLandscape) 46.dp else 54.dp)
                        .padding(
                            horizontal = 16.dp,
                            vertical = if (isLandscape) 10.dp else 14.dp,
                        ),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = palette.inkSecondary,
                    )
                    Spacer(Modifier.width(12.dp))
                    Text(
                        text = strings.autoProbe.runningMessage,
                        style = VdpiTextStyles.body,
                        color = palette.inkSecondary,
                    )
                }
            }

            report != null && report.hosts.isNotEmpty() -> {
                report.hosts.forEachIndexed { idx, hostResult ->
                    if (idx > 0) {
                        HairlineRule(startIndent = 48.dp)
                    }
                    AutoProbeHostRow(
                        result = hostResult,
                        isLandscape = isLandscape,
                    )
                }
            }

            report != null -> {
                DoctorMessageBox(
                    message = report.detail.ifBlank { strings.autoProbe.emptyMessage },
                    isLandscape = isLandscape,
                )
            }

            else -> {
                DoctorMessageBox(
                    message = strings.autoProbe.idleMessage,
                    isLandscape = isLandscape,
                )
            }
        }
    }

    SectionFooter(text = strings.autoProbe.footerHint)
}

@Composable
private fun AutoProbeSummaryStrip(
    report: AutoProbeReport,
    isLandscape: Boolean,
) {
    val palette = VdpiThemeTokens.palette
    val strings = LocalVdpiStrings.current
    val total = report.hosts.size
    val reachableCount = report.hosts.count { it.reachable }
    val allPassed = report.ok && (total == 0 || reachableCount == total)
    val stripFill = if (allPassed) palette.signalTint else palette.warningTint
    val stripInk = if (allPassed) palette.signal else palette.warning
    val borderColor = stripInk.copy(alpha = if (palette.isDark) 0.24f else 0.18f)
    val primaryText = strings.autoProbeSummary(reachableCount, total, report.elapsedMs)
    val winningStage = report.winningStage?.takeIf { it in 1..11 }
    val secondaryText = winningStage?.let { strings.autoProbeWinningSummary(it, report.stageLabel) }
        ?: report.detail.takeIf { it.isNotBlank() }
    val shape = remember { RoundedCornerShape(12.dp) }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(stripFill)
            .border(width = 0.5.dp, color = borderColor, shape = shape)
            .semantics(mergeDescendants = true) {
                contentDescription = if (secondaryText != null) "$primaryText, $secondaryText" else primaryText
            }
            .padding(
                horizontal = 14.dp,
                vertical = if (isLandscape) 8.dp else 10.dp,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(7.dp)
                .clip(CircleShape)
                .background(stripInk),
        )
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = primaryText,
                style = VdpiTextStyles.body.copy(
                    fontWeight = FontWeight.Medium,
                    fontSize = 14.sp,
                    lineHeight = 19.sp,
                    fontFeatureSettings = "tnum",
                ),
                color = stripInk,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (secondaryText != null) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = secondaryText,
                    style = VdpiTextStyles.caption.copy(fontFeatureSettings = "tnum"),
                    color = palette.inkSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
private fun AutoProbeHostRow(
    result: AutoProbeHostResult,
    isLandscape: Boolean,
) {
    val palette = VdpiThemeTokens.palette
    val strings = LocalVdpiStrings.current
    val stageBadge = strings.autoProbeHostStageBadge(result.winningStage, result.stageLabel)
    val detailLine = when {
        result.detail.isNotBlank() -> result.detail
        result.directBlocked -> strings.autoProbe.directBlockedTag
        else -> ""
    }
    val stageColor = if (result.reachable && result.winningStage != null) {
        palette.signal
    } else if (result.reachable) {
        palette.inkPrimary
    } else {
        palette.danger
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = if (isLandscape) 44.dp else 50.dp)
            .semantics(mergeDescendants = true) {
                contentDescription =
                    "${result.host}, ${if (result.reachable) strings.statusPassed else strings.statusFailed}, $stageBadge, ${result.latencyMs} ms"
            }
            .padding(
                horizontal = 16.dp,
                vertical = if (isLandscape) 9.dp else 12.dp,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (result.reachable) {
            CheckCircleGlyph(tint = palette.signal)
        } else {
            CrossCircleGlyph(tint = palette.danger)
        }

        Spacer(Modifier.width(12.dp))

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = result.host,
                style = VdpiTextStyles.rowTitle.copy(textDirection = TextDirection.Ltr),
                color = palette.inkPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (detailLine.isNotBlank()) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = detailLine,
                    style = VdpiTextStyles.caption,
                    color = palette.inkSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        Spacer(Modifier.width(12.dp))

        Column(horizontalAlignment = Alignment.End) {
            Text(
                text = stageBadge,
                style = VdpiTextStyles.caption.copy(
                    fontWeight = FontWeight.Medium,
                    fontFeatureSettings = "tnum",
                ),
                color = stageColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = "${result.latencyMs} ms",
                style = VdpiTextStyles.caption.copy(fontFeatureSettings = "tnum"),
                color = palette.inkSecondary,
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun DoctorCheckRow(
    check: DoctorCheck,
    isLandscape: Boolean,
) {
    val palette = VdpiThemeTokens.palette
    val strings = LocalVdpiStrings.current
    val displayName = strings.doctorCheckName(check.name)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = if (isLandscape) 44.dp else 50.dp)
            .semantics(mergeDescendants = true) {
                contentDescription =
                    "$displayName, ${if (check.passed) strings.statusPassed else strings.statusFailed}, ${check.latencyMs} ms, ${check.detail}"
            }
            .padding(
                horizontal = 16.dp,
                vertical = if (isLandscape) 9.dp else 12.dp,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (check.passed) {
            CheckCircleGlyph(tint = palette.signal)
        } else {
            CrossCircleGlyph(tint = palette.danger)
        }

        Spacer(Modifier.width(12.dp))

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = displayName,
                style = VdpiTextStyles.rowTitle,
                color = palette.inkPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (check.detail.isNotBlank()) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = check.detail,
                    style = VdpiTextStyles.caption,
                    color = palette.inkSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        Spacer(Modifier.width(12.dp))

        Text(
            text = "${check.latencyMs} ms",
            style = VdpiTextStyles.caption.copy(fontFeatureSettings = "tnum"),
            color = palette.inkSecondary,
            maxLines = 1,
        )
    }
}

@Composable
private fun DoctorMessageBox(
    message: String,
    isLandscape: Boolean,
) {
    val palette = VdpiThemeTokens.palette
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(
                horizontal = 16.dp,
                vertical = if (isLandscape) 14.dp else 20.dp,
            ),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = message,
            style = VdpiTextStyles.body,
            color = palette.inkSecondary,
            textAlign = TextAlign.Center,
        )
    }
}

@Composable
private fun DoctorSummaryStrip(
    report: DoctorReport,
    isLandscape: Boolean,
) {
    val palette = VdpiThemeTokens.palette
    val strings = LocalVdpiStrings.current
    val total = report.checks.size
    val passedCount = report.checks.count { it.passed }
    val allPassed = report.ok && passedCount == total
    val stripFill = if (allPassed) palette.signalTint else palette.warningTint
    val stripInk = if (allPassed) palette.signal else palette.warning
    val borderColor = stripInk.copy(alpha = if (palette.isDark) 0.24f else 0.18f)
    val summaryText = if (allPassed) {
        strings.diagnosticsAllPassed(total)
    } else {
        strings.diagnosticsPartialPassed(passedCount, total)
    }
    val shape = remember { RoundedCornerShape(12.dp) }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(stripFill)
            .border(width = 0.5.dp, color = borderColor, shape = shape)
            .semantics(mergeDescendants = true) {
                contentDescription = summaryText
            }
            .padding(
                horizontal = 14.dp,
                vertical = if (isLandscape) 8.dp else 10.dp,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(7.dp)
                .clip(CircleShape)
                .background(stripInk),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = summaryText,
            style = VdpiTextStyles.body.copy(
                fontWeight = FontWeight.Medium,
                fontSize = 14.sp,
                lineHeight = 19.sp,
            ),
            color = stripInk,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun ShareGlyph(tint: Color) {
    Canvas(modifier = Modifier.size(18.dp)) {
        val w = size.width
        val h = size.height
        val strokePx = 1.7.dp.toPx()
        val stroke = Stroke(width = strokePx, cap = StrokeCap.Round, join = StrokeJoin.Round)

        // Upward shaft
        drawLine(
            color = tint,
            start = Offset(w * 0.50f, h * 0.12f),
            end = Offset(w * 0.50f, h * 0.62f),
            strokeWidth = strokePx,
            cap = StrokeCap.Round,
        )
        // Arrow head
        val head = Path().apply {
            moveTo(w * 0.30f, h * 0.30f)
            lineTo(w * 0.50f, h * 0.12f)
            lineTo(w * 0.70f, h * 0.30f)
        }
        drawPath(path = head, color = tint, style = stroke)

        // Open tray box
        val tray = Path().apply {
            moveTo(w * 0.32f, h * 0.42f)
            lineTo(w * 0.20f, h * 0.42f)
            lineTo(w * 0.20f, h * 0.86f)
            lineTo(w * 0.80f, h * 0.86f)
            lineTo(w * 0.80f, h * 0.42f)
            lineTo(w * 0.68f, h * 0.42f)
        }
        drawPath(path = tray, color = tint, style = stroke)
    }
}

private fun shareDiagnosticsReport(
    context: Context,
    reportText: String,
    strings: VdpiStrings,
) {
    if (reportText.isBlank()) return
    val sendIntent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, strings.diagnosticsShareSubject)
        putExtra(Intent.EXTRA_TEXT, reportText)
    }
    runCatching {
        context.startActivity(Intent.createChooser(sendIntent, strings.diagnosticsShareChooser))
    }
}

@Composable
private fun CheckCircleGlyph(tint: Color) {
    val checkColor = if (VdpiThemeTokens.palette.isDark) Color(0xFF000000) else Color.White
    Canvas(modifier = Modifier.size(20.dp)) {
        val w = size.width
        val h = size.height
        drawCircle(color = tint, radius = size.minDimension * 0.46f)
        val check = Path().apply {
            moveTo(w * 0.30f, h * 0.52f)
            lineTo(w * 0.44f, h * 0.66f)
            lineTo(w * 0.71f, h * 0.36f)
        }
        drawPath(
            path = check,
            color = checkColor,
            style = Stroke(width = 1.9.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round),
        )
    }
}

@Composable
private fun CrossCircleGlyph(tint: Color) {
    Canvas(modifier = Modifier.size(20.dp)) {
        val w = size.width
        val h = size.height
        val strokePx = 1.9.dp.toPx()
        drawCircle(color = tint, radius = size.minDimension * 0.46f)
        drawLine(
            color = Color.White,
            start = Offset(w * 0.34f, h * 0.34f),
            end = Offset(w * 0.66f, h * 0.66f),
            strokeWidth = strokePx,
            cap = StrokeCap.Round,
        )
        drawLine(
            color = Color.White,
            start = Offset(w * 0.66f, h * 0.34f),
            end = Offset(w * 0.34f, h * 0.66f),
            strokeWidth = strokePx,
            cap = StrokeCap.Round,
        )
    }
}

private fun formatDoctorFooter(report: DoctorReport, strings: VdpiStrings): String {
    val failedCount = report.checks.count { !it.passed }
    return if (report.ok && failedCount == 0) {
        strings.diagnosticsAllPassed(report.checks.size)
    } else {
        strings.diagnosticsIssuesDetected(failedCount)
    }
}

// ── Engine Logs Sheet ──

@Composable
internal fun EngineLogSheetContent(
    events: List<EngineEvent>,
    isLandscape: Boolean,
    onDismiss: () -> Unit,
) {
    val palette = VdpiThemeTokens.palette
    val strings = LocalVdpiStrings.current
    val context = LocalContext.current
    val listState = rememberLazyListState()
    var copiedFeedback by remember { mutableStateOf(false) }
    var copyTick by remember { mutableIntStateOf(0) }
    var copying by remember { mutableStateOf(false) }
    var copyFailed by remember { mutableStateOf(false) }
    val copyScope = rememberCoroutineScope()

    LaunchedEffect(copyTick) {
        if (copyTick > 0) {
            delay(1800L)
            copiedFeedback = false
        }
    }

    var isPinnedToBottom by remember { mutableStateOf(true) }
    var previousCount by remember { mutableIntStateOf(0) }
    var isAutoScrolling by remember { mutableStateOf(false) }
    val isNearBottom by remember {
        derivedStateOf {
            val info = listState.layoutInfo
            val lastVisible = info.visibleItemsInfo.lastOrNull()?.index
            val refCount = if (previousCount > 0) previousCount else info.totalItemsCount
            lastVisible == null || refCount == 0 || lastVisible >= (refCount - 2).coerceAtLeast(0)
        }
    }

    LaunchedEffect(listState) {
        var wasUserScrolling = false
        snapshotFlow {
            Triple(listState.isScrollInProgress, isAutoScrolling, isNearBottom)
        }.collect { (scrolling, autoScrolling, nearBottom) ->
            if (!autoScrolling && (scrolling || wasUserScrolling)) {
                isPinnedToBottom = nearBottom
                wasUserScrolling = scrolling
            } else if (autoScrolling) {
                wasUserScrolling = false
            }
        }
    }

    LaunchedEffect(events.lastOrNull()?.seq, events.size) {
        if (events.isEmpty()) {
            previousCount = 0
            isPinnedToBottom = true
            return@LaunchedEffect
        }
        if (isPinnedToBottom && !listState.isScrollInProgress) {
            isAutoScrolling = true
            try {
                listState.scrollToItem(events.lastIndex)
            } finally {
                isAutoScrolling = false
            }
        }
        previousCount = events.size
    }

    val logWellBackground = if (palette.isDark) DarkLogWellBackground else palette.surface

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .then(
                if (isLandscape) {
                    Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))
                } else {
                    Modifier
                },
            ),
        contentAlignment = Alignment.TopCenter,
    ) {
        Column(
            modifier = Modifier
                .then(if (isLandscape) Modifier.widthIn(max = 580.dp) else Modifier)
                .fillMaxWidth()
                .then(
                    if (isLandscape) {
                        Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom))
                    } else {
                        Modifier.navigationBarsPadding()
                    },
                )
                .padding(horizontal = 16.dp)
                .padding(bottom = if (isLandscape) 14.dp else 24.dp),
        ) {
            SheetHeaderBar(
                title = strings.logsTitle,
                leadingLabel = if (copiedFeedback) strings.actionCopied else strings.logsCopyFull,
                leadingEnabled = !copying,
                onLeadingClick = {
                    copying = true
                    copyFailed = false
                    copyScope.launch {
                        try {
                            val text = withContext(Dispatchers.IO) {
                                runCatching { NativeEngine.consoleText() }.getOrDefault("")
                            }
                            copiedFeedback = text.isNotEmpty() && runCatching {
                                copyEngineLogsToClipboard(context, text, strings.logsClipboardLabel)
                            }.getOrDefault(false)
                            copyFailed = !copiedFeedback
                            if (copiedFeedback) copyTick++
                        } finally {
                            copying = false
                        }
                    }
                },
                onDismiss = onDismiss,
            )

            Spacer(Modifier.height(if (isLandscape) 8.dp else 12.dp))
            if (copyFailed) {
                Text(strings.logsCopyUnavailable, color = palette.inkSecondary)
                Spacer(Modifier.height(8.dp))
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f, fill = false)
                    .heightIn(
                        min = if (isLandscape) 100.dp else 140.dp,
                        max = if (isLandscape) 220.dp else 380.dp,
                    )
                    .clip(RoundedCornerShape(14.dp))
                    .background(logWellBackground)
                    .padding(if (isLandscape) 10.dp else 12.dp),
            ) {
                if (events.isEmpty()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .align(Alignment.Center)
                            .verticalScroll(rememberScrollState())
                            .padding(
                                vertical = if (isLandscape) 14.dp else 24.dp,
                                horizontal = 16.dp,
                            ),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text(
                            text = strings.logsEmptyTitle,
                            style = VdpiTextStyles.rowTitle.copy(fontWeight = FontWeight.Medium),
                            color = palette.inkPrimary,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = strings.logsEmptySubtitle,
                            style = VdpiTextStyles.caption,
                            color = palette.inkSecondary,
                            textAlign = TextAlign.Center,
                        )
                    }
                } else {
                    LazyColumn(
                        state = listState,
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        itemsIndexed(
                            items = events,
                            key = { idx, ev -> if (ev.seq > 0L) ev.seq else "${ev.tsMs}-${ev.tag}-$idx" },
                        ) { _, ev ->
                            EngineEventRow(event = ev)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun EngineEventRow(event: EngineEvent) {
    val palette = VdpiThemeTokens.palette
    val levelTag = formatLogLevelTag(event.level)
    val levelColor = when (event.level.lowercase(Locale.ROOT)) {
        "error", "err" -> palette.danger
        "warn", "warning" -> palette.warning
        else -> palette.inkSecondary
    }
    val line = remember(event, levelColor, palette.inkMuted, palette.inkPrimary) {
        buildAnnotatedString {
            withStyle(SpanStyle(color = palette.inkMuted)) {
                append(formatEventTime(event.tsMs))
                append(' ')
            }
            withStyle(SpanStyle(color = levelColor, fontWeight = FontWeight.Medium)) {
                append(levelTag)
                append(' ')
            }
            withStyle(SpanStyle(color = palette.inkPrimary)) {
                append('[')
                append(event.tag)
                append("] ")
                append(event.message)
            }
        }
    }
    Text(
        text = line,
        style = VdpiTextStyles.monoSmall.copy(
            fontFamily = GeistMono,
            fontSize = 12.sp,
            lineHeight = 18.sp,
            fontFeatureSettings = "tnum",
        ),
    )
}

internal fun isAlertLogLevel(level: String): Boolean =
    level.equals("error", ignoreCase = true) ||
        level.equals("err", ignoreCase = true) ||
        level.equals("warn", ignoreCase = true) ||
        level.equals("warning", ignoreCase = true)

private fun formatLogLevelTag(level: String): String = when (level.lowercase(Locale.ROOT)) {
    "error", "err" -> "[ERR]"
    "warn", "warning" -> "[WARN]"
    else -> "[INFO]"
}

private fun copyEngineLogsToClipboard(context: Context, text: String, label: String): Boolean {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return false
    val clip = ClipData.newPlainText(label, text)
    clip.description.extras = PersistableBundle().apply {
        putBoolean("android.content.extra.IS_SENSITIVE", true)
    }
    cm.setPrimaryClip(clip)
    return true
}
