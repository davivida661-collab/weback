package dev.bots.weback.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.Image
import androidx.core.content.edit
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.File
import dev.bots.weback.R
import dev.bots.weback.core.LedgerEntry
import dev.bots.weback.core.MatchResult
import dev.bots.weback.core.PixelGuidance
import dev.bots.weback.core.PixelSupport
import dev.bots.weback.core.Profile
import dev.bots.weback.core.ProfileCatalog
import dev.bots.weback.core.ProfileCatalogCodec
import dev.bots.weback.core.ProfileMatcher
import dev.bots.weback.data.Ledger
import dev.bots.weback.data.RemoteData
import dev.bots.weback.device.DeviceSnapshot
import dev.bots.weback.device.DeviceSnapshotReader
import dev.bots.weback.engine.RootRunner
import dev.bots.weback.framework.DeviceTarget
import dev.bots.weback.framework.GitHubSource
import dev.bots.weback.framework.MethodCatalog
import dev.bots.weback.framework.MethodCatalogCodec
import dev.bots.weback.framework.MethodRegistry
import dev.bots.weback.framework.MethodSpec
import dev.bots.weback.framework.OutcomeClassifier
import dev.bots.weback.framework.RootFramework
import dev.bots.weback.framework.TestOutcome
import dev.bots.weback.managers.InstalledManager
import dev.bots.weback.managers.SuManagers
import dev.bots.weback.transport.ShizukuGate
import dev.bots.weback.transport.ShizukuState
import dev.bots.weback.transport.ShizukuTransport
import rikka.shizuku.Shizuku

private val DarkScheme = darkColorScheme(
    primary = Color(0xFF7CFFB2),
    onPrimary = Color(0xFF04130A),
    background = Color(0xFF070B10),
    surface = Color(0xFF10161F),
    surfaceVariant = Color(0xFF172230),
    onSurface = Color(0xFFEAF2F8),
    onSurfaceVariant = Color(0xFF8FA3B8),
    error = Color(0xFFFF7A7A),
)

private val LightScheme = lightColorScheme(
    primary = Color(0xFF1F6F4A),
    onPrimary = Color(0xFFFFFFFF),
    background = Color(0xFFF4F7F5),
    surface = Color(0xFFFFFFFF),
    surfaceVariant = Color(0xFFE7EEE9),
    onSurface = Color(0xFF0B1B12),
    onSurfaceVariant = Color(0xFF4B5F55),
)

private val Amber = Color(0xFFF5B74A)
private val Mint = Color(0xFF7CFFB2)
private val Sky = Color(0xFF8AB4F8)
private val Red = Color(0xFFFF7A7A)

@Composable
fun WeBackTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) DarkScheme else LightScheme,
        content = content,
    )
}

@Composable
fun WeBackApp() {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("weback", Context.MODE_PRIVATE) }
    var showSplash by remember { mutableStateOf(!prefs.getBoolean("splash_seen", false)) }
    if (showSplash) {
        SplashScreen(onContinue = {
            prefs.edit { putBoolean("splash_seen", true) }
            showSplash = false
        })
        return
    }
    val device = remember { DeviceSnapshotReader.read() }
    var catalog by remember { mutableStateOf(loadBundledProfiles(context)) }
    var methodCatalog by remember { mutableStateOf(loadBundledMethods(context)) }
    var dataSource by remember { mutableStateOf("bundled") }
    LaunchedEffect(Unit) {
        Thread {
            val remoteMethods = RemoteData.fetch(GitHubSource.rawUrl("methods.json"))
                ?.let(MethodCatalogCodec::decode)
            val remoteProfiles = RemoteData.fetch(GitHubSource.rawUrl("profiles.json"))
                ?.let(ProfileCatalogCodec::decode)
            if (remoteMethods != null) {
                methodCatalog = remoteMethods
                dataSource = "github:${GitHubSource.DEFAULT_REPO}"
            }
            if (remoteProfiles != null) {
                catalog = remoteProfiles
            }
        }.start()
    }
    val match = remember(catalog, device) {
        catalog?.let {
            ProfileMatcher(it).match(
                device.kernelRelease,
                device.model,
                device.device,
                device.kernelVersion,
            )
        }
    }
    var pickedProfile by remember { mutableStateOf<Profile?>(null) }
    val effectiveMatch: MatchResult? = pickedProfile?.let {
        MatchResult.Match(it, "manual pick")
    } ?: match
    val plannedMethods = remember(effectiveMatch, methodCatalog) {
        when (effectiveMatch) {
            is MatchResult.Match -> RootFramework.plan(
                effectiveMatch.profile.methods,
                effectiveMatch.profile.verifiedMethods,
                catalog = methodCatalog,
            ).map { it.method.id }
            else -> methodCatalog.methods.map { it.id }
        }
    }
    var selectedMethod by remember(plannedMethods) {
        mutableStateOf(plannedMethods.firstOrNull() ?: "99491")
    }
    val profileId = (effectiveMatch as? MatchResult.Match)?.profile?.id
    val ledger = remember { Ledger(context) }
    var ledgerEntries by remember { mutableStateOf(ledger.load()) }
    val verifiedHere = ledgerEntries.any {
        it.verified && it.model == device.model && it.kernelRelease == device.kernelRelease
    }
    val verifiedForMethod = ledgerEntries.any {
        it.verified && it.model == device.model && it.kernelRelease == device.kernelRelease &&
            it.method == selectedMethod
    }
    // A manager counts as ready only when it ships libksud.so; otherwise
    // WeBack would patch the module for a manager that cannot stage ksud.
    val managers = remember { SuManagers.installed(context) }
    var shizukuState by remember {
        mutableStateOf(ShizukuGate.state())
    }
    var pixelGuidance by remember {
        mutableStateOf<PixelGuidance?>(null)
    }
    val currentBootId = remember {
        runCatching { File("/proc/sys/kernel/random/boot_id").readText().trim() }.getOrNull()
    }
    var reRootReminder by remember {
        mutableStateOf(prefs.getBoolean("re_root_reminder", true))
    }
    LaunchedEffect(shizukuState) {
        if (shizukuState == ShizukuState.GRANTED) {
            Thread {
                val transport = ShizukuTransport()
                val brand = transport.exec("getprop ro.product.brand").stdout.trim()
                val model = transport.exec("getprop ro.product.model").stdout.trim()
                val flashLocked = transport.exec("getprop ro.boot.flash.locked").stdout.trim()
                val verifiedBoot = transport.exec("getprop ro.boot.verifiedbootstate").stdout.trim()
                pixelGuidance = PixelSupport.guidance(model, brand, flashLocked, verifiedBoot)
            }.start()
        } else {
            pixelGuidance = null
        }
    }
    var rootRunning by remember { mutableStateOf(false) }
    var rootLog by remember { mutableStateOf("") }
    var rootCheck by remember { mutableStateOf("") }
    var rootChecking by remember { mutableStateOf(false) }
    var rootLive by remember { mutableStateOf(false) }
    var rootStage by remember { mutableStateOf("") }
    LaunchedEffect(shizukuState) {
        if (shizukuState == ShizukuState.GRANTED && !rootLive) {
            Thread {
                val probe = runCatching { ShizukuTransport().exec("su -c id", 10_000) }.getOrNull()
                if (probe != null && !probe.timedOut && probe.exitCode == 0 &&
                    probe.stdout.contains("uid=0")
                ) {
                    rootLive = true
                    rootCheck = checkSuId()
                }
            }.start()
        }
    }
    var rebootMessage by remember { mutableStateOf("") }
    var tabIndex by remember { mutableStateOf(0) }
    var showRunConfirm by remember { mutableStateOf(false) }
    var showLogDialog by remember { mutableStateOf(false) }
    var showPicker by remember { mutableStateOf(false) }
    val rootOutcome = OutcomeClassifier.classify(rootLog)
    val methodSpec = methodCatalog.byId(selectedMethod)
    val target = DeviceTarget(
        model = device.model,
        device = device.device,
        kernelRelease = device.kernelRelease,
        kernelVersion = device.kernelVersion,
        android = device.android,
        sdk = device.sdk,
        fingerprint = device.fingerprint,
        profileId = profileId,
        managerPackage = managers.firstOrNull()?.packageName,
        shizukuGranted = shizukuState == ShizukuState.GRANTED,
    )
    val preflightIssues = methodSpec?.let { RootFramework.preflight(target, it) }.orEmpty()
    val preflightClear = preflightIssues.isEmpty() && rootOutcome != TestOutcome.PARKED
    val canRun = profileId != null &&
        managers.isNotEmpty() &&
        shizukuState == ShizukuState.GRANTED &&
        methodSpec?.verified == true &&
        preflightClear
    val rebootedSinceRoot = reRootReminder &&
        rootOutcome != TestOutcome.ROOTED &&
        currentBootId != null &&
        prefs.getString("last_root_boot_id", null)?.let { it != currentBootId } == true
    val nextStep = when {
        rootRunning -> "Running. Wait for the log to finish."
        shizukuState == ShizukuState.NOT_RUNNING ->
            "Start Shizuku, then request permission."
        shizukuState == ShizukuState.NOT_GRANTED ->
            "Tap Request Shizuku permission and allow it."
        managers.isEmpty() -> "Install KernelSU or OneSU manager first."
        profileId == null && pixelGuidance != null ->
            "Pixel with unlocked bootloader: no exploit needed. Flash root from a PC, see the Pixel card."
        profileId == null -> "No exact profile match. Do not run yet."
        methodSpec?.verified != true -> "Select a method with public evidence."
        rootOutcome == TestOutcome.PARKED -> "PARKED=1. Reboot the phone before another run."
        rootLive -> "Root is live. Verify with su -c id, then share the log."
        rootOutcome == TestOutcome.ROOTED -> "Root done. Verify with su -c id, then share the log."
        rootOutcome == TestOutcome.FAILED -> "Failed. Open Details to read the reason and log."
        preflightIssues.isNotEmpty() ->
            "Blocked: ${preflightIssues.first()}. Fix it, then tap ROOT NOW."
        rebootedSinceRoot -> "Phone rebooted since the last root. Tap ROOT NOW to get root back for this boot."
        else -> "Tap ROOT NOW and wait for the log."
    }
    val performRoot: () -> Unit = {
        val state = ShizukuGate.state()
        shizukuState = state
        when (state) {
            ShizukuState.NOT_RUNNING -> {
                rootLog = "Shizuku is not running. Start Shizuku first, then tap ROOT NOW again."
            }
            ShizukuState.NOT_GRANTED -> {
                ShizukuGate.requestPermission()
                shizukuState = ShizukuGate.state()
                rootLog = "Shizuku permission requested. Grant it, then tap ROOT NOW again."
            }
            ShizukuState.GRANTED -> {
                rootRunning = true
                rootStage = "Deploying assets..."
                rootLog = "deploying and running $selectedMethod..."
                Thread {
                    val log = runCatching {
                        RootRunner.deployAndRun(
                            context,
                            ShizukuTransport(),
                            selectedMethod,
                            methodSpec?.runner ?: "run.sh",
                            methodSpec?.engineMode() ?: selectedMethod,
                            methodSpec = methodSpec,
                            profile = (effectiveMatch as? MatchResult.Match)?.profile,
                            onStage = { rootStage = it },
                        )
                    }.getOrElse { "error: $it" }
                    rootLog = log
                    val outcomeEnum = OutcomeClassifier.classify(log)
                    if (outcomeEnum == TestOutcome.ROOTED) {
                        rootLive = true
                        rootCheck = checkSuId()
                        currentBootId?.let {
                            prefs.edit { putString("last_root_boot_id", it) }
                        }
                    }
                    val outcome = outcomeEnum.id
                    if (outcome != "unknown") {
                        ledger.record(
                            LedgerEntry(
                                model = device.model,
                                device = device.device,
                                kernelRelease = device.kernelRelease,
                                profileId = profileId,
                                method = selectedMethod,
                                outcome = outcome,
                                verified = false,
                                timestamp = System.currentTimeMillis(),
                                note = OutcomeClassifier.failureReason(log),
                            )
                        )
                        ledgerEntries = ledger.load()
                    }
                    rootRunning = false
                }.start()
            }
        }
    }

    val verifyRoot: () -> Unit = {
        rootChecking = true
        Thread {
            rootCheck = checkSuId()
            rootChecking = false
        }.start()
    }

    val rebootPhone: () -> Unit = {
        rebootMessage = "Requesting reboot..."
        Thread {
            val result = runCatching { ShizukuTransport().exec("reboot", 5_000) }.getOrNull()
            rebootMessage = when {
                result == null -> "reboot failed"
                result.timedOut -> "reboot requested"
                result.exitCode == 0 -> "reboot requested"
                else -> "reboot exit ${result.exitCode}: ${result.stderr.trim()}"
            }
        }.start()
    }

    LaunchedEffect(shizukuState, rootRunning) {
        if (shizukuState != ShizukuState.GRANTED) {
            rootLive = false
            return@LaunchedEffect
        }
        while (true) {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ShizukuTransport().exec(
                        "grep -q '^kernelsu ' /proc/modules && echo live || echo none",
                        5_000,
                    )
                }.getOrNull()
            }
            rootLive = result?.stdout?.trim() == "live"
            delay(4_000)
        }
    }

    DisposableEffect(Unit) {
        val listener = Shizuku.OnRequestPermissionResultListener { _, _ ->
            shizukuState = ShizukuGate.state()
        }
        Shizuku.addRequestPermissionResultListener(listener)
        // Track the Shizuku server lifecycle so the readiness chip updates live
        // instead of waiting for the next button tap or an app relaunch.
        val onBinderReceived = Shizuku.OnBinderReceivedListener {
            shizukuState = ShizukuGate.state()
        }
        val onBinderDead = Shizuku.OnBinderDeadListener {
            shizukuState = runCatching { ShizukuGate.state() }.getOrDefault(ShizukuState.NOT_RUNNING)
        }
        runCatching { Shizuku.addBinderReceivedListener(onBinderReceived) }
        runCatching { Shizuku.addBinderDeadListener(onBinderDead) }
        onDispose {
            Shizuku.removeRequestPermissionResultListener(listener)
            runCatching { Shizuku.removeBinderReceivedListener(onBinderReceived) }
            runCatching { Shizuku.removeBinderDeadListener(onBinderDead) }
        }
    }

    // Safety net: if the binder listeners miss a transition (provider not bound
    // yet, server started via adb), re-check periodically while not granted.
    LaunchedEffect(shizukuState) {
        while (shizukuState != ShizukuState.GRANTED) {
            delay(2_000)
            shizukuState = ShizukuGate.state()
        }
    }

    Scaffold(containerColor = Color(0xFF070B10)) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(
                    Brush.verticalGradient(
                        listOf(Color(0xFF070B10), Color(0xFF0B1622))
                    )
                )
                .padding(padding)
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                PrimaryTabRow(
                    selectedTabIndex = tabIndex,
                    containerColor = Color(0xFF10161F),
                ) {
                    Tab(
                        selected = tabIndex == 0,
                        onClick = { tabIndex = 0 },
                        text = { Text("Root") },
                    )
                    Tab(
                        selected = tabIndex == 1,
                        onClick = { tabIndex = 1 },
                        text = { Text("Details") },
                    )
                }
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 18.dp, vertical = 14.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                        if (tabIndex == 0) {
                            HeaderCard(
                                verified = verifiedHere,
                                rootLive = rootLive,
                                model = device.model,
                                profileId = profileId,
                                method = selectedMethod,
                                dataSource = dataSource,
                            )
                            ReadinessStrip(
                                shizukuState = shizukuState,
                                managers = managers,
                                profileId = profileId,
                                rootLive = rootLive,
                                onClick = { tabIndex = 1 },
                            )
                            if (plannedMethods.size > 1) {
                                MethodChoiceCard(
                                    methods = plannedMethods.mapNotNull { methodCatalog.byId(it) },
                                    selected = selectedMethod,
                                    running = rootRunning,
                                    verifiedFor = { id ->
                                        ledgerEntries.any {
                                            it.verified && it.model == device.model &&
                                                it.kernelRelease == device.kernelRelease &&
                                                it.method == id
                                        }
                                    },
                                    onSelect = { if (!rootRunning) selectedMethod = it },
                                )
                            }
                            PrimaryActionCard(
                                nextStep = nextStep,
                                canRun = canRun,
                                running = rootRunning,
                                verified = verifiedForMethod,
                                rootLive = rootLive,
                                shizukuState = shizukuState,
                                managers = managers,
                                profileId = profileId,
                                rootOutcome = rootOutcome,
                                rootStage = rootStage,
                                rebootMessage = rebootMessage,
                                onReboot = rebootPhone,
                                onRequestPermission = {
                                    ShizukuGate.requestPermission()
                                    shizukuState = ShizukuGate.state()
                                },
                                onRoot = { showRunConfirm = true },
                            )
                            pixelGuidance?.let {
                                PixelCard(it)
                            }
                            if (rootLog.isNotEmpty()) {
                                ResultCard(
                                    outcome = rootOutcome,
                                    log = rootLog,
                                    method = selectedMethod,
                                    model = device.model,
                                    rootCheck = rootCheck,
                                    rootChecking = rootChecking,
                                    onVerifyRoot = verifyRoot,
                                    onShareLog = { shareLog(context, rootLog) },
                                    onOpenLog = { showLogDialog = true },
                                    onOpenDetails = { tabIndex = 1 },
                                )
                                NextStepsCard(
                                    outcome = rootOutcome,
                                    rootCheck = rootCheck,
                                    rootRunning = rootRunning,
                                )
                            }
                            Text(
                                "May brick your phone. One victim per boot. Root is not persistent.",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        } else {
                            DiagnosticsCard(
                                shizukuState = shizukuState,
                                managers = managers,
                                profileId = profileId,
                                method = selectedMethod,
                                rootOutcome = rootOutcome,
                                rootLive = rootLive,
                            )
                            PersistenceCard(
                                reminder = reRootReminder,
                                onToggle = {
                                    reRootReminder = it
                                    prefs.edit { putBoolean("re_root_reminder", it) }
                                },
                            )
                            HowItWorksCard()
                            CommunityCard()
                            WhyCard()
                            EnvironmentCard(
                                shizukuState = shizukuState,
                                managers = managers,
                                onRequestPermission = {
                                    ShizukuGate.requestPermission()
                                    shizukuState = ShizukuGate.state()
                                },
                            )
                            RootCard(
                                verified = verifiedForMethod,
                                method = selectedMethod,
                                methods = plannedMethods,
                                methodSpec = methodSpec,
                                preflightIssues = preflightIssues,
                                running = rootRunning,
                                showAdvanced = true,
                                log = rootLog,
                                onSelectMethod = { if (!rootRunning) selectedMethod = it },
                                onShareLog = { shareLog(context, rootLog) },
                                onOpenLog = { showLogDialog = true },
                            )
                            LedgerCard(
                                entries = ledgerEntries,
                                verifiedHere = verifiedHere,
                                onShare = { shareLedger(context, ledgerEntries) },
                            )
                            DeviceCard(device)
                            ProfileCard(effectiveMatch, verifiedHere, onPick = { showPicker = true })
                        }
                        Spacer(Modifier.height(10.dp))
                    }
                }
            }
            if (showRunConfirm) {
                RunConfirmDialog(
                    deviceModel = device.model,
                    method = selectedMethod,
                    onConfirm = {
                        showRunConfirm = false
                        performRoot()
                    },
                    onDismiss = { showRunConfirm = false },
                )
            }
            if (showLogDialog) {
                LogDialog(log = rootLog, onDismiss = { showLogDialog = false })
            }
            if (showPicker) {
                ProfilePickerDialog(
                    catalog = catalog,
                    currentProfileId = profileId,
                    deviceRelease = device.kernelRelease,
                    deviceModel = device.model,
                    onSelect = {
                        pickedProfile = it
                        showPicker = false
                    },
                    onDismiss = { showPicker = false },
                )
            }
        }
    }
}

@Composable
internal fun ProfilePickerDialog(
    catalog: ProfileCatalog?,
    currentProfileId: String?,
    deviceRelease: String,
    deviceModel: String,
    onSelect: (Profile) -> Unit,
    onDismiss: () -> Unit,
) {
    var query by remember { mutableStateOf("") }
    var pending by remember { mutableStateOf<Profile?>(null) }
    val profiles = catalog?.profiles.orEmpty()
    val filtered = profiles.filter { profile ->
        val q = query.trim()
        q.isEmpty() || profile.id.contains(q, true) || profile.release.contains(q, true) ||
            profile.models.any { it.contains(q, true) } ||
            (profile.family ?: "").contains(q, true)
    }
    val groups = filtered.groupBy { it.family ?: "Other" }.toSortedMap()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Pick profile") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    label = { Text("Search id, release, model, family") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Column(
                    modifier = Modifier
                        .heightIn(max = 420.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    groups.forEach { (family, list) ->
                        Text(
                            family,
                            style = MaterialTheme.typography.labelSmall,
                            color = Mint,
                            fontWeight = FontWeight.Bold,
                        )
                        list.forEach { profile ->
                            val active = profile.id == currentProfileId
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("profile-${profile.id}")
                                    .background(
                                        if (active) Color(0xFF172230) else MaterialTheme.colorScheme.surfaceVariant,
                                        RoundedCornerShape(10.dp),
                                    )
                                    .clickable { pending = profile }
                                    .padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        profile.id,
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    if (profile.beta != null) StatusPill("NEW", Sky)
                                    if (profile.verified) StatusPill("VERIFIED", Mint)
                                    else StatusPill("UNTESTED", Amber)
                                    if (profile.tablet) StatusPill("TABLET", Sky)
                                }
                                Text(
                                    profile.release,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    profile.models.joinToString(", ").ifEmpty { "no models" },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    "methods: " + profile.methods.joinToString(", ").ifEmpty { "none" },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                    if (filtered.isEmpty()) {
                        Text("No profiles match.", style = MaterialTheme.typography.bodySmall, color = Amber)
                    }
                }
            }
        },
        confirmButton = {
            Button(onClick = onDismiss) {
                Text("Close")
            }
        },
    )
    pending?.let { profile ->
        val mismatch = profile.release.trim() != deviceRelease.trim()
        AlertDialog(
            onDismissRequest = { pending = null },
            title = { Text(if (mismatch) "Profile mismatch" else "Use profile") },
            text = {
                Text(
                    if (mismatch) {
                        "This profile is for ${profile.release}. Your device reports " +
                            "$deviceRelease ($deviceModel). Using it may brick your phone."
                    } else {
                        "Use ${profile.id} for ${profile.release}."
                    },
                )
            },
            confirmButton = {
                Button(onClick = {
                    pending = null
                    onSelect(profile)
                }) {
                    Text("Use anyway")
                }
            },
            dismissButton = {
                Button(onClick = { pending = null }) {
                    Text("Cancel")
                }
            },
        )
    }
}

@Composable
internal fun LogDialog(log: String, onDismiss: () -> Unit) {
    val context = LocalContext.current
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Log") },
        text = {
            Text(
                log,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.verticalScroll(rememberScrollState()),
            )
        },
        confirmButton = {
            Button(onClick = onDismiss) {
                Text("Close")
            }
        },
        dismissButton = {
            Button(onClick = { copyLog(context, log) }) {
                Text("Copy")
            }
        },
    )
}

@Composable
internal fun RunConfirmDialog(
    deviceModel: String,
    method: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Before you root") },
        text = {
            Text(
                "Device $deviceModel. Method $method. " +
                    "This may brick your phone, bootloop, panic, or lose data. " +
                    "You are responsible for your device and data. By continuing " +
                    "you release all liability from the authors and maintainers. " +
                    "One victim per boot. Root is not persistent across reboot.",
            )
        },
        confirmButton = {
            Button(onClick = onConfirm) {
                Text("I accept and run now")
            }
        },
        dismissButton = {
            Button(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}

@Composable
private fun SplashScreen(onContinue: () -> Unit) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(listOf(Color(0xFF0B1622), Color(0xFF070B10)))
            )
            .padding(28.dp),
        contentAlignment = Alignment.Center,
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(18.dp),
            modifier = Modifier.verticalScroll(rememberScrollState()),
        ) {
            Image(
                painter = painterResource(R.drawable.splash_art),
                contentDescription = "WeBack splash art",
                modifier = Modifier
                    .fillMaxWidth()
                    .height(180.dp)
                    .clip(RoundedCornerShape(20.dp)),
                contentScale = ContentScale.Crop,
            )
            Text("WeBack", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold)
            Text(
                "by botsOne",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            Text("Why I built this", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text(
                "Rooting felt dead. AI made the research loop fast again. I think rooting can make a comeback, so I built WeBack as an open framework for multiple devices, exploits, CVEs, and PoCs. One clear button, readable logs, and a test ledger that only claims what is verified. Built as a community effort: add a device, method, or verified log without rewriting the app.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                "This is a new app. We've got root on the S26 models and we're working on more. It's open source and I need help.",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Button(
                onClick = onContinue,
                modifier = Modifier.fillMaxWidth().height(56.dp),
                shape = RoundedCornerShape(16.dp),
            ) {
                Text("Continue", fontWeight = FontWeight.Bold, fontSize = 16.sp)
            }
        }
    }
}

@Composable
private fun HeaderCard(
    verified: Boolean,
    rootLive: Boolean,
    model: String,
    profileId: String?,
    method: String,
    dataSource: String,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, Color(0x18FFFFFF), RoundedCornerShape(18.dp)),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Image(
                        painter = painterResource(R.drawable.ic_launcher),
                        contentDescription = "WeBack icon",
                        modifier = Modifier
                            .size(44.dp)
                            .clip(RoundedCornerShape(12.dp)),
                        contentScale = ContentScale.Crop,
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("WeBack", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                        Text(
                            "by botsOne",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                StatusPill(
                    when {
                        rootLive -> "ROOT LIVE"
                        verified -> "VERIFIED"
                        else -> "UNTESTED"
                    },
                    when {
                        rootLive -> Mint
                        verified -> Mint
                        else -> Amber
                    },
                )
            }
            Text(
                "$model  ${profileId ?: "no profile"}",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                "method $method  data $dataSource",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun HeroCard(
    verified: Boolean,
    model: String,
    profileId: String?,
    method: String,
    dataSource: String,
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .background(
                Brush.linearGradient(listOf(Color(0xFF17242F), Color(0xFF0D1A24))),
                RoundedCornerShape(28.dp),
            )
            .border(1.dp, Color(0x22FFFFFF), RoundedCornerShape(28.dp))
            .padding(22.dp),
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text("WeBack", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold)
                    Text(
                        "root access framework for Android devices",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        "by botsOne",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                StatusPill(
                    if (verified) "VERIFIED" else "UNTESTED",
                    if (verified) Mint else Amber,
                )
            }
            Text(
                "$model  ${profileId ?: "no profile"}",
                style = MaterialTheme.typography.bodyMedium,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                "method $method",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                "data $dataSource",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
internal fun PrimaryActionCard(
    nextStep: String,
    canRun: Boolean,
    running: Boolean,
    verified: Boolean,
    rootLive: Boolean,
    shizukuState: ShizukuState,
    managers: List<InstalledManager>,
    profileId: String?,
    rootOutcome: TestOutcome,
    rootStage: String,
    rebootMessage: String,
    onReboot: () -> Unit,
    onRequestPermission: () -> Unit,
    onRoot: () -> Unit,
) {
    val parked = rootOutcome == TestOutcome.PARKED
    SectionCard(
        "Root",
        subtitle = "One tap",
        badge = when {
            parked -> "REBOOT"
            running -> "RUNNING"
            canRun -> "READY"
            else -> "WAITING"
        },
        badgeColor = when {
            parked -> Amber
            running -> Sky
            canRun -> Mint
            else -> Amber
        },
    ) {
        Text(
            "NEXT STEP",
            style = MaterialTheme.typography.labelSmall,
            color = Mint,
            fontWeight = FontWeight.Bold,
        )
        Text(
            nextStep,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
        )
        if (running && rootStage.isNotEmpty()) {
            Text(
                rootStage,
                style = MaterialTheme.typography.bodySmall,
                color = Sky,
                fontWeight = FontWeight.SemiBold,
            )
        }
        if (parked) {
            Button(
                onClick = onReboot,
                modifier = Modifier.fillMaxWidth().height(56.dp),
                shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = Amber,
                    contentColor = Color(0xFF04130A),
                ),
            ) {
                Text("Reboot phone", fontWeight = FontWeight.Bold, fontSize = 16.sp)
            }
            if (rebootMessage.isNotEmpty()) {
                Text(
                    rebootMessage,
                    style = MaterialTheme.typography.bodySmall,
                    color = Amber,
                )
            }
        } else when {
            shizukuState == ShizukuState.NOT_GRANTED -> Button(
                onClick = onRequestPermission,
                modifier = Modifier.fillMaxWidth().height(54.dp),
                shape = RoundedCornerShape(16.dp),
            ) {
                Text("Request Shizuku permission", fontWeight = FontWeight.Bold, fontSize = 15.sp)
            }
            shizukuState == ShizukuState.NOT_RUNNING -> Text(
                "Start Shizuku first, then come back.",
                style = MaterialTheme.typography.bodySmall,
                color = Amber,
            )
            managers.isEmpty() -> Text(
                "Install KernelSU or OneSU manager first.",
                style = MaterialTheme.typography.bodySmall,
                color = Amber,
            )
            profileId == null -> Text(
                "No exact profile match. Do not run yet.",
                style = MaterialTheme.typography.bodySmall,
                color = Amber,
            )
            rootLive -> Text(
                "ROOT LIVE",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = Mint,
            )
            else -> Button(
                enabled = canRun && !running,
                modifier = Modifier.fillMaxWidth().height(64.dp),
                shape = RoundedCornerShape(18.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (verified) Mint else Amber,
                    contentColor = Color(0xFF04130A),
                ),
                onClick = onRoot,
            ) {
                Text(
                    if (running) "Running..."
                    else if (verified) "ROOT NOW"
                    else "TEST ROOT NOW",
                    fontWeight = FontWeight.Bold,
                    fontSize = 17.sp,
                )
            }
        }
    }
}

@Composable
private fun ReadinessCard(
    profileId: String?,
    shizukuState: ShizukuState,
    managers: List<InstalledManager>,
    liabilityAccepted: Boolean,
) {
    val shizukuGranted = shizukuState == ShizukuState.GRANTED
    val managerReady = managers.isNotEmpty()
    val profileReady = profileId != null
    val done = listOf(shizukuGranted, managerReady, profileReady, liabilityAccepted).count { it }
    SectionCard(
        "Readiness",
        subtitle = "What is needed",
        badge = "$done/4 READY",
        badgeColor = if (done == 4) Mint else Amber,
    ) {
        ChecklistRow(
            "Shizuku",
            shizukuGranted,
            shizukuState.name.replace('_', ' '),
        )
        ChecklistRow(
            "Manager",
            managerReady,
            managers.joinToString(", ") { it.label }.ifEmpty { "not installed" },
        )
        ChecklistRow(
            "Profile",
            profileReady,
            profileId ?: "no exact match",
        )
        ChecklistRow(
            "Liability",
            liabilityAccepted,
            if (liabilityAccepted) "accepted" else "pending",
        )
    }
}

@Composable
internal fun ResultCard(
    outcome: TestOutcome,
    log: String,
    method: String,
    model: String,
    rootCheck: String,
    rootChecking: Boolean,
    onVerifyRoot: () -> Unit,
    onShareLog: () -> Unit,
    onOpenLog: () -> Unit,
    onOpenDetails: () -> Unit,
) {
    val failure = OutcomeClassifier.failureReason(log)
    val text = when (outcome) {
        TestOutcome.ROOTED -> "Rooted. The exploit finished and root is active."
        TestOutcome.PARKED -> "PARKED=1. Reboot before another run."
        TestOutcome.FAILED -> "Failed. ${failure ?: "See the log for details."}"
        else -> if (log.contains("deploying and running")) "Running..." else "No clear result yet."
    }
    val color = when (outcome) {
        TestOutcome.ROOTED -> Mint
        TestOutcome.PARKED -> Amber
        TestOutcome.FAILED -> Red
        else -> Sky
    }
    val rootDone = outcome == TestOutcome.ROOTED
    val suInLog = log.contains("uid=0(root)")
    val suInCheck = rootCheck.contains("uid=0(root)")
    val selinux = log.contains("selinux enforcing restored") || rootCheck.contains("enforcing")
    val moduleLive = log.contains("module live")
    SectionCard(
        "Result",
        subtitle = "Last run",
        badge = outcome.id.uppercase(),
        badgeColor = color,
    ) {
        Text(
            text,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
        )
        InfoLine("DEVICE", model)
        InfoLine("METHOD", method, mono = true)
        ChecklistRow(
            "Exploit finished",
            rootDone,
            when (outcome) {
                TestOutcome.ROOTED -> "ROOT DONE"
                TestOutcome.FAILED -> failure ?: "FAIL"
                TestOutcome.PARKED -> "PARKED=1"
                else -> "waiting"
            },
        )
        ChecklistRow(
            "su usable",
            suInLog || suInCheck,
            when {
                suInCheck -> rootCheck
                suInLog -> "uid=0(root) in log"
                else -> "not checked"
            },
        )
        ChecklistRow(
            "SELinux enforcing",
            selinux,
            if (selinux) "restored" else "not confirmed",
        )
        ChecklistRow(
            "KernelSU module live",
            moduleLive,
            if (moduleLive) "live" else "not confirmed",
        )
        RootCheckRow(checking = rootChecking, result = rootCheck)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            val verifyContainer = when {
                rootChecking -> Sky
                rootCheck.contains("uid=0(root)") -> Mint
                rootCheck.isNotEmpty() -> Red
                else -> MaterialTheme.colorScheme.primary
            }
            Button(
                onClick = onVerifyRoot,
                enabled = !rootChecking,
                colors = ButtonDefaults.buttonColors(
                    containerColor = verifyContainer,
                    contentColor = Color(0xFF04130A),
                ),
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
            ) {
                Text(if (rootChecking) "Checking..." else "Verify root")
            }
            Button(
                onClick = onShareLog,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
            ) {
                Text("Share log")
            }
            Button(
                onClick = onOpenLog,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
            ) {
                Text("Open log")
            }
        }
        Button(
            onClick = onOpenDetails,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp),
        ) {
            Text("Open Details")
        }
    }
}

@Composable
private fun NextStepsCard(
    outcome: TestOutcome,
    rootCheck: String,
    rootRunning: Boolean,
) {
    val steps = when (outcome) {
        TestOutcome.ROOTED -> listOf(
            "Verify root" to if (rootCheck.contains("uid=0(root)")) {
                "Done: su -c id returned uid=0(root)."
            } else {
                "Tap Verify root, or run su -c id in a terminal."
            },
            "App grants" to "After a soft reboot, apps lose root until re-granted. " +
                "Open the KernelSU manager Superuser list and re-enable apps that need root.",
            "Share evidence" to "Tap Share log and keep the output.",
            "Reboot note" to "Root is not persistent. After reboot, run ROOT NOW again.",
        )
        TestOutcome.PARKED -> listOf(
            "Reboot now" to "Reboot the phone before another run.",
            "Do not retry" to "One victim per boot. Do not run another method this boot.",
            "After reboot" to "Tap ROOT NOW and wait for the log.",
        )
        TestOutcome.FAILED -> listOf(
            "Read the reason" to "Open Details and check the FAIL= line.",
            "Share log" to "Tap Share log so the failure can be diagnosed.",
            "Retry safely" to "Fix the issue, reboot if needed, then run again.",
        )
        else -> listOf(
            "Wait" to if (rootRunning) "The run is still in progress." else "The log did not contain a clear verdict.",
            "Open Details" to "Read the raw log for the full output.",
            "Share log" to "Tap Share log if the result stays unclear.",
        )
    }
    val color = when (outcome) {
        TestOutcome.ROOTED -> Mint
        TestOutcome.PARKED -> Amber
        TestOutcome.FAILED -> Red
        else -> Sky
    }
    SectionCard(
        "Next steps",
        subtitle = "What to do now",
        badge = "NEXT",
        badgeColor = color,
    ) {
        steps.forEachIndexed { index, (title, detail) ->
            NumberedStep(index + 1, title, detail)
        }
    }
}

@Composable
private fun NumberedStep(number: Int, title: String, detail: String) {
    Row(
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            "$number.",
            fontFamily = FontFamily.Monospace,
            color = Mint,
            fontWeight = FontWeight.Bold,
            fontSize = 13.sp,
        )
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                detail,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun NextStepCard(next: String) {
    SectionCard(
        "Next step",
        subtitle = "Do this now",
        badge = "GUIDE",
        badgeColor = Mint,
    ) {
        Text(
            next,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
        )
    }
}

@Composable
private fun QuickStartCard() {
    SectionCard(
        "Quick start",
        subtitle = "New here? Do these in order",
        badge = "NOOB GUIDE",
        badgeColor = Sky,
    ) {
        Text(
            "1. Start Shizuku and grant WeBack permission.\n" +
                "2. Install KernelSU or OneSU manager.\n" +
                "3. Accept the novel tester notice.\n" +
                "4. Tap ROOT NOW or TEST ROOT NOW.\n" +
                "5. If PARKED=1, reboot before trying again.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun WorkflowCard(
    device: DeviceSnapshot,
    profileId: String?,
    shizukuState: ShizukuState,
    managers: List<InstalledManager>,
    method: String,
    methodSpec: MethodSpec?,
    liabilityAccepted: Boolean,
    preflightClear: Boolean,
    rootRunning: Boolean,
    rootOutcome: TestOutcome,
    verifiedForMethod: Boolean,
    ledgerEntries: List<LedgerEntry>,
) {
    val shizukuGranted = shizukuState == ShizukuState.GRANTED
    val managerReady = managers.isNotEmpty()
    val methodReady = methodSpec != null
    val rootDone = rootOutcome == TestOutcome.ROOTED
    val ledgerDone = ledgerEntries.isNotEmpty()
    val doneCount = listOf(
        true,
        profileId != null,
        shizukuGranted,
        managerReady,
        methodReady,
        liabilityAccepted,
        rootDone,
        verifiedForMethod,
        ledgerDone,
        preflightClear,
    ).count { it }
    SectionCard(
        "Workflow",
        subtitle = "Checklist before you run",
        badge = "$doneCount/10 DONE",
        badgeColor = if (doneCount == 10) Mint else Amber,
    ) {
        ChecklistRow("1. Device snapshot", true, "${device.model} / ${device.device}")
        ChecklistRow("2. Profile match", profileId != null, profileId ?: "no profile")
        ChecklistRow(
            "3. Shizuku grant",
            shizukuGranted,
            shizukuState.name.replace('_', ' '),
        )
        ChecklistRow(
            "4. Manager",
            managerReady,
            managers.joinToString(", ") { it.label }.ifEmpty { "not installed" },
        )
        ChecklistRow(
            "5. Method selected",
            methodReady,
            "$method ${methodSpec?.label ?: "unknown"}",
        )
        ChecklistRow(
            "6. Liability accepted",
            liabilityAccepted,
            if (liabilityAccepted) "novel tester notice accepted" else "novel tester notice pending",
        )
        ChecklistRow(
            "7. Run root",
            rootDone || rootRunning,
            if (rootRunning) "running" else rootOutcome.id,
        )
        ChecklistRow(
            "8. Verification",
            verifiedForMethod,
            if (verifiedForMethod) "verified on this device" else "pending",
        )
        ChecklistRow(
            "9. Ledger",
            ledgerDone,
            "${ledgerEntries.size} entries",
        )
        ChecklistRow(
            "10. Preflight clear",
            preflightClear,
            if (rootOutcome == TestOutcome.PARKED) {
                "PARKED=1: reboot before another run"
            } else {
                "all checks pass"
            },
        )
    }
}

private data class RootCheckState(
    val mark: String,
    val color: Color,
    val detail: String,
)

@Composable
private fun RootCheckRow(checking: Boolean, result: String) {
    val state = when {
        checking -> RootCheckState("[~]", Sky, "running su -c id ...")
        result.contains("uid=0(root)") -> RootCheckState("[x]", Mint, result)
        result.isNotEmpty() -> RootCheckState("[-]", Red, result)
        else -> RootCheckState("[ ]", Amber, "not checked yet")
    }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            state.mark,
            fontFamily = FontFamily.Monospace,
            color = state.color,
            fontWeight = FontWeight.Bold,
            fontSize = 13.sp,
        )
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                "ROOT CHECK",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = state.color,
            )
            Text(
                state.detail,
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun ChecklistRow(title: String, done: Boolean, detail: String) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            if (done) "[x]" else "[ ]",
            fontFamily = FontFamily.Monospace,
            color = if (done) Mint else Amber,
            fontWeight = FontWeight.Bold,
            fontSize = 13.sp,
        )
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                detail,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun DeviceCard(device: DeviceSnapshot) {
    SectionCard("Device", subtitle = "Current Android build") {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatTile("MODEL", device.model, Modifier.weight(1f))
            StatTile("DEVICE", device.device, Modifier.weight(1f))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatTile("ANDROID", device.android, Modifier.weight(1f))
            StatTile("SDK", device.sdk.toString(), Modifier.weight(1f))
        }
        InfoLine("KERNEL RELEASE", device.kernelRelease, mono = true)
        InfoLine("KERNEL VERSION", device.kernelVersion ?: "unknown", mono = true)
        InfoLine("FINGERPRINT", device.fingerprint, mono = true)
    }
}

@Composable
private fun ProfileCard(match: MatchResult?, verifiedHere: Boolean, onPick: () -> Unit) {
    SectionCard(
        "Profile",
        subtitle = "Matched against bundled catalog",
        badge = if (verifiedHere) "VERIFIED HERE" else "UNTESTED HERE",
        badgeColor = if (verifiedHere) Mint else Amber,
    ) {
        when (match) {
            null -> InfoLine("CATALOG", "asset missing")
            is MatchResult.Match -> {
                InfoLine("PROFILE", match.profile.id, mono = true)
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    StatTile("FAMILY", match.profile.family ?: "?", Modifier.weight(1f))
                    StatTile("TABLET", if (match.profile.tablet) "yes" else "no", Modifier.weight(1f))
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MethodChip("98260", "98260" in match.profile.methods)
                    MethodChip("99491", "99491" in match.profile.methods)
                }
                InfoLine(
                    "REFERENCE VERIFIED",
                    match.profile.verifiedMethods.joinToString(", ").ifEmpty { "none" },
                    mono = true,
                )
                InfoLine("STATUS", if (verifiedHere) "Verified on this device" else "Untested on this device")
                InfoLine("REASON", match.reason)
                match.profile.note?.let { InfoLine("NOTE", it) }
            }
            is MatchResult.Ambiguous -> InfoLine(
                "PROFILE",
                "ambiguous (${match.candidates.size} candidates)",
            )
            is MatchResult.NoMatch -> InfoLine("PROFILE", match.reason)
        }
        Button(
            onClick = onPick,
            shape = RoundedCornerShape(12.dp),
        ) {
            Text("Pick profile")
        }
    }
}

@Composable
private fun ReadinessStrip(
    shizukuState: ShizukuState,
    managers: List<InstalledManager>,
    profileId: String?,
    rootLive: Boolean,
    onClick: () -> Unit,
) {
    val shizukuReady = shizukuState == ShizukuState.GRANTED
    val managerReady = managers.isNotEmpty()
    val profileReady = profileId != null
    val done = listOf(shizukuReady, managerReady, profileReady, rootLive).count { it }
    SectionCard(
        "Readiness",
        subtitle = "Tap to open Details",
        badge = "$done/4 READY",
        badgeColor = if (done == 4) Mint else Amber,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable(onClick = onClick),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ReadinessItem("Shizuku", shizukuReady, Modifier.weight(1f))
            ReadinessItem("Manager", managerReady, Modifier.weight(1f))
            ReadinessItem("Profile", profileReady, Modifier.weight(1f))
            ReadinessItem("Root live", rootLive, Modifier.weight(1f))
        }
    }
}

@Composable
private fun ReadinessItem(label: String, ready: Boolean, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp))
            .padding(horizontal = 8.dp, vertical = 7.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontSize = 9.sp,
        )
        Text(
            if (ready) "OK" else "WAIT",
            style = MaterialTheme.typography.labelSmall,
            color = if (ready) Mint else Amber,
            fontWeight = FontWeight.Bold,
        )
    }
}

@Composable
private fun DiagnosticsCard(
    shizukuState: ShizukuState,
    managers: List<InstalledManager>,
    profileId: String?,
    method: String,
    rootOutcome: TestOutcome,
    rootLive: Boolean,
) {
    val badge = if (rootLive) "ROOT LIVE" else rootOutcome.id.uppercase()
    val badgeColor = if (rootLive) Mint else outcomeColor(rootOutcome.id)
    SectionCard(
        "Diagnostics",
        subtitle = "Current state",
        badge = badge,
        badgeColor = badgeColor,
    ) {
        InfoLine("SHIZUKU", shizukuState.name.replace('_', ' '))
        InfoLine(
            "MANAGER",
            managers.joinToString(", ") { "${it.label} ${it.version}" }.ifEmpty { "not installed" },
        )
        InfoLine("PROFILE", profileId ?: "no exact match")
        InfoLine("METHOD", method, mono = true)
        InfoLine("LAST OUTCOME", rootOutcome.id)
        InfoLine("ROOT LIVE", if (rootLive) "yes" else "no")
    }
}

@Composable
private fun WhyCard() {
    SectionCard(
        "Why I built this",
        subtitle = "New app, moving fast",
        badge = "WHY",
        badgeColor = Sky,
    ) {
        Text(
            "This is a new app. We've got root on the S26 models and we're working on more. Rooting felt dead; AI made the research loop fast again, so WeBack is an open framework for multiple devices, exploits, CVEs, and PoCs. One clear button, readable logs, and a test ledger that only claims what is verified. It's open source and I need help.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun HowItWorksCard() {
    SectionCard(
        "How it works",
        subtitle = "One pipeline, a few devices so far, more coming",
        badge = "PIPELINE",
        badgeColor = Sky,
    ) {
        NumberedStep(1, "Snapshot the device", "Read model, Android build, kernel release, fingerprint. The app never guesses.")
        NumberedStep(2, "Match an exact profile", "Profiles describe a device and its supported methods. No exact match, no run.")
        NumberedStep(3, "Select a method", "Methods carry id, CVE, PoC, runner, assets, and public evidence. The planner picks primary and safe fallbacks.")
        NumberedStep(4, "Preflight", "Check profile, manager, Shizuku, SELinux, tracefs, slabinfo, and PARKED=1. Any missing prerequisite disables the run button.")
        NumberedStep(5, "Deploy through Shizuku", "A shell uid 2000 process stages assets into /data/local/tmp/weback and runs the selected runner.")
        NumberedStep(6, "Run the exploit", "The runner executes the CVE PoC and the shared KernelSU endgame: load module, grant root, install ksud, restore SELinux.")
        NumberedStep(7, "Classify the result", "OutcomeClassifier turns the log into ROOTED, PARKED, FAILED, or UNKNOWN. The UI shows a checklist.")
        NumberedStep(8, "Verify root", "Run su -c id and confirm uid=0(root) and u:r:ksu:s0. Root is active for this boot only.")
        NumberedStep(9, "Record the ledger", "Every run records an outcome. Only entries promoted after manual confirmation are claimed as verified.")
        Text(
            "Profiles, methods, assets, and ledger entries are data. The app is a client; the framework is shared Kotlin/JVM code; shell runners are exploit adapters.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun CommunityCard() {
    SectionCard(
        "Community effort",
        subtitle = "Open source, help wanted",
        badge = "OPEN",
        badgeColor = Mint,
    ) {
        Text(
            "WeBack is open source and I need help. botsOne started it; the design is open on purpose. The app is a client; the data repo is the shared source of truth at github.com/Bots/weback-data.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        NumberedStep(1, "Add a device", "Got another phone? Add its profile and symbol table, run it, record the outcome. A device is a data entry, not a new app.")
        NumberedStep(2, "Add a method", "Register a MethodSpec, add its runner/assets, and attach public evidence. No new APK.")
        NumberedStep(3, "Add a result", "Run it, share the log, and submit a ledger entry. Only verified entries are promoted, so claims stay honest.")
        NumberedStep(4, "Contribute via PRs", "Code, profiles, methods, docs, and test plans are PRs on github.com/Bots/weback. Test plan: docs/TEST_PLAN.md.")
        Text(
            "Public evidence over private claims. Every method has a CVE/PoC/evidence link; every verified claim has a log and a ledger record.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun EnvironmentCard(
    shizukuState: ShizukuState,
    managers: List<InstalledManager>,
    onRequestPermission: () -> Unit,
) {
    val statusLabel = when (shizukuState) {
        ShizukuState.NOT_RUNNING -> "NOT RUNNING"
        ShizukuState.NOT_GRANTED -> "NOT GRANTED"
        ShizukuState.GRANTED -> "GRANTED"
    }
    val statusColor = when (shizukuState) {
        ShizukuState.NOT_RUNNING -> Red
        ShizukuState.NOT_GRANTED -> Amber
        ShizukuState.GRANTED -> Mint
    }
    SectionCard(
        "Environment",
        subtitle = "Shell and manager readiness",
        badge = statusLabel,
        badgeColor = statusColor,
    ) {
        InfoLine("SHIZUKU", statusLabel)
        InfoLine(
            "KERNELSU MANAGER",
            managers.joinToString(", ") { "${it.label} ${it.version}" }.ifEmpty { "not installed" },
        )
        if (managers.isEmpty()) {
            Text(
                "Install KernelSU or OneSU manager first.",
                style = MaterialTheme.typography.bodySmall,
                color = Amber,
            )
        }
        if (shizukuState == ShizukuState.NOT_RUNNING) {
            Text(
                "Start Shizuku first, then request permission here.",
                style = MaterialTheme.typography.bodySmall,
                color = Amber,
            )
        }
        if (shizukuState == ShizukuState.NOT_GRANTED) {
            Button(
                onClick = onRequestPermission,
                shape = RoundedCornerShape(12.dp),
            ) {
                Text("Request Shizuku permission")
            }
        }
    }
}

@Composable
private fun PixelCard(guidance: PixelGuidance) {
    SectionCard(
        "Pixel",
        subtitle = "Unlocked bootloader: permanent root, no exploit",
        badge = "PIXEL",
        badgeColor = Mint,
    ) {
        guidance.steps.forEachIndexed { index, (title, detail) ->
            NumberedStep(index + 1, title, detail)
        }
        Text(
            "Flashed root survives reboots. Want the exploit path instead? Help us add a Pixel profile. See docs/EXPANSION.md in the repo.",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun MethodChoiceCard(
    methods: List<MethodSpec>,
    selected: String,
    running: Boolean,
    verifiedFor: (String) -> Boolean,
    onSelect: (String) -> Unit,
) {
    SectionCard(
        "Root method",
        subtitle = "Pick how to root this device",
        badge = "CHOOSE",
        badgeColor = Sky,
    ) {
        methods.forEach { spec ->
            val active = spec.id == selected
            val verifiedHere = verifiedFor(spec.id)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(
                        if (active) Color(0x147CFFB2) else MaterialTheme.colorScheme.surfaceVariant,
                        RoundedCornerShape(12.dp),
                    )
                    .border(
                        1.dp,
                        if (active) Mint else Color.Transparent,
                        RoundedCornerShape(12.dp),
                    )
                    .clickable(enabled = !running) { onSelect(spec.id) }
                    .padding(horizontal = 12.dp, vertical = 10.dp),
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        spec.label,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        spec.cve ?: spec.id,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text(
                    if (verifiedHere) "VERIFIED HERE" else "EXPERIMENTAL",
                    color = if (verifiedHere) Mint else Amber,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                )
            }
        }
        Text(
            "Both methods root this device. Pick one; switch any time before running.",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun PersistenceCard(reminder: Boolean, onToggle: (Boolean) -> Unit) {
    SectionCard(
        "Root persistence",
        subtitle = "Per boot by default",
        badge = "HOLD",
        badgeColor = Sky,
    ) {
        Text(
            "The exploit roots this boot only. On a Samsung with a locked bootloader that is the only safe option: flashing for permanent root trips KNOX. On a Pixel with an unlocked bootloader, permanent root is possible; see the Pixel card on the Root tab.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier
                .fillMaxWidth()
                .clickable { onToggle(!reminder) },
        ) {
            Text(
                "Remind me to re-root after reboot",
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
            )
            Switch(checked = reminder, onCheckedChange = onToggle)
        }
    }
}

@Composable
private fun RootCard(
    verified: Boolean,
    method: String,
    methods: List<String>,
    methodSpec: MethodSpec?,
    preflightIssues: List<String>,
    running: Boolean,
    showAdvanced: Boolean,
    log: String,
    onSelectMethod: (String) -> Unit,
    onShareLog: () -> Unit,
    onOpenLog: () -> Unit,
) {
    SectionCard(
        "Root",
        subtitle = "Deploy, run, record",
        badge = if (verified) "VERIFIED" else "EXPERIMENTAL",
        badgeColor = if (verified) Mint else Amber,
    ) {
        if (showAdvanced) {
            InfoLine("METHOD", method, mono = true)
            methodSpec?.let {
                InfoLine("LABEL", it.label)
                InfoLine("CVE", it.cve ?: "unknown", mono = true)
                InfoLine("POC", it.poc ?: "unknown", mono = true)
                InfoLine("METHOD STATUS", if (it.verified) "PUBLICLY VERIFIED" else "UNTESTED", mono = true)
                it.evidence?.let { evidence -> InfoLine("EVIDENCE", evidence, mono = true) }
            }
            if (methods.size > 1) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    methods.forEach { id ->
                        MethodSelectorChip(
                            label = id,
                            active = id == method,
                            enabled = !running,
                            onClick = { onSelectMethod(id) },
                        )
                    }
                }
            }
        }
        Text(
            if (verified) "Verified method on this device."
            else "Experimental here. Run it, share the log, and help verify it.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (showAdvanced && preflightIssues.isNotEmpty()) {
            InfoLine("PREFLIGHT", preflightIssues.joinToString("; "), mono = true)
        }
        if (log.isNotEmpty()) {
            Text(
                log,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Color(0xFF070C12), RoundedCornerShape(14.dp))
                    .border(1.dp, Color(0x18FFFFFF), RoundedCornerShape(14.dp))
                    .padding(12.dp),
            )
            if (showAdvanced) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = onShareLog,
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text("Share log")
                    }
                    Button(
                        onClick = onOpenLog,
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text("Open log")
                    }
                }
            }
        }
    }
}

@Composable
private fun LedgerCard(
    entries: List<LedgerEntry>,
    verifiedHere: Boolean,
    onShare: () -> Unit,
) {
    SectionCard(
        "Ledger",
        subtitle = "Proof, not promises",
        badge = "${entries.size} ENTRIES",
        badgeColor = Sky,
    ) {
        Text(
            if (verifiedHere) "This device is verified in the ledger."
            else "This device is not verified yet. Run ROOT and record the result.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        entries
            .sortedWith(compareByDescending<LedgerEntry> { it.verified }.thenByDescending { it.timestamp })
            .forEach { LedgerEntryCard(it) }
        Button(
            onClick = onShare,
            shape = RoundedCornerShape(12.dp),
        ) {
            Text("Share ledger")
        }
    }
}

@Composable
private fun LedgerEntryCard(entry: LedgerEntry) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(14.dp))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                "${entry.model}  ${entry.profileId ?: "unknown"}",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
            )
            StatusPill(
                if (entry.verified) "VERIFIED" else entry.outcome.uppercase(),
                if (entry.verified) Mint else outcomeColor(entry.outcome),
            )
        }
        Text(
            entry.kernelRelease,
            style = MaterialTheme.typography.labelSmall,
            fontFamily = FontFamily.Monospace,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            "method ${entry.method}  outcome ${entry.outcome}",
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        entry.note?.let {
            Text(
                it,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun SafetyCard() {
    SectionCard("Safety", subtitle = "Read before you run") {
        Text(
            "Novel tester: this software may brick your phone, bootloop, panic, or lose " +
                "data. You are responsible for your device and data; by continuing you " +
                "release all liability from the authors and maintainers. Precautions: " +
                "exact profile match, manager installed, Shizuku granted, method evidence, " +
                "liability accepted, and no parked zombie. Run is disabled until these pass. " +
                "One victim per boot; PARKED=1 means reboot before another attempt. Root is " +
                "not persistent across reboot.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun SectionCard(
    title: String,
    subtitle: String? = null,
    badge: String? = null,
    badgeColor: Color = Mint,
    content: @Composable () -> Unit,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, Color(0x18FFFFFF), RoundedCornerShape(18.dp)),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    if (subtitle != null) {
                        Text(
                            subtitle,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                if (badge != null) StatusPill(badge, badgeColor)
            }
            content()
        }
    }
}

@Composable
private fun StatTile(label: String, value: String, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(12.dp))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontSize = 10.sp,
        )
        Text(
            value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
        )
    }
}

@Composable
private fun InfoLine(label: String, value: String, mono: Boolean = false) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontSize = 10.sp,
        )
        Text(
            value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = if (mono) FontFamily.Monospace else null,
        )
    }
}

@Composable
private fun MethodChip(label: String, active: Boolean) {
    Text(
        label,
        color = if (active) Color(0xFF04130A) else MaterialTheme.colorScheme.onSurfaceVariant,
        fontSize = 12.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier
            .background(
                if (active) Mint else MaterialTheme.colorScheme.surfaceVariant,
                RoundedCornerShape(50),
            )
            .padding(horizontal = 12.dp, vertical = 6.dp),
    )
}

@Composable
private fun MethodSelectorChip(
    label: String,
    active: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    Text(
        label,
        color = if (active) Color(0xFF04130A) else MaterialTheme.colorScheme.onSurfaceVariant,
        fontSize = 12.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier
            .background(
                if (active) Mint else MaterialTheme.colorScheme.surfaceVariant,
                RoundedCornerShape(50),
            )
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 6.dp),
    )
}

@Composable
internal fun StatusPill(text: String, color: Color) {
    Text(
        text,
        color = Color(0xFF04130A),
        fontSize = 11.sp,
        fontWeight = FontWeight.Bold,
        modifier = Modifier
            .background(color, RoundedCornerShape(50))
            .padding(horizontal = 10.dp, vertical = 5.dp),
    )
}

private fun checkSuId(): String = runCatching {
    // Late-load installs su at /data/adb/ksu/bin/su (ksud acting as su
    // only when argv[0] ends in "/su"; passing a subcommand argument
    // to the daemon binary does NOT produce a root shell).
    // /system/bin/su may not exist (Galaxy A17), and
    // /data/adb may be 0700 so the shell cannot traverse to it; stage
    // opens traversal and also links su into the app assets dir.
    // Probe every reachable name before declaring failure.
    val probes = listOf(
        "su -c id",
        "/data/adb/ksu/bin/su -c id",
        "/data/local/tmp/weback/assets/su -c id",
        "/system/bin/su -c id",
    )
    var last = ""
    for (command in probes) {
        val result = ShizukuTransport().exec(command, 15_000)
        when {
            result.timedOut -> last = "timed out"
            result.exitCode == 0 && result.stdout.contains("uid=0") ->
                return@runCatching result.stdout.trim()
            result.exitCode == 0 -> last = result.stdout.trim().ifEmpty { "exit 0, no output" }
            else -> last = "exit ${result.exitCode}: ${result.stderr.trim()}"
        }
    }
    last.ifEmpty { "su not found" }
}.getOrElse { "error: $it" }

private fun outcomeColor(outcome: String): Color = when (outcome) {
    "rooted" -> Mint
    "parked" -> Amber
    "failed" -> Red
    else -> Sky
}

internal fun copyLog(context: Context, log: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(ClipData.newPlainText("WeBack log", log))
}

private fun shareLog(context: Context, log: String) {
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_TEXT, log)
    }
    context.startActivity(Intent.createChooser(intent, "Share log"))
}

private fun shareLedger(context: Context, entries: List<LedgerEntry>) {
    val text = entries.joinToString("\n") { entry ->
        "${entry.model} ${entry.profileId.orEmpty()} ${entry.method} ${entry.outcome}" +
            (if (entry.verified) " verified" else "") +
            " ${entry.kernelRelease}"
    }
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_TEXT, text)
    }
    context.startActivity(Intent.createChooser(intent, "Share ledger"))
}

private fun loadBundledProfiles(context: Context): ProfileCatalog? = runCatching {
    context.assets.open("profiles.json").bufferedReader().use { it.readText() }
        .let(ProfileCatalogCodec::decode)
}.getOrNull()

private fun loadBundledMethods(context: Context): MethodCatalog = runCatching {
    context.assets.open("methods.json").bufferedReader().use { it.readText() }
        .let(MethodCatalogCodec::decode)
}.getOrNull() ?: MethodRegistry.catalog
