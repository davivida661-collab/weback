package dev.bots.weback.framework

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class FrameworkTest {
    private val target = DeviceTarget(
        model = "SM-S948U",
        device = "m3q",
        kernelRelease = "6.12.69-android16-6-p84ec37b-abogkiS948USQS7BZL5-4k",
        profileId = "S948USQS7BZL5",
        managerPackage = "me.weishu.kernelsu",
        shizukuGranted = true,
    )

    @Test
    fun registryHasKnownMethods() {
        assertEquals("CVE-2026-98260", MethodRegistry.byId("98260")?.cve)
        assertEquals("CVE-2026-99491", MethodRegistry.byId("99491")?.cve)
        assertNull(MethodRegistry.byId("99999"))
    }

    @Test
    fun adjacentMethodsShareEngineMode() {
        assertEquals("98260", MethodRegistry.byId("98260-a55")?.engineMode())
        assertEquals("run_a55.sh", MethodRegistry.byId("98260-a55")?.runner)
        assertEquals("99491", MethodRegistry.byId("99491-s25")?.engineMode())
        assertEquals("98260", MethodRegistry.byId("98260-s25")?.engineMode())
        assertTrue(MethodRegistry.byId("98260-a55")?.verified == true)
        assertTrue(MethodRegistry.byId("98260-a55")?.evidence?.contains("minhmc2007") == true)
    }

    @Test
    fun plannerPrefersVerifiedMethod() {
        val plan = TestPlanner.plan(
            profileMethods = listOf("98260", "99491"),
            verifiedMethods = listOf("99491"),
        )
        assertEquals(listOf("99491", "98260"), plan.map { it.method.id })
        assertFalse(plan[0].requiresFreshBoot)
        assertTrue(plan[1].requiresFreshBoot)
    }

    @Test
    fun plannerFallsBackToFirstAvailable() {
        val plan = TestPlanner.plan(
            profileMethods = listOf("98260"),
            verifiedMethods = emptyList(),
        )
        assertEquals(listOf("98260"), plan.map { it.method.id })
    }

    @Test
    fun classifierReadsOutcomes() {
        assertEquals(TestOutcome.ROOTED, OutcomeClassifier.classify("ROOT DONE"))
        assertEquals(TestOutcome.ROOTED, OutcomeClassifier.classify("DONE"))
        assertEquals(TestOutcome.PARKED, OutcomeClassifier.classify("PARKED=1"))
        assertEquals(TestOutcome.PARKED, OutcomeClassifier.classify("PARKED=1\nDONE"))
        assertEquals(TestOutcome.FAILED, OutcomeClassifier.classify("FAIL=missing_binary"))
        assertEquals(TestOutcome.UNKNOWN, OutcomeClassifier.classify("hello"))
        assertEquals("missing_binary", OutcomeClassifier.failureReason("FAIL=missing_binary"))
    }

    @Test
    fun preflightReportsMissingEnvironment() {
        val issues = Preflight.check(
            target.copy(shizukuGranted = false, selinuxEnforcing = false),
            MethodRegistry.byId("99491")!!,
        )
        assertTrue(issues.contains("shizuku permission not granted"))
        assertTrue(issues.contains("selinux not enforcing"))
    }

    @Test
    fun verificationNeedsLatestRootedRun() {
        val rooted = TestRecord(target, "99491", TestOutcome.ROOTED, 1)
        val parked = TestRecord(target, "99491", TestOutcome.PARKED, 2)
        assertTrue(VerificationPolicy.canPromote(listOf(rooted)))
        assertFalse(VerificationPolicy.canPromote(listOf(rooted, parked)))
        assertFalse(VerificationPolicy.canPromote(emptyList()))
    }

    @Test
    fun ledgerRoundTrips() {
        val ledger = TestLedger(
            listOf(TestRecord(target, "99491", TestOutcome.ROOTED, 1, note = "ok"))
        )
        val decoded = TestLedgerCodec.decode(TestLedgerCodec.encode(ledger))
        assertEquals(ledger, decoded)
    }

    @Test
    fun githubSourceBuildsRawUrl() {
        assertEquals(
            "https://raw.githubusercontent.com/davivida661-collab/weback-data/main/methods.json",
            GitHubSource.rawUrl("methods.json"),
        )
    }

    @Test
    fun catalogRoundTripsAndPlansCustomMethod() {
        val catalog = MethodCatalog(
            listOf(
                MethodSpec(
                    id = "12345",
                    label = "Custom PoC",
                    cve = "CVE-2026-12345",
                    poc = "poc_12345",
                    runner = "run_custom.sh",
                )
            )
        )
        val decoded = MethodCatalogCodec.decode(MethodCatalogCodec.encode(catalog))
        assertEquals(catalog, decoded)
        val plan = TestPlanner.plan(
            profileMethods = listOf("12345"),
            verifiedMethods = emptyList(),
            catalog = decoded,
        )
        assertEquals("12345", plan.single().method.id)
        assertEquals("run_custom.sh", plan.single().method.runner)
    }
}
