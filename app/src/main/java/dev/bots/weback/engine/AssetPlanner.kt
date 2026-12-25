package dev.bots.weback.engine

import dev.bots.weback.core.AssetEntry
import dev.bots.weback.core.AssetManifest
import dev.bots.weback.core.Profile
import dev.bots.weback.framework.MethodSpec

object AssetPlanner {

    private val COMMON = listOf(
        "run.sh",
        "run_99491.sh",
        "run_a55.sh",
        "clean.sh",
        "verify_module.sh",
        "module-hashes.txt",
    )

    private val KMI = Regex("""^(\d+)\.(\d+)\.\d+.*-android(\d+)""")

    fun plan(spec: MethodSpec?, profile: Profile?, manifest: AssetManifest): List<AssetEntry> {
        if (spec == null || profile == null) return manifest.files.sortedBy { it.path }
        val byPath = manifest.byPath()
        val paths = linkedSetOf<String>()
        paths += COMMON
        if (spec.engineMode() == "99491") {
            paths += "99491_engine"
            paths += "99491_ko-syms.txt"
            paths += "99491-profiles/${profile.id}.profile"
            paths += "99491-profiles/${profile.id}.ko-syms.txt"
            paths += if (profile.release.startsWith("6.1.")) {
                "99491_ksu_module_6.1.bin"
            } else {
                "99491_ksu_module.bin"
            }
        } else {
            paths += "magicroot"
            paths += "libmagicroot.so"
            if (spec.id == "98260-a55") paths += "uid0"
            kmi(profile.release)?.let { paths += "ksu-ko/${it}_kernelsu.ko" }
            paths += "ko-syms-${profile.release}.txt"
            // Profiles deployed from syms/<release>.txt (e.g. A175FXXS5CZF1,
            // whose profile entry points at syms/<release>.txt) must stage
            // that table too: the native materializer only falls back to
            // syms/<release>.txt when the file is actually on device.
            profile.syms.values.forEach { paths += it }
            paths += "syms/${profile.release}.txt"
            manifest.files.map { it.path }
                .filter { it.startsWith("ko-syms-${profile.release}__") }
                .forEach { paths += it }
        }
        return paths.mapNotNull { byPath[it] }.sortedBy { it.path }
    }

    fun kmi(release: String): String? =
        KMI.find(release)?.let { "android${it.groupValues[3]}-${it.groupValues[1]}.${it.groupValues[2]}" }
}
