package dev.bots.weback.engine

import android.content.Context
import dev.bots.weback.core.Profile
import dev.bots.weback.framework.MethodRegistry
import dev.bots.weback.framework.MethodSpec
import dev.bots.weback.managers.ManagerDetector
import dev.bots.weback.managers.SuManagers
import dev.bots.weback.transport.ShellTransport

object RootRunner {
    const val WORK = "/data/local/tmp/weback"

    fun deployAndRun(
        context: Context,
        transport: ShellTransport,
        method: String = "99491",
        runner: String = "run.sh",
        mode: String = method,
        methodSpec: MethodSpec? = null,
        profile: Profile? = null,
        onStage: (String) -> Unit = {},
    ): String {
        onStage("Deploying assets...")
        val manifest = AssetDeployer.load(context)
        val spec = methodSpec ?: MethodRegistry.byId(method)
        val deploy = if (manifest.files.isEmpty()) {
            val apk = context.applicationInfo.sourceDir
            val result = transport.exec(
                "mkdir -p $WORK && unzip -o '$apk' 'assets/*' -d $WORK >/dev/null 2>&1 && " +
                    "chmod 755 $WORK/assets/*.sh $WORK/assets/99491_engine $WORK/assets/magicroot " +
                    "$WORK/assets/uid0 $WORK/assets/libmagicroot.so && echo OK || echo FAIL",
                60_000,
            )
            DeployResult(result.stdout.trim() == "OK", result.stderr)
        } else {
            AssetDeployer.deploy(context, transport, manifest, AssetPlanner.plan(spec, profile, manifest), WORK)
        }
        if (!deploy.ok) return "deploy failed: ${deploy.error}"
        // Only managers that actually ship libksud.so can stage ksud and be
        // seeded into ksu_manager_appid by ko_patch. Picking a manager
        // without the lib (or an older fork left installed next to the
        // official one) patches the module for the wrong appid, so the
        // official Manager then reports "Not installed".
        val manager = SuManagers.installed(context).firstOrNull()?.packageName
        val env = buildString {
            if (manager != null) {
                append("CVE_KSU_MANAGER='$manager' ")
                SuManagers.uid(context, manager)?.rem(100000)?.let {
                    append("CVE_KSU_MANAGER_APPID='$it' ")
                }
                SuManagers.ksudLib(context, manager)?.let {
                    append("CVE_KSU_MANAGER_LIB='$it' ")
                }
            }
        }
        onStage("Running exploit and KernelSU endgame...")
        val result = transport.exec(
            "${env}CVE_EXPLOIT_MODE='$mode' sh $WORK/assets/$runner",
            180_000,
        )
        onStage("Checking result...")
        return result.stdout + result.stderr
    }
}
