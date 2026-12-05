package io.github.ccch1mneyyy.dsh_app.runtime

import android.content.Context
import java.io.File
import java.io.IOException

/**
 * Private CA certificates the person imported (设置 → CA 证书).
 *
 * Android 11+ only lets the system store take a new CA through
 * 设置 → 安全 → 加密与凭据, and some ROMs have dropped that screen. A gateway
 * signed by a private CA is therefore trusted by this app instead.
 *
 * The engine decides whether such a gateway is reachable: `dsh web` runs under
 * Node, and Node reads `NODE_EXTRA_CA_CERTS` at startup, appending those
 * certificates to its default bundle, so public CAs keep working. The app's own
 * files live in `filesDir/ca` (`*.pem`, written by the Dart settings page); this
 * object only turns them into one bundle inside the runtime at every engine
 * start — no rootfs rebuild, and edits there never survive.
 *
 * Nothing here fails a launch: a missing or unreadable bundle is a warning
 * Node ignores, so a plain engine still starts.
 */
object UserCaGuest {
    /** Node's extra trust anchors (appended to the default bundle). */
    const val ENV = "NODE_EXTRA_CA_CERTS"

    /** Guest path of the merged bundle. */
    const val BUNDLE = "/etc/dsh-app/user-ca.pem"

    private val BLOCK = Regex("-----BEGIN CERTIFICATE-----[\\s\\S]*?-----END CERTIFICATE-----")

    /** Where the app keeps what the person imported. */
    fun appDirectory(app: Context) = File(app.filesDir, "ca")

    fun bundle(rootfs: File) = File(rootfs, BUNDLE.removePrefix("/"))

    /**
     * Writes every imported certificate into the runtime as one bundle and
     * returns [BUNDLE] to put in the engine environment; null when the person
     * has none (the bundle is removed so a deleted certificate cannot linger).
     */
    fun writeBundle(app: Context, rootfs: File): String? {
        val target = bundle(rootfs)
        val certificates = certificates(app)
        if (certificates.isEmpty()) {
            target.delete()
            return null
        }
        val text = certificates.joinToString(separator = "\n", postfix = "\n")
        return try {
            if (target.isFile && target.readText() == text) return BUNDLE
            val dir = target.parentFile ?: throw IOException("no parent for ${target.path}")
            if (!dir.isDirectory && !dir.mkdirs()) throw IOException("could not create ${dir.path}")
            val tmp = File(dir, ".${target.name}.dsh-app-${System.nanoTime()}.tmp")
            try {
                tmp.writeText(text)
                tmp.setReadable(true, false)
                if (!tmp.renameTo(target)) throw IOException("could not replace ${target.path}")
            } finally {
                if (tmp.exists()) tmp.delete()
            }
            BUNDLE
        } catch (_: Exception) {
            // Node ignores an unreadable NODE_EXTRA_CA_CERTS; the engine still starts.
            null
        }
    }

    /** The certificate blocks of every readable `*.pem` in [appDirectory], in name order. */
    private fun certificates(app: Context): List<String> {
        val files = appDirectory(app)
            .listFiles { file -> file.isFile && file.name.endsWith(".pem", ignoreCase = true) }
            ?.sortedBy { it.name.lowercase() }
            ?: return emptyList()
        val blocks = ArrayList<String>()
        for (file in files) {
            val text = try {
                if (file.length() > MAX_FILE_BYTES) continue
                file.readText()
            } catch (_: Exception) {
                continue
            }
            blocks += BLOCK.findAll(text).map { it.value }
        }
        return blocks
    }

    /** A certificate file is a few KB; anything past this is not one. */
    private const val MAX_FILE_BYTES = 1L * 1024 * 1024
}
