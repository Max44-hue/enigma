package org.enigma.mobile

import IPtProxy.Controller
import IPtProxy.IPtProxy
import IPtProxy.OnTransportEvents
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import net.freehaven.tor.control.RawEventListener
import net.freehaven.tor.control.TorControlCommands
import net.freehaven.tor.control.TorControlConnection
import org.torproject.jni.TorService
import java.io.File
import java.io.IOException
import java.util.concurrent.Executors

/** A binding and its Lyrebird process belong to exactly one Tor startup attempt. */
class EmbeddedTorManager(context: Context, private val callback: Callback) {
    interface Callback {
        fun onProgress(percent: Int, message: String)
        fun onLog(message: String)
        fun onReady(socksPort: Int)
        fun onError(error: Throwable)
        fun onStopped()
    }

    private val app = context.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()

    private class Attempt(val bridges: String, val retry: Boolean) {
        @Volatile var transport: Controller? = null
        var control: TorControlConnection? = null
        var listener: RawEventListener? = null
        var binding: ServiceConnection? = null
        var watchdog: Runnable? = null
        var progress = -1
        var gettingPort = false
        var ready = false
    }

    @Volatile private var active: Attempt? = null

    fun start(rawBridges: String) {
        stop()
        begin(rawBridges, retry = false)
    }

    private fun begin(rawBridges: String, retry: Boolean) {
        val attempt = Attempt(rawBridges, retry)
        active = attempt
        callback.onProgress(0, "Starting Lyrebird…")
        armWatchdog(attempt)
        // The Tor Android library releases its native worker during unbind.
        main.postDelayed({
            if (active !== attempt) return@postDelayed
            worker.execute {
                try {
                    val bridges = normalizeBridges(rawBridges)
                    require(bridges.isNotEmpty()) { "Add at least one obfs4 bridge" }
                    if (active !== attempt) return@execute
                    val home = app.getDir(TorService::class.java.simpleName, Context.MODE_PRIVATE)
                    File(File(home, "data"), "ControlSocket").delete()
                    val directoryCache = File(app.cacheDir, TOR_CACHE_DIR)
                    if (retry || directorySize(directoryCache) > MAX_TOR_CACHE) directoryCache.deleteRecursively()
                    if (retry) File(app.cacheDir, LYREBIRD_CACHE_DIR).deleteRecursively()
                    val pt = Controller(File(app.cacheDir, LYREBIRD_CACHE_DIR).apply { mkdirs() }.absolutePath,
                        true, false, "INFO", object : OnTransportEvents {
                            override fun connected(name: String?) = post(attempt) { callback.onLog("Lyrebird connected") }
                            override fun error(name: String?, error: Exception?) =
                                fail(attempt, error ?: IOException("Lyrebird failed"))
                            override fun stopped(name: String?, error: Exception?) {
                                fail(attempt, error ?: IOException("Lyrebird stopped"))
                            }
                        })
                    attempt.transport = pt
                    pt.start(IPtProxy.Obfs4, null)
                    var transportPort = -1
                    for (unused in 0 until 100) {
                        if (active !== attempt) return@execute
                        transportPort = pt.port(IPtProxy.Obfs4).toInt()
                        if (transportPort in 1..65535) break
                        Thread.sleep(100)
                    }
                    require(transportPort in 1..65535) { "Lyrebird did not open its local port" }
                    TorService.getTorrc(app).writeText(buildString {
                        appendLine("UseBridges 1")
                        appendLine("ClientTransportPlugin obfs4 socks5 127.0.0.1:$transportPort")
                        bridges.forEach { appendLine("Bridge $it") }
                        appendLine("SafeLogging 1")
                        appendLine("AvoidDiskWrites 1")
                    })
                    post(attempt) { bind(attempt) }
                } catch (error: Exception) {
                    fail(attempt, error)
                }
            }
        }, 1_500)
    }

    private fun bind(attempt: Attempt) {
        val binding = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
                if (active !== attempt) return
                val local = binder as? TorService.LocalBinder
                    ?: return fail(attempt, IOException("Tor service binder is unavailable"))
                worker.execute { attach(attempt, local.service) }
            }
            override fun onServiceDisconnected(name: ComponentName?) =
                fail(attempt, IOException("Tor service disconnected"))
            override fun onBindingDied(name: ComponentName?) =
                fail(attempt, IOException("Tor service binding expired"))
            override fun onNullBinding(name: ComponentName?) =
                fail(attempt, IOException("Tor service refused its binding"))
        }
        try {
            if (!app.bindService(Intent(app, TorService::class.java), binding, Context.BIND_AUTO_CREATE)) {
                fail(attempt, IOException("Android could not bind to Tor"))
            } else attempt.binding = binding
        } catch (error: Exception) {
            fail(attempt, error)
        }
    }

    private fun attach(attempt: Attempt, service: TorService) {
        try {
            var control: TorControlConnection? = null
            for (unused in 0 until 120) {
                if (active !== attempt) return
                control = service.torControlConnection
                if (control != null) break
                Thread.sleep(250)
            }
            val live = control ?: throw IOException("Tor control connection did not start")
            val listener = RawEventListener { keyword, data ->
                val line = if (data.isNullOrBlank()) keyword else "$keyword $data"
                post(attempt) {
                    callback.onLog(line)
                    progress(attempt, live, line)
                }
            }
            attempt.control = live
            attempt.listener = listener
            live.addRawEventListener(listener)
            live.setEvents(listOf(TorControlCommands.EVENT_STATUS_CLIENT, TorControlCommands.EVENT_NOTICE_MSG,
                TorControlCommands.EVENT_WARN_MSG, TorControlCommands.EVENT_ERR_MSG))
            val phase = live.getInfo("status/bootstrap-phase").orEmpty()
            post(attempt) { progress(attempt, live, phase) }
        } catch (error: Exception) {
            fail(attempt, error)
        }
    }

    private fun progress(attempt: Attempt, live: TorControlConnection, line: String) {
        val percent = PROGRESS.find(line)?.groupValues?.get(1)?.toIntOrNull()?.coerceIn(0, 100) ?: return
        if (percent > attempt.progress) {
            attempt.progress = percent
            armWatchdog(attempt)
        }
        if (attempt.ready) return
        callback.onProgress(percent, "Tor bootstrap $percent%")
        if (percent < 100 || attempt.gettingPort) return
        attempt.gettingPort = true
        worker.execute {
            try {
                for (unused in 0 until 30) {
                    if (active !== attempt) return@execute
                    val listeners = live.getInfo("net/listeners/socks").orEmpty()
                    val port = SOCKS.find(listeners)?.groupValues?.get(1)?.toIntOrNull()
                    if (port != null && port in 1..65535) {
                        post(attempt) {
                            attempt.ready = true
                            attempt.watchdog?.let(main::removeCallbacks)
                            callback.onLog("Tor ready on 127.0.0.1:$port")
                            callback.onReady(port)
                        }
                        return@execute
                    }
                    Thread.sleep(200)
                }
                throw IOException("Tor did not open a loopback SOCKS port")
            } catch (error: Exception) {
                fail(attempt, error)
            }
        }
    }

    private fun armWatchdog(attempt: Attempt) {
        attempt.watchdog?.let(main::removeCallbacks)
        val timeout = Runnable {
            if (active === attempt && !attempt.ready) recover(attempt, IOException("Tor startup stalled"))
        }
        attempt.watchdog = timeout
        main.postDelayed(timeout, 90_000)
    }

    private fun post(attempt: Attempt, action: () -> Unit) {
        main.post { if (active === attempt) action() }
    }

    private fun fail(attempt: Attempt, error: Exception) = post(attempt) { recover(attempt, error) }

    private fun recover(attempt: Attempt, error: Exception) {
        stop()
        if (!attempt.retry && !attempt.ready) {
            callback.onLog("Tor startup interrupted. Rebuilding the directory cache once.")
            begin(attempt.bridges, retry = true)
        } else callback.onError(error)
    }

    fun stop() {
        val attempt = active ?: return
        active = null
        attempt.watchdog?.let(main::removeCallbacks)
        attempt.listener?.let { listener -> runCatching { attempt.control?.removeRawEventListener(listener) } }
        attempt.binding?.let { runCatching { app.unbindService(it) } }
        worker.execute { runCatching { attempt.transport?.stop(IPtProxy.Obfs4) } }
        callback.onStopped()
    }

    fun close() {
        stop()
        worker.shutdown()
    }

    fun cacheSizeBytes(): Long = listOf(TOR_CACHE_DIR, LYREBIRD_CACHE_DIR).sumOf { name ->
        directorySize(File(app.cacheDir, name))
    }

    private fun directorySize(directory: File): Long =
        directory.walkTopDown().filter(File::isFile).sumOf(File::length)

    fun clearCache(done: (Long) -> Unit) {
        if (active != null) {
            done(-1L)
            return
        }
        worker.execute {
            val before = cacheSizeBytes()
            listOf(TOR_CACHE_DIR, LYREBIRD_CACHE_DIR).forEach {
                File(app.cacheDir, it).deleteRecursively()
            }
            main.post { done(before - cacheSizeBytes()) }
        }
    }

    private fun normalizeBridges(raw: String): List<String> = raw.lineSequence()
        .map(String::trim)
        .filter { it.isNotBlank() && !it.startsWith("#") }
        .map { if (it.startsWith("Bridge ", ignoreCase = true)) it.substringAfter(' ').trim() else it }
        .map { if (it.startsWith("obfs4 ", ignoreCase = true)) it else "obfs4 $it" }
        .onEach { require(it.substringAfter(' ').contains(":")) { "Invalid obfs4 bridge format" } }
        .distinct().toList()

    private companion object {
        const val TOR_CACHE_DIR = "TorService"
        const val LYREBIRD_CACHE_DIR = "lyrebird"
        const val MAX_TOR_CACHE = 48L * 1024 * 1024
        val PROGRESS = Regex("(?:PROGRESS=|Bootstrapped\\s+)(\\d{1,3})")
        val SOCKS = Regex("127\\.0\\.0\\.1:(\\d{1,5})")
    }
}
