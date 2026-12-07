package org.enigma.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Binder
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.ConnectException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.min

/**
 * Owns Tor, Lyrebird and the encrypted Enigma socket independently of MainActivity.
 * The service stays in the foreground while a connection is active, so merely
 * minimising the UI does not tear down the Tor circuit or authenticated session.
 */
class EnigmaConnectionService : Service() {
    enum class Phase { IDLE, STARTING_TOR, CONNECTING, CONNECTED, RECONNECTING, FAILED }

    data class Snapshot(
        val phase: Phase,
        val progress: Int,
        val status: String,
        val log: String,
        val error: String?,
        val revision: Long,
    )

    fun interface Listener {
        fun onStateChanged(snapshot: Snapshot)
    }

    interface PreviewCallback {
        fun onProgress(completed: Long, total: Long)
        fun onReady(data: ByteArray)
        fun onError(error: Throwable)
    }

    inner class LocalBinder : Binder() {
        fun service(): EnigmaConnectionService = this@EnigmaConnectionService
    }

    private val binder = LocalBinder()
    private val main = Handler(Looper.getMainLooper())
    private val network = Executors.newSingleThreadExecutor()
    private val previews = Executors.newFixedThreadPool(2)
    private val listeners = CopyOnWriteArraySet<Listener>()
    private val reconnectScheduled = AtomicBoolean(false)
    private val sessionGeneration = AtomicInteger()
    @Volatile private var pendingHandshake: EnigmaApi? = null
    private val prefs by lazy { getSharedPreferences(PREFS, Context.MODE_PRIVATE) }

    @Volatile private var api: EnigmaApi? = null
    @Volatile private var currentUser: JSONObject? = null
    @Volatile private var authToken: String? = null
    private val outbox = ConcurrentLinkedDeque<Pair<String, JSONObject>>()
    @Volatile private var address: EnigmaAddress? = null
    @Volatile private var addressText = ""
    @Volatile private var bridges = ""
    @Volatile private var socksPort = -1
    @Volatile private var reconnectAttempt = 0
    @Volatile private var stopping = false
    @Volatile private var foreground = false
    @Volatile private var wakeLock: PowerManager.WakeLock? = null
    @Volatile private var snapshot = Snapshot(Phase.IDLE, 0, "Disconnected", "", null, 0)
    private lateinit var torManager: EmbeddedTorManager

    private val renewWakeLock: Runnable = Runnable {
        if (foreground && snapshot.phase != Phase.IDLE && !stopping) acquireWakeLock()
    }

    private val keepAlive: Runnable = object : Runnable {
        override fun run() {
            if (snapshot.phase != Phase.CONNECTED || currentUser == null) return
            val generation = sessionGeneration.get()
            network.execute {
                if (sessionGeneration.get() != generation || stopping) return@execute
                try {
                    api?.request("sync_head") ?: throw ApiException("not_connected", "Connection is not available")
                    if (sessionGeneration.get() == generation) main.postDelayed(keepAlive, KEEP_ALIVE_MS)
                } catch (error: Throwable) {
                    if (sessionGeneration.get() != generation || stopping) return@execute
                    if (isSessionEnded(error)) endLocalSession() else handleTransportFailure(error)
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        torManager = EmbeddedTorManager(applicationContext, object : EmbeddedTorManager.Callback {
            override fun onProgress(percent: Int, message: String) {
                update(
                    phase = if (snapshot.phase == Phase.RECONNECTING) Phase.RECONNECTING else Phase.STARTING_TOR,
                    progress = percent,
                    status = message,
                )
            }

            override fun onLog(message: String) {
                val lines = (snapshot.log.lineSequence().filter(String::isNotBlank).toList() + message)
                    .takeLast(MAX_LOG_LINES)
                update(log = lines.joinToString("\n"))
            }

            override fun onReady(socksPort: Int) {
                this@EnigmaConnectionService.socksPort = socksPort
                connectEncryptedSession(socksPort)
            }

            override fun onError(error: Throwable) {
                if (stopping) return
                update(
                    phase = Phase.RECONNECTING,
                    status = "Tor connection failed; retrying",
                    error = error.message ?: error.javaClass.simpleName,
                )
                scheduleReconnect(forceTorRestart = true)
            }

            override fun onStopped() {
                // Explicit stops and EmbeddedTorManager's own clean bootstrap restart both
                // arrive here. Actual failures are reported through onError().
            }
        })
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> {
                val rawAddress = intent.getStringExtra(EXTRA_ADDRESS).orEmpty()
                val rawBridges = intent.getStringExtra(EXTRA_BRIDGES).orEmpty()
                try { startConnection(rawAddress, rawBridges) }
                catch (error: Throwable) { failPermanently(error) }
            }
            ACTION_STOP -> disconnect(stopService = true)
            else -> {
                if (prefs.getBoolean(KEY_ACTIVE, false)) {
                    val rawAddress = prefs.getString(KEY_ADDRESS, "").orEmpty()
                    val rawBridges = prefs.getString(KEY_BRIDGES, "").orEmpty()
                    if (rawAddress.isNotBlank() && rawBridges.isNotBlank()) {
                        try { startConnection(rawAddress, rawBridges) }
                        catch (error: Throwable) { failPermanently(error) }
                    }
                    else disconnect(stopService = true)
                }
            }
        }
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // A foreground service deliberately survives removal of the UI task.
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        stopping = true
        sessionGeneration.incrementAndGet()
        pendingHandshake?.abortTransport()
        main.removeCallbacksAndMessages(null)
        api?.abortTransport()
        try { api?.close() } catch (_: Throwable) {}
        api = null
        if (::torManager.isInitialized) torManager.close()
        releaseWakeLock()
        network.shutdownNow()
        previews.shutdownNow()
        super.onDestroy()
    }

    fun addListener(listener: Listener) {
        listeners += listener
        listener.onStateChanged(snapshot)
    }

    fun removeListener(listener: Listener) {
        listeners -= listener
    }

    fun snapshot(): Snapshot = snapshot

    fun currentUser(): JSONObject? = currentUser?.let { JSONObject(it.toString()) }

    @Synchronized
    fun request(action: String, payload: JSONObject = JSONObject()): JSONObject {
        val generation = sessionGeneration.get()
        val queuedSend = action in setOf("send_message", "send_group_message", "send_chat_request_message",
            "send_group_invitation_message")
        if (queuedSend && !payload.has("client_id")) payload.put("client_id", UUID.randomUUID().toString())
        val client = api
        if (client == null) {
            if (queuedSend && currentUser != null) {
                outbox.addLast(action to JSONObject(payload.toString()))
                return JSONObject().put("queued", true)
            }
            throw ApiException("not_connected", "Нет соединения с сервером")
        }
        try {
            val result = client.request(action, payload)
            if (sessionGeneration.get() != generation || stopping) throw IOException("Session changed")
            if (action == "login") {
                currentUser = JSONObject(result.toString())
                authToken = result.optString("auth_token")
                reconnectAttempt = 0
                update(Phase.CONNECTED, 100, "Connected through Tor", snapshot.log, null)
                scheduleKeepAlive()
            }
            if (action in setOf("change_password", "reset_password", "logout")) endLocalSession()
            return result
        } catch (error: Throwable) {
            if (sessionGeneration.get() != generation || stopping) throw error
            if (isSessionEnded(error) && currentUser != null) {
                endLocalSession()
                throw error
            }
            if (queuedSend && isTransportFailure(error)) {
                outbox.addLast(action to JSONObject(payload.toString()))
                handleTransportFailure(error)
                return JSONObject().put("queued", true)
            }
            if (isTransportFailure(error)) handleTransportFailure(error)
            throw error
        }
    }

    fun startConnection(rawAddress: String, rawBridges: String) {
        val parsed = AddressParser.parse(rawAddress)
        if (!stopping && addressText == rawAddress.trim() && bridges == rawBridges.trim() &&
            snapshot.phase in setOf(Phase.STARTING_TOR, Phase.CONNECTING, Phase.CONNECTED, Phase.RECONNECTING)) return
        require(rawBridges.isNotBlank()) { "Add at least one obfs4 bridge" }
        sessionGeneration.incrementAndGet()
        pendingHandshake?.abortTransport()
        stopping = false
        address = parsed
        addressText = rawAddress.trim()
        bridges = rawBridges.trim()
        prefs.edit()
            .putBoolean(KEY_ACTIVE, true)
            .putString(KEY_ADDRESS, addressText)
            .putString(KEY_BRIDGES, bridges)
            .apply()

        ensureForeground()
        acquireWakeLock()
        main.removeCallbacks(keepAlive)
        reconnectScheduled.set(false)
        reconnectAttempt = 0
        currentUser = null
        authToken = null
        outbox.clear()
        api?.abortTransport()
        api = null
        update(Phase.STARTING_TOR, 0, "Starting Tor…", "", null)
        torManager.stop()
        torManager.start(bridges)
    }

    fun disconnect(stopService: Boolean = false) {
        stopping = true
        sessionGeneration.incrementAndGet()
        pendingHandshake?.abortTransport()
        prefs.edit().putBoolean(KEY_ACTIVE, false).apply()
        main.removeCallbacks(keepAlive)
        main.removeCallbacksAndMessages(null)
        reconnectScheduled.set(false)
        currentUser = null
        authToken = null
        outbox.clear()
        api?.abortTransport()
        api = null
        socksPort = -1
        if (::torManager.isInitialized) torManager.stop()
        releaseWakeLock()
        update(Phase.IDLE, 0, "Disconnected", snapshot.log, null)
        if (foreground) {
            @Suppress("DEPRECATION")
            stopForeground(true)
            foreground = false
        }
        if (stopService) stopSelf()
    }

    fun clearTorCache(done: (Long) -> Unit) {
        torManager.clearCache(done)
    }

    fun <T> fileChannel(direction: String, resource: Any, action: (EnigmaApi) -> T): T {
        val target = address ?: throw IOException("Server address is unavailable")
        val port = socksPort
        val generation = sessionGeneration.get()
        val account = currentUser()?.optString("public_id")?.takeIf(String::isNotBlank)
            ?: throw ApiException("authentication_required", "Sign in first")
        val token = request("issue_transfer_token", JSONObject().put("direction", direction)
            .put("resource", resource)).getString("token")
        val transfer = EnigmaApi()
        try {
            transfer.connect(target, port)
            transfer.request("authenticate_transfer", JSONObject().put("token", token))
            if (generation != sessionGeneration.get() || currentUser()?.optString("public_id") != account) {
                throw IOException("File transfer cancelled after session change")
            }
            return action(transfer)
        } finally {
            runCatching { transfer.request("release_transfer") }
            transfer.close()
        }
    }

    fun loadImagePreview(attachmentId: Int, expectedSize: Long, callback: PreviewCallback) {
        if (attachmentId <= 0 || expectedSize !in 1..MAX_INLINE_IMAGE_SIZE) {
            callback.onError(IllegalArgumentException("Inline photo previews are limited to 25 MB"))
            return
        }
        val target = address
        val port = socksPort
        if (target == null || port !in 1..65535 || currentUser == null) {
            callback.onError(ApiException("not_connected", "File transfer connection is not ready"))
            return
        }
        previews.execute {
            var transfer: EnigmaApi? = null
            try {
                val token = request("issue_transfer_token", JSONObject().put("direction", "download")
                    .put("resource", attachmentId)).getString("token")
                transfer = EnigmaApi()
                transfer.connect(target, port)
                transfer.request("authenticate_transfer", JSONObject().put("token", token))
                val output = ByteArrayOutputStream(expectedSize.coerceAtMost(MAX_INLINE_IMAGE_SIZE).toInt())
                val digest = MessageDigest.getInstance("SHA-256")
                var offset = 0L
                var total = expectedSize
                var expectedHash = ""
                while (true) {
                    val result = transfer.request(
                        "download_file_chunk",
                        JSONObject().put("attachment_id", attachmentId).put("offset", offset),
                    )
                    val chunk = Base64.decode(result.optString("data"), Base64.DEFAULT)
                    if (expectedHash.isBlank()) {
                        expectedHash = result.optString("sha256")
                        total = result.optLong("size", expectedSize)
                        if (total !in 1..MAX_INLINE_IMAGE_SIZE) throw ApiException("file_too_large", "Photo exceeds the 25 MB preview limit")
                    }
                    if (output.size().toLong() + chunk.size > MAX_INLINE_IMAGE_SIZE) {
                        throw ApiException("file_too_large", "Photo exceeds the 25 MB preview limit")
                    }
                    output.write(chunk)
                    digest.update(chunk)
                    offset = result.optLong("next_offset", offset + chunk.size)
                    main.post { callback.onProgress(offset, total) }
                    if (result.optBoolean("done")) break
                }
                val actualHash = digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
                if (expectedHash.isNotBlank() && !actualHash.equals(expectedHash, ignoreCase = true)) {
                    throw ApiException("hash_mismatch", "Photo integrity check failed")
                }
                val data = output.toByteArray()
                main.post { callback.onReady(data) }
            } catch (error: Throwable) {
                main.post { callback.onError(error) }
            } finally {
                try { transfer?.request("release_transfer") } catch (_: Throwable) {}
                try { transfer?.close() } catch (_: Throwable) {}
            }
        }
    }

    private fun connectEncryptedSession(port: Int) {
        val target = address ?: return failPermanently(IllegalStateException("Server address is missing"))
        val generation = sessionGeneration.get()
        update(
            phase = if (reconnectAttempt > 0) Phase.RECONNECTING else Phase.CONNECTING,
            progress = 100,
            status = "Tor connected. Establishing encrypted session…",
        )
        network.execute {
            if (sessionGeneration.get() != generation || stopping) return@execute
            var client: EnigmaApi? = null
            try {
                val connectedClient = EnigmaApi()
                client = connectedClient
                pendingHandshake = connectedClient
                connectedClient.connect(target, port) { stage ->
                    if (sessionGeneration.get() != generation || stopping) throw IOException("Connection cancelled")
                    update(status = stage)
                }
                val token = authToken
                val restoredUser = if (token.isNullOrBlank()) null else try {
                    connectedClient.request("resume_session", JSONObject().put("token", token))
                } catch (error: ApiException) {
                    if (!isSessionEnded(error)) throw error
                    endLocalSession()
                    null
                }
                synchronized(this) {
                    if (sessionGeneration.get() != generation || stopping) {
                        connectedClient.close()
                        return@execute
                    }
                    api?.close()
                    api = connectedClient
                    if (restoredUser != null) currentUser = JSONObject(restoredUser.toString())
                    while (sessionGeneration.get() == generation) {
                        val queued = outbox.peekFirst() ?: break
                        try {
                            connectedClient.request(queued.first, queued.second)
                        } catch (error: ApiException) {
                            if (isSessionEnded(error)) {
                                endLocalSession()
                                break
                            }
                            if (isTransportFailure(error)) throw error
                            update(log = (snapshot.log.lineSequence().toList() +
                                "Queued message rejected: ${error.code}").takeLast(MAX_LOG_LINES).joinToString("\n"))
                        }
                        outbox.removeFirstOccurrence(queued)
                    }
                }
                if (sessionGeneration.get() != generation || stopping) {
                    connectedClient.close()
                    return@execute
                }
                reconnectAttempt = 0
                reconnectScheduled.set(false)
                update(Phase.CONNECTED, 100, "Connected through Tor", snapshot.log, null)
                scheduleKeepAlive()
            } catch (error: Throwable) {
                try { client?.close() } catch (_: Throwable) {}
                if (sessionGeneration.get() != generation || stopping) return@execute
                if (error is ApiException && error.code in setOf("tls_identity", "bad_address")) {
                    failPermanently(error)
                } else handleTransportFailure(error)
            } finally { if (pendingHandshake === client) pendingHandshake = null }
        }
    }

    private fun handleTransportFailure(error: Throwable) {
        if (stopping || !prefs.getBoolean(KEY_ACTIVE, false)) return
        try { api?.close() } catch (_: Throwable) {}
        api = null
        val reason = error.message ?: error.javaClass.simpleName
        val lines = (snapshot.log.lineSequence().filter(String::isNotBlank).toList() + "Connection failed: $reason")
            .takeLast(MAX_LOG_LINES)
        update(
            phase = Phase.RECONNECTING,
            status = "Connection interrupted; reconnecting…",
            log = lines.joinToString("\n"),
            error = reason,
        )
        val localProxyFailed = error is ConnectException ||
            (error is ApiException && error.code == "tor_proxy")
        scheduleReconnect(forceTorRestart = localProxyFailed)
    }

    private fun scheduleReconnect(forceTorRestart: Boolean = false) {
        if (stopping || !prefs.getBoolean(KEY_ACTIVE, false)) return
        if (!reconnectScheduled.compareAndSet(false, true)) return
        val generation = sessionGeneration.get()
        main.removeCallbacks(keepAlive)
        reconnectAttempt++
        val delay = min(RECONNECT_MAX_MS, RECONNECT_BASE_MS * (1L shl min(reconnectAttempt - 1, 4)))
        val restartTor = forceTorRestart || socksPort !in 1..65535 || reconnectAttempt >= 3
        update(status = if (restartTor) "Restarting Tor in ${delay / 1000}s…"
            else "Retrying onion connection in ${delay / 1000}s…")
        main.postDelayed({
            if (sessionGeneration.get() != generation) return@postDelayed
            reconnectScheduled.set(false)
            if (stopping || !prefs.getBoolean(KEY_ACTIVE, false)) return@postDelayed
            try {
                if (restartTor) {
                    socksPort = -1
                    torManager.stop()
                    torManager.start(bridges)
                } else connectEncryptedSession(socksPort)
            } catch (error: Throwable) {
                handleTransportFailure(error)
            }
        }, delay)
    }

    private fun scheduleKeepAlive() {
        main.removeCallbacks(keepAlive)
        if (currentUser != null && snapshot.phase == Phase.CONNECTED) {
            main.postDelayed(keepAlive, KEEP_ALIVE_MS)
        }
    }

    private fun isSessionEnded(error: Throwable): Boolean =
        error is ApiException && error.code in setOf("session_expired", "authentication_required")

    @Synchronized
    private fun endLocalSession() {
        currentUser = null
        authToken = null
        outbox.clear()
        main.removeCallbacks(keepAlive)
        if (snapshot.phase == Phase.CONNECTED) update(status = "Session ended")
    }

    private fun failPermanently(error: Throwable) {
        update(
            phase = Phase.FAILED,
            status = "Connection failed",
            error = error.message ?: error.javaClass.simpleName,
        )
    }

    private fun isTransportFailure(error: Throwable): Boolean = when (error) {
        is EOFException, is SocketException, is SocketTimeoutException, is IOException -> true
        is ApiException -> error.code in setOf("not_connected", "tor_proxy", "tor_connect", "tor_connect_timeout",
            "protocol", "crypto", "handshake")
        else -> error.cause?.let(::isTransportFailure) == true
    }

    private fun update(
        phase: Phase = snapshot.phase,
        progress: Int = snapshot.progress,
        status: String = snapshot.status,
        log: String = snapshot.log,
        error: String? = snapshot.error,
    ) {
        val next = Snapshot(phase, progress.coerceIn(0, 100), status, log, error, snapshot.revision + 1)
        snapshot = next
        if (foreground) notificationManager().notify(NOTIFICATION_ID, notification(next))
        main.post {
            listeners.forEach { listener ->
                try { listener.onStateChanged(next) } catch (_: Throwable) {}
            }
        }
    }

    private fun ensureForeground() {
        if (foreground) return
        val notification = notification(snapshot.copy(phase = Phase.STARTING_TOR, status = "Starting Tor…"))
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING)
        } else {
            @Suppress("DEPRECATION")
            startForeground(NOTIFICATION_ID, notification)
        }
        foreground = true
    }

    private fun notification(state: Snapshot): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, EnigmaConnectionService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val english = prefersEnglish()
        val text = when (state.phase) {
            Phase.IDLE -> if (english) "Waiting to connect" else "Ожидание подключения"
            Phase.STARTING_TOR -> if (english) "Connecting to Tor… ${state.progress}%" else "Подключаемся к Tor… ${state.progress}%"
            Phase.CONNECTING -> if (english) "Connecting to the server…" else "Подключаемся к серверу…"
            Phase.CONNECTED -> if (english) "Connected" else "Подключено"
            Phase.RECONNECTING -> if (english) "Reconnecting…" else "Восстанавливаем соединение…"
            Phase.FAILED -> if (english) "Connection failed" else "Подключение не удалось"
        }
        val disconnect = if (english) "Disconnect" else "Отключиться"
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("Enigma Mobile")
            .setContentText(text)
            .setContentIntent(openIntent)
            .setOngoing(state.phase != Phase.IDLE && state.phase != Phase.FAILED)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .addAction(Notification.Action.Builder(null, disconnect, stopIntent).build())
            .build()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                if (prefersEnglish()) "Enigma connection" else "Подключение Enigma",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
            }
            notificationManager().createNotificationChannel(channel)
        }
    }

    private fun prefersEnglish(): Boolean = prefs.getString("language", "ru") == "en"

    private fun notificationManager(): NotificationManager =
        getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

    private fun acquireWakeLock() {
        main.removeCallbacks(renewWakeLock)
        try { wakeLock?.takeIf { it.isHeld }?.release() } catch (_: Throwable) {}
        val power = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "$packageName:tor-session").apply {
            setReferenceCounted(false)
            acquire(WAKE_LOCK_TIMEOUT_MS)
        }
        main.postDelayed(renewWakeLock, WAKE_LOCK_RENEW_MS)
    }

    private fun releaseWakeLock() {
        main.removeCallbacks(renewWakeLock)
        try { wakeLock?.takeIf { it.isHeld }?.release() } catch (_: Throwable) {}
        wakeLock = null
    }

    companion object {
        private const val PREFS = "enigma-mobile-public"
        private const val KEY_ACTIVE = "background_service_active"
        private const val KEY_ADDRESS = "address"
        private const val KEY_BRIDGES = "bridges"
        private const val CHANNEL_ID = "enigma_connection"
        private const val NOTIFICATION_ID = 1103
        private const val MAX_LOG_LINES = 100
        private const val KEEP_ALIVE_MS = 45_000L
        private const val RECONNECT_BASE_MS = 3_000L
        private const val RECONNECT_MAX_MS = 60_000L
        private const val WAKE_LOCK_TIMEOUT_MS = 10L * 60L * 1000L
        private const val WAKE_LOCK_RENEW_MS = 9L * 60L * 1000L
        private const val MAX_INLINE_IMAGE_SIZE = 25L * 1024L * 1024L

        private const val ACTION_CONNECT = "org.enigma.mobile.CONNECT"
        private const val ACTION_STOP = "org.enigma.mobile.STOP"
        private const val EXTRA_ADDRESS = "address"
        private const val EXTRA_BRIDGES = "bridges"

        fun connect(context: Context, address: String, bridges: String) {
            val intent = Intent(context, EnigmaConnectionService::class.java)
                .setAction(ACTION_CONNECT)
                .putExtra(EXTRA_ADDRESS, address)
                .putExtra(EXTRA_BRIDGES, bridges)
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent)
            else context.startService(intent)
        }

        fun stop(context: Context) {
            context.startService(Intent(context, EnigmaConnectionService::class.java).setAction(ACTION_STOP))
        }
    }
}
