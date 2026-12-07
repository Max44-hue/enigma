package org.enigma.mobile

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.app.Dialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.Settings
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.text.InputType
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.*
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.Executors
import java.util.concurrent.ConcurrentHashMap
import java.security.MessageDigest
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : Activity() {
    private val io = Executors.newSingleThreadExecutor()
    private val files = Executors.newFixedThreadPool(2)
    private val main = Handler(Looper.getMainLooper())
    private var connectionService: EnigmaConnectionService? = null
    private var serviceBound = false
    private var user: JSONObject? = null
    private var resumed = false
    private var pollBusy = false
    private var syncHead = ""
    private var page = "connect"
    private var homeTab = "chats"
    private var homeRows = mutableListOf<JSONObject>()
    private var allHomeRows = emptyList<JSONObject>()
    private var homeQuery = ""
    private val avatarCache = LinkedHashMap<String, Pair<String, Bitmap>>()
    private var current: JSONObject? = null
    private var messageBox: LinearLayout? = null
    private var messageScroll: ScrollView? = null
    private var composer: EditText? = null
    private var replyTo: JSONObject? = null
    private var replyBar: LinearLayout? = null
    private var jumpToLatest: Button? = null
    private var lastDisplayedMessage = 0L
    private var pendingNewMessages = 0
    private var chatAtBottom = true
    private var pendingUpload: JSONObject? = null
    private var profilePhotoResult: ((Bitmap) -> Unit)? = null
    private var wallpaperBitmap: Bitmap? = null
    private var colorTheme = ""
    private data class TransferEntry(val name: String, var status: String)
    private val transfers = mutableListOf<TransferEntry>()
    private var transferList: LinearLayout? = null
    private var syncText: TextView? = null
    private var lastMessageSignature = ""
    private var anchorBeforeId: Long? = null
    private var lastReceiptKey = ""
    private var lastReceiptId = 0L
    private val deliveredCache = ConcurrentHashMap<String, Long>()
    private var registrationToken: String? = null
    private var pendingDownload: JSONObject? = null
    private var darkTheme = false
    private var language = "ru"
    private var torProgress: ProgressBar? = null
    private var torStatus: TextView? = null
    private var torLog: TextView? = null
    private var torConnectButton: Button? = null
    private var lastServiceErrorRevision = -1L
    private val photoCache = object : LinkedHashMap<Int, ByteArray>(16, 0.75f, true) {}
    private var photoCacheBytes = 0L
    private val photoLoading = mutableSetOf<Int>()
    private val photoViews = mutableMapOf<Int, MutableList<ImageView>>()
    private val photoStatuses = mutableMapOf<Int, MutableList<TextView>>()
    private val photoMetadata = mutableMapOf<Int, JSONObject>()

    private val prefs by lazy { getSharedPreferences("enigma-mobile-public", MODE_PRIVATE) }

    private val serviceListener = EnigmaConnectionService.Listener { state ->
        main.post { renderServiceState(state) }
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val local = binder as? EnigmaConnectionService.LocalBinder ?: return
            connectionService = local.service()
            serviceBound = true
            connectionService?.addListener(serviceListener)
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            connectionService?.removeListener(serviceListener)
            connectionService = null
            serviceBound = false
        }
    }

    private val pollRunnable = object : Runnable {
        override fun run() {
            if (!resumed) return
            if (user != null && !pollBusy) {
                when (page) {
                    "conversation" -> refreshConversation(background = true)
                    "home" -> refreshHome(background = true)
                }
            }
            main.postDelayed(this, when {
                user == null -> 2_000
                page == "conversation" -> 3_000
                else -> 4_000
            })
        }
    }

    private fun restartPolling(delayMs: Long = 500L) {
        if (!resumed) return
        main.removeCallbacks(pollRunnable)
        main.postDelayed(pollRunnable, delayMs)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        try {
            darkTheme = prefs.getBoolean("dark_theme", false)
            colorTheme = prefs.getString("color_theme", "").orEmpty()
            language = prefs.getString("language", "ru") ?: "ru"
            if (Build.VERSION.SDK_INT >= 30) window.setDecorFitsSystemWindows(false)
            showConnect()
        } catch (error: Throwable) {
            showStartupFailure(error)
        }
    }

    override fun onStart() {
        super.onStart()
        if (!serviceBound) {
            bindService(
                Intent(this, EnigmaConnectionService::class.java),
                serviceConnection,
                Context.BIND_AUTO_CREATE,
            )
        }
    }

    override fun onResume() {
        super.onResume(); resumed = true
        restartPolling(750)
    }

    override fun onPause() {
        resumed = false; main.removeCallbacks(pollRunnable); super.onPause()
    }

    override fun onStop() {
        if (serviceBound) {
            connectionService?.removeListener(serviceListener)
            try { unbindService(serviceConnection) } catch (_: Throwable) {}
            serviceBound = false
            connectionService = null
        }
        super.onStop()
    }

    override fun onDestroy() {
        main.removeCallbacksAndMessages(null); io.shutdownNow(); files.shutdownNow(); super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == UPLOAD_FILE_REQUEST) {
            val target = pendingUpload
            pendingUpload = null
            if (resultCode == RESULT_OK && target != null) data?.data?.let { uploadAttachment(target, it) }
            return
        }
        if (requestCode == AVATAR_REQUEST || requestCode == WALLPAPER_REQUEST) {
            val deliver = profilePhotoResult
            profilePhotoResult = null
            val uri = data?.data ?: return
            if (resultCode != RESULT_OK) return
            files.execute {
                try {
                    val bitmap = decodePersonalImage(contentResolver, uri, if (requestCode == AVATAR_REQUEST) 1600 else 2048)
                    if (requestCode == AVATAR_REQUEST) main.post { if (page == "profile") deliver?.invoke(bitmap) }
                    else {
                        val file = android.util.AtomicFile(java.io.File(filesDir, "chat-wallpaper.jpg"))
                        val output = file.startWrite()
                        try {
                            check(bitmap.compress(Bitmap.CompressFormat.JPEG, 90, output))
                            file.finishWrite(output)
                        } catch (error: Exception) {
                            file.failWrite(output)
                            throw error
                        }
                        prefs.edit().putString("chat_wallpaper", "custom").apply()
                        main.post { wallpaperBitmap = bitmap; toast(t("Обои установлены", "Wallpaper set")) }
                    }
                } catch (error: Exception) { main.post { showError(error) } }
            }
            return
        }
        if (requestCode != SAVE_FILE_REQUEST) return
        val metadata = pendingDownload
        pendingDownload = null
        if (resultCode == RESULT_OK && data?.data != null && metadata != null) {
            downloadAttachment(metadata, data.data!!)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        when (page) {
            "conversation", "settings" -> showHome(homeTab)
            "security", "profile", "transfers" -> showSettings()
            "recovery" -> showAuth()
            "auth" -> { disconnectAll(); showConnect() }
            "home" -> moveTaskToBack(true)
            else -> super.onBackPressed()
        }
    }

    private fun showConnect() {
        page = "connect"; current = null
        val screen = scrollScreen()
        screen.content.apply {
            addView(title("Enigma Mobile", 28f))
            addView(section(t("Мосты Tor", "Tor bridges")))
            val bridges = input(t("obfs4-мосты, по одному в строке", "obfs4 bridges, one per line"), multi = true).apply {
                setText(prefs.getString("bridges", "")); minLines = 4; maxLines = 8
            }
            addView(bridges)
            addView(body(t("Мосты можно получить в @GetBridgesBot.", "Get bridges from @GetBridgesBot.")))

            addView(section(t("Сервер Enigma", "Enigma server")))
            val address = input(t("Вставьте ссылку на сервер", "Paste the server link"), multi = true).apply {
                setText(prefs.getString("address", "")); minLines = 2; maxLines = 4
            }
            addView(address)
            val status = body(t("Ожидание подключения", "Waiting to connect")).apply { setTextColor(PURPLE); setTypeface(typeface, Typeface.BOLD) }
            val progress = ProgressBar(this@MainActivity, null, android.R.attr.progressBarStyleHorizontal).apply {
                isIndeterminate = false; max = 100; progress = 0
                layoutParams = LinearLayout.LayoutParams(match, dp(18)).apply { setMargins(dp(4), dp(8), dp(4), dp(6)) }
            }
            lateinit var connect: Button
            connect = button(t("Подключиться", "Connect")) {
                try { AddressParser.parse(address.text.toString()) }
                catch (e: Exception) { showError(e); return@button }
                if (bridges.text.isBlank()) { toast(t("Вставьте хотя бы один obfs4-мост", "Paste at least one obfs4 bridge")); return@button }
                prefs.edit().putString("address", address.text.toString().trim()).putString("bridges", bridges.text.toString().trim()).apply()
                connect.isEnabled = false; progress.progress = 0; status.text = t("Подключаемся к Tor…", "Connecting to Tor…")
                torLog?.text = ""
                requestNotificationPermission()
                EnigmaConnectionService.connect(this@MainActivity, address.text.toString(), bridges.text.toString())
            }
            torConnectButton = connect; torProgress = progress; torStatus = status
            addView(row().apply {
                addView(connect, LinearLayout.LayoutParams(0, wrap, 1f))
                addView(button(t("Остановить", "Stop")) {
                    connectionService?.disconnect(stopService = true) ?: EnigmaConnectionService.stop(this@MainActivity)
                    user = null; progress.progress = 0
                    status.text = t("Подключение остановлено", "Connection stopped")
                })
            })
            addView(progress); addView(status)
            val diagnostics = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                visibility = View.GONE
            }
            lateinit var diagnosticsButton: Button
            diagnosticsButton = button(t("Показать диагностику", "Show diagnostics")) {
                val show = diagnostics.visibility != View.VISIBLE
                diagnostics.visibility = if (show) View.VISIBLE else View.GONE
                diagnosticsButton.text = if (show) t("Скрыть диагностику", "Hide diagnostics")
                    else t("Показать диагностику", "Show diagnostics")
            }
            addView(diagnosticsButton)
            addView(diagnostics)
            diagnostics.addView(section(t("Журнал подключения", "Connection log")))
            val logView = TextView(this@MainActivity).apply {
                textSize = 11f; setTextColor(MUTED); setTextIsSelectable(true); typeface = Typeface.MONOSPACE
                setPadding(dp(10), dp(10), dp(10), dp(10)); minLines = 5; maxLines = 12
                background = rounded(FIELD, 10f, STROKE)
            }
            torLog = logView; diagnostics.addView(logView)
            diagnostics.addView(button(t("Очистить кэш Tor", "Clear Tor cache")) {
                val service = connectionService
                if (service == null) {
                    toast(t("Служба подключения ещё загружается", "Connection service is still loading"))
                    return@button
                }
                service.clearTorCache { freed ->
                    if (freed < 0) toast(t("Сначала остановите Tor", "Stop Tor first"))
                    else toast(t("Освобождено ${formatBytes(freed)}", "Freed ${formatBytes(freed)}"))
                }
            })
        }
        setContentView(screen.root)
        connectionService?.snapshot()?.let(::renderServiceState)
    }

    private fun clearAccountView() {
        user = null
        current = null
        homeRows.clear()
        allHomeRows = emptyList()
        homeQuery = ""
        deliveredCache.clear()
        syncHead = ""
        lastReceiptKey = ""
        lastReceiptId = 0L
        pendingDownload = null
        pendingUpload = null
        profilePhotoResult = null
        replyTo = null
        avatarCache.clear()
        transfers.clear()
        photoViews.clear(); photoStatuses.clear()
        photoCache.clear(); photoCacheBytes = 0; photoLoading.clear(); photoMetadata.clear()
    }

    private fun disconnectAll() {
        connectionService?.disconnect(stopService = true) ?: EnigmaConnectionService.stop(this)
        clearAccountView()
    }

    private fun showAuth(registerFirst: Boolean = false) {
        page = "auth"; current = null
        val screen = scrollScreen()
        val root = screen.content
        root.addView(row().apply {
            addView(title("Enigma", 26f), LinearLayout.LayoutParams(0, wrap, 1f))
            addView(button(t("Отключиться", "Disconnect")) { disconnectAll(); showConnect() })
        })
        val tabs = row(); val form = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(tabs); root.addView(form)

        fun loginForm() {
            form.removeAllViews()
            val name = input(t("Логин", "Username"))
            val password = input(t("Пароль", "Password"), password = true)
            form.addView(section(t("Вход", "Sign in"))); form.addView(name); form.addView(password)
            form.addView(button(t("Войти", "Sign in")) {
                if (name.text.isBlank() || password.text.isBlank()) { toast(t("Введите логин и пароль", "Enter username and password")); return@button }
                val payload = JSONObject().put("username", name.text.toString()).put("password", password.text.toString())
                    .put("platform", "android")
                password.text.clear()
                busyRequest(t("Выполняется вход…", "Signing in…"), "login", payload) { result ->
                    user = result; deliveredCache.clear(); showHome("chats"); restartPolling(250)
                }
            })
            form.addView(button(t("Забыли пароль?", "Forgot password?")) {
                showPasswordRecovery(name.text.toString())
            })
        }
        fun registerForm() {
            form.removeAllViews()
            val name = input(t("Логин", "Username"))
            val email = input("Email", email = true)
            val password = input(t("Пароль (не менее 10 символов)", "Password (at least 10 characters)"), password = true)
            form.addView(section(t("Регистрация", "Register"))); form.addView(name); form.addView(email); form.addView(password)
            form.addView(button(t("Отправить код на почту", "Send verification code")) {
                busyRequest(t("Отправка кода…", "Sending code…"), "register", JSONObject()
                    .put("username", name.text.toString()).put("email", email.text.toString()).put("password", password.text.toString())) { result ->
                    registrationToken = result.optString("token")
                    showVerificationDialog(result.optString("development_code", ""))
                }
            })
        }
        tabs.addView(button(t("Вход", "Sign in")) { loginForm() }, LinearLayout.LayoutParams(0, wrap, 1f))
        tabs.addView(button(t("Регистрация", "Register")) { registerForm() }, LinearLayout.LayoutParams(0, wrap, 1f))
        if (registerFirst) registerForm() else loginForm()
        setContentView(screen.root)
    }

    private fun showPasswordRecovery(username: String) {
        val screen = scrollScreen()
        page = "recovery"
        val root = screen.content
        root.addView(button(t("Назад ко входу", "Back to sign in")) { showAuth() })
        root.addView(title(t("Восстановление пароля", "Password recovery"), 24f))
        val name = input(t("Логин", "Username")).apply { setText(username) }
        val email = input(t("Почта аккаунта", "Account email"), email = true)
        val code = input(t("Код из письма", "Email recovery code"), password = true)
        val password = input(t("Новый пароль", "New password"), password = true)
        val confirm = input(t("Повторите пароль", "Confirm password"), password = true)
        val status = body("")
        root.addView(name)
        root.addView(email)
        root.addView(button(t("Отправить код", "Send recovery code")) {
            if (name.text.isBlank() || email.text.isBlank()) {
                status.text = t("Введите логин и почту аккаунта.", "Enter the username and account email.")
                return@button
            }
            busyRequest(null, "request_password_reset", JSONObject().put("username", name.text.toString())
                .put("email", email.text.toString())) {
                status.text = t("Если данные совпадают, придёт код на 15 минут.",
                                "If the information matches, a code valid for 15 minutes will be emailed.")
            }
        })
        root.addView(status)
        root.addView(code)
        root.addView(password)
        root.addView(confirm)
        root.addView(button(t("Восстановить пароль", "Reset password")) {
            val newPassword = password.text.toString()
            if (code.text.isBlank()) { toast(t("Вставьте код из письма.", "Enter the code from the email.")); return@button }
            if (!passwordMatches(newPassword, confirm.text.toString())) return@button
            val payload = JSONObject().put("code", code.text.toString().trim()).put("new_password", newPassword)
            password.text.clear()
            confirm.text.clear()
            busyRequest(null, "reset_password", payload) {
                code.text.clear()
                showAuth()
                toast(t("Пароль восстановлен. Войдите с новым паролем.", "Password reset. Sign in with the new password."))
            }
        })
        setContentView(screen.root)
    }

    private fun showVerificationDialog(developmentCode: String) {
        val code = input(t("Код из письма", "Code from email"), number = true)
        val wrapper = dialogContainer().apply {
            addView(body(t("Введите шестизначный код подтверждения.", "Enter the six-digit verification code.") + if (developmentCode.isNotBlank()) "\n${t("Тестовый код", "Development code")}: $developmentCode" else ""))
            addView(code)
        }
        AlertDialog.Builder(this).setTitle(t("Подтверждение email", "Verify email")).setView(wrapper)
            .setNegativeButton(t("Позже", "Later"), null)
            .setPositiveButton(t("Подтвердить", "Verify")) { _, _ ->
                val token = registrationToken ?: return@setPositiveButton
                busyRequest(t("Проверка кода…", "Verifying code…"), "verify_registration", JSONObject().put("token", token).put("code", code.text.toString())) {
                    registrationToken = null; toast(t("Учётная запись создана. Теперь войдите.", "Account created. You can now sign in.")); showAuth()
                }
            }.show()
    }

    private fun showHome(tab: String = homeTab) {
        page = "home"; current = null; homeTab = tab; syncHead = ""
        val root = fixedRoot()
        root.addView(row().apply {
            addView(title(if (tab == "requests") t("Заявки", "Requests") else t("Чаты и группы", "Chats and groups"), 24f), LinearLayout.LayoutParams(0, wrap, 1f))
            addView(button("＋") { showCreateMenu() }.apply { textSize = 23f; contentDescription = "Создать чат или группу" })
            addView(button("⚙") { showSettings() }.apply { textSize = 22f; contentDescription = t("Настройки", "Settings") })
        })
        root.addView(body("${t("Ваш ID", "Your ID")}: ${user?.optString("public_id") ?: "—"}").apply {
            setOnClickListener {
                val id = user?.optString("public_id") ?: return@setOnClickListener
                clipboard().setPrimaryClip(ClipData.newPlainText("Enigma ID", id)); toast(t("ID скопирован", "ID copied"))
            }
        })
        root.addView(row().apply {
            addView(button(t("Чаты", "Chats")) { showHome("chats") }, LinearLayout.LayoutParams(0, wrap, 1f))
            addView(button(t("Заявки", "Requests")) { showHome("requests") }, LinearLayout.LayoutParams(0, wrap, 1f))
            addView(button(t("Обновить", "Refresh")) { refreshHome(false) }, LinearLayout.LayoutParams(0, wrap, 1f))
        })
        if (tab == "chats") root.addView(input(t("Поиск чатов", "Search chats")).apply {
            setText(homeQuery)
            addTextChangedListener(object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                    homeQuery = s?.toString().orEmpty()
                    renderHomeRows()
                }
                override fun afterTextChanged(s: android.text.Editable?) = Unit
            })
        })
        val status = body(t("Загрузка…", "Loading…")).also { syncText = it }; root.addView(status)
        val list = ListView(this).apply {
            dividerHeight = dp(1)
            setPadding(0, dp(4), 0, dp(12))
            onItemClickListener = AdapterView.OnItemClickListener { _, _, position, _ ->
                if (position in homeRows.indices) openConversation(homeRows[position])
            }
        }
        list.tag = "home-list"
        root.addView(list, LinearLayout.LayoutParams(match, 0, 1f))
        setContentView(root); refreshHome(false); restartPolling(1_000)
    }

    private fun refreshHome(background: Boolean) {
        if (pollBusy || user == null) return
        pollBusy = true
        val selectedTab = homeTab
        val account = user?.optString("public_id")
        val cachedAvatars = avatarCache.mapValues { it.value.first }
        if (!background) syncText?.text = t("Загрузка…", "Loading…")
        io.execute {
            try {
                val head = serviceRequest("sync_head").optString("head")
                if (background && head == syncHead) {
                    main.post { pollBusy = false }
                    return@execute
                }
                val rows = mutableListOf<JSONObject>()
                if (selectedTab == "chats") {
                    jsonObjects(serviceRequest("list_chats").optJSONArray("chats")).forEach { rows += JSONObject(it.toString()).put("_kind", "chat").put("_request", false) }
                    jsonObjects(serviceRequest("list_groups").optJSONArray("groups")).forEach { rows += JSONObject(it.toString()).put("_kind", "group").put("_request", false) }
                } else {
                    jsonObjects(serviceRequest("list_chat_requests").optJSONArray("requests")).forEach { rows += JSONObject(it.toString()).put("_kind", "chat").put("_request", true) }
                    jsonObjects(serviceRequest("list_group_requests").optJSONArray("requests")).forEach { rows += JSONObject(it.toString()).put("_kind", "group").put("_request", true) }
                }
                rows.sortByDescending { it.optString("last_at").ifBlank { it.optString("created_at") } }
                try { markDelivered(rows) } catch (_: Throwable) { /* Retry on the next refresh. */ }
                val newAvatars = mutableMapOf<String, Pair<String, Bitmap>>()
                if (selectedTab == "chats") {
                    rows.take(36).filter {
                        val revision = it.optString("peer_avatar_revision")
                        revision.isNotBlank() && cachedAvatars[it.optString("peer_public_id")] != revision
                    }.chunked(12).forEach { batch ->
                        val ids = JSONArray(batch.map { it.optString("peer_public_id") })
                        runCatching { serviceRequest("get_chat_avatars", JSONObject().put("public_ids", ids)) }
                            .getOrNull()?.let { result ->
                                jsonObjects(result.optJSONArray("avatars")).forEach { item ->
                                    decodeAvatar(item.optString("avatar"))?.let { bitmap ->
                                        newAvatars[item.optString("public_id")] =
                                            item.optString("avatar_revision") to bitmap
                                    }
                                }
                            }
                    }
                }
                main.post {
                    pollBusy = false
                    if (page != "home" || homeTab != selectedTab || user?.optString("public_id") != account) return@post
                    syncHead = head
                    avatarCache.putAll(newAvatars)
                    while (avatarCache.size > 64) avatarCache.remove(avatarCache.keys.first())
                    allHomeRows = rows
                    renderHomeRows()
                    syncText?.text = if (rows.isEmpty()) t("Здесь пока пусто", "Nothing here yet") else "${t("Обновлено", "Updated")}: ${clock()}"
                }
            } catch (e: Throwable) { main.post { pollBusy = false; if (!background) showError(e) else syncText?.text = t("Связь прервана — повторю автоматически", "Connection interrupted — retrying automatically") } }
        }
    }

    private fun renderHomeRows() {
        val list = window.decorView.findViewWithTag<ListView>("home-list") ?: return
        val query = homeQuery.trim()
        val rows = allHomeRows.filter { row ->
            homeTab != "chats" || query.isBlank() || conversationTitle(row).contains(query, ignoreCase = true) ||
                row.optString("peer_public_id").contains(query, ignoreCase = true)
        }
        homeRows = rows.toMutableList()
        val previous = list.firstVisiblePosition
        val offset = list.getChildAt(0)?.top ?: 0
        list.adapter = object : ArrayAdapter<JSONObject>(this, android.R.layout.simple_list_item_1, rows) {
            override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                val chat = rows[position]
                val label = rowLabel(chat)
                val picture = avatarCache[chat.optString("peer_public_id")]
                    ?.takeIf { it.first == chat.optString("peer_avatar_revision") }?.second
                val icon = if (picture != null) ImageView(this@MainActivity).apply {
                    setImageBitmap(picture); scaleType = ImageView.ScaleType.CENTER_CROP; clipToOutline = true
                    background = rounded(FIELD, 100f)
                } else TextView(this@MainActivity).apply {
                    text = conversationTitle(chat).trim().split(Regex("\\s+")).take(2)
                        .joinToString("") { it.take(1).uppercase() }.ifBlank { "?" }
                    textSize = 16f; gravity = Gravity.CENTER; setTextColor(Color.WHITE)
                    background = rounded(0xFF684892.toInt(), 100f)
                }
                return row().apply {
                    minimumHeight = dp(66)
                    setPadding(dp(8), dp(5), dp(8), dp(5))
                    addView(icon, LinearLayout.LayoutParams(dp(42), dp(42)).apply { marginEnd = dp(10) })
                    addView(LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.VERTICAL
                        addView(TextView(this@MainActivity).apply {
                            text = label.substringBefore('\n'); textSize = 17f; setTextColor(DARK)
                            setTypeface(typeface, Typeface.BOLD); maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.END
                        })
                        addView(TextView(this@MainActivity).apply {
                            text = label.substringAfter('\n', ""); textSize = 14f; setTextColor(MUTED)
                            maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.END
                        })
                    }, LinearLayout.LayoutParams(0, wrap, 1f))
                }
            }
        }
        if (previous in rows.indices) list.setSelectionFromTop(previous, offset)
    }

    private fun rowLabel(row: JSONObject): String {
        val kind = row.optString("_kind")
        val request = row.optBoolean("_request")
        val unread = row.optInt("unread_count")
        val badge = if (unread > 0) " · $unread ${t("новых", "unread")}" else ""
        if (request) {
            val prefix = if (kind == "chat") "Chat · ${t("Заявка", "Request")}" else "Group · ${t("Заявка", "Request")}"
            val direction = if (row.optString("direction", "incoming") == "incoming") t("Входящая", "Incoming") else t("Исходящая", "Outgoing")
            val name = row.optString("name").ifBlank { row.optString("requester_username").ifBlank { row.optString("recipient_names", t("Без имени", "Unnamed")) } }
            return "$prefix — $direction$badge\n$name · ${row.optString("last_body")}".trim()
        }
        return if (kind == "chat") {
            "${conversationTitle(row)}$badge\n${row.optString("last_body", t("Нет сообщений", "No messages"))}"
        } else {
            "${row.optString("name", t("Группа", "Group"))}$badge · ${row.optInt("member_count")} ${t("уч.", "members")}\n${row.optString("last_body", t("Нет сообщений", "No messages"))}"
        }
    }

    private fun openConversation(row: JSONObject) {
        current = row; page = "conversation"; lastMessageSignature = ""; anchorBeforeId = null; syncHead = ""
        replyTo = null; replyBar = null; composer = null
        lastDisplayedMessage = 0; pendingNewMessages = 0; chatAtBottom = true
        lastReceiptKey = ""; lastReceiptId = 0L
        val root = fixedRoot()
        root.addView(row().apply {
            addView(button("‹") { showHome(homeTab) }.apply { textSize = 28f; contentDescription = "Назад" })
            addView(title(conversationTitle(row), 20f), LinearLayout.LayoutParams(0, wrap, 1f))
            addView(button("⋮") { showConversationMenu(row) }.apply { contentDescription = t("Поиск и переход", "Search and navigation") })
            if (row.optString("_kind") == "group" && !row.optBoolean("_request")) {
                addView(button(t("Участники", "Members")) { showMembers(row.optInt("id")) })
            }
        })
        root.addView(body(t("Загрузка сообщений…", "Loading messages…")).also { syncText = it })
        val messages = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(8), dp(8), dp(8), dp(8)) }
        messageBox = messages
        val scroll = ScrollView(this).apply { isFillViewport = true; addView(messages) }; messageScroll = scroll
        val history = FrameLayout(this)
        chatWallpaper()?.let { bitmap ->
            history.addView(ImageView(this).apply { setImageBitmap(bitmap); scaleType = ImageView.ScaleType.CENTER_CROP },
                FrameLayout.LayoutParams(match, match))
            history.addView(View(this).apply { setBackgroundColor(if (darkTheme) 0x66000000 else 0x35FFFFFF) },
                FrameLayout.LayoutParams(match, match))
        }
        history.addView(scroll, FrameLayout.LayoutParams(match, match))
        jumpToLatest = button(t("К последним", "Latest")) { openLatestMessages() }.also { jump ->
            jump.visibility = View.GONE
            history.addView(jump, FrameLayout.LayoutParams(wrap, wrap, Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL)
                .apply { bottomMargin = dp(8) })
        }
        scroll.setOnScrollChangeListener { _, _, _, _, _ ->
            if (messageScroll !== scroll || current !== row) return@setOnScrollChangeListener
            chatAtBottom = !scroll.canScrollVertically(1)
            if (chatAtBottom && anchorBeforeId == null) {
                pendingNewMessages = 0
                if (lastDisplayedMessage > 0) acknowledgeConversation(row, lastDisplayedMessage)
            }
            updateJumpButton()
        }
        scroll.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            if (messageScroll === scroll && chatAtBottom && anchorBeforeId == null) {
                scroll.post { if (messageScroll === scroll && chatAtBottom) scroll.scrollTo(0, messages.height) }
            }
        }
        root.addView(history, LinearLayout.LayoutParams(match, 0, 1f))

        val incoming = row.optBoolean("_request") && row.optString("direction", "incoming") == "incoming"
        if (incoming) {
            root.addView(row().apply {
                addView(button(t("Отклонить", "Reject")) { respond(false) }, LinearLayout.LayoutParams(0, wrap, 1f))
                addView(button(t("Принять", "Accept")) { respond(true) }, LinearLayout.LayoutParams(0, wrap, 1f))
            })
        } else {
            replyBar = row().apply { visibility = View.GONE }.also(root::addView)
            val input = input(t("Сообщение", "Message"), multi = true).apply { minLines = 1; maxLines = 4 }; composer = input
            root.addView(row().apply {
                if (!row.optBoolean("_request")) addView(button("＋") { chooseUpload(row) }.apply {
                    contentDescription = t("Прикрепить файл", "Attach file")
                    minimumWidth = dp(48)
                })
                addView(input, LinearLayout.LayoutParams(0, wrap, 1f))
                addView(button("➤") { sendCurrentMessage() }.apply { textSize = 23f; contentDescription = t("Отправить", "Send") })
            })
        }
        setContentView(root); refreshConversation(false); restartPolling(1_000)
    }

    private fun conversationTitle(row: JSONObject): String = when (row.optString("_kind")) {
        "group" -> row.optString("name", t("Группа", "Group"))
        else -> row.optString("peer_display_name").ifBlank { row.optString("peer_username").ifBlank {
            row.optString("requester_username").ifBlank { row.optString("requester_public_id", t("Чат", "Chat")) }
        } }
    }

    private fun refreshConversation(background: Boolean) {
        val row = current ?: return
        if (pollBusy) return
        pollBusy = true
        if (!background) syncText?.text = t("Загрузка сообщений…", "Loading messages…")
        val actionPayload = messageRequest(row)
        anchorBeforeId?.let { actionPayload.second.put("before_id", it) }
        io.execute {
            try {
                val head = serviceRequest("sync_head").optString("head")
                if (background && head == syncHead) {
                    main.post { pollBusy = false }
                    return@execute
                }
                val result = serviceRequest(actionPayload.first, actionPayload.second.put("limit", 100))
                val messages = jsonObjects(result.optJSONArray("messages"))
                val signature = messages.joinToString("|") {
                    "${it.optLong("id")}:${it.optString("reply_body")}:${it.optString("reply_sender_display_name")}:${it.optString("sender_display_name")}:${it.optString("delivery_status")}:${it.optJSONObject("delivery")}"
                }
                main.post {
                    pollBusy = false
                    if (page != "conversation" || current !== row) return@post
                    syncHead = head
                    if (signature != lastMessageSignature) {
                        lastMessageSignature = signature; renderMessages(messages)
                    }
                    syncText?.text = "${t("Обновлено", "Updated")}: ${clock()}"
                }
            } catch (e: Throwable) { main.post { pollBusy = false; syncText?.text = t("Не удалось обновить", "Could not refresh"); if (!background) showError(e) } }
        }
    }

    private fun messageRequest(row: JSONObject): Pair<String, JSONObject> {
        val kind = row.optString("_kind"); val request = row.optBoolean("_request")
        return if (kind == "chat") {
            if (request) "get_chat_request_messages" to JSONObject().put("request_id", row.optInt("id"))
            else "get_messages" to JSONObject().put("chat_id", row.optInt("id"))
        } else {
            val groupId = if (request) row.optInt("group_id") else row.optInt("id")
            (if (request) "get_group_request_messages" else "get_group_messages") to JSONObject().put("group_id", groupId)
        }
    }

    private fun receiptTarget(row: JSONObject): Pair<String, Int> {
        val kind = row.optString("_kind")
        val request = row.optBoolean("_request")
        val id = if (kind == "group" && request) row.optInt("group_id") else row.optInt("id")
        return (if (request) "${kind}_request" else kind) to id
    }

    private fun markDelivered(rows: List<JSONObject>) {
        val pending = rows.filter { !it.optBoolean("_request") || it.optString("direction") == "incoming" }
            .mapNotNull { row ->
                val latest = row.optLong("last_message_id")
                if (latest <= 0) return@mapNotNull null
                val (kind, id) = receiptTarget(row)
                val key = "$kind:$id"
                if (latest <= (deliveredCache[key] ?: 0L)) null
                else Triple(key, latest, JSONObject().put("kind", kind)
                    .put("conversation_id", id).put("message_id", latest))
            }
        pending.chunked(100).forEach { batch ->
            val array = JSONArray()
            batch.forEach { array.put(it.third) }
            serviceRequest("mark_delivered_batch", JSONObject().put("receipts", array))
            batch.forEach { (key, latest, _) -> deliveredCache[key] = maxOf(deliveredCache[key] ?: 0L, latest) }
        }
    }

    private fun acknowledgeConversation(row: JSONObject, latest: Long) {
        val (kind, id) = receiptTarget(row)
        val key = "$kind:$id"
        if (key == lastReceiptKey && latest <= lastReceiptId) return
        io.execute {
            try {
                serviceRequest("mark_conversation", JSONObject()
                    .put("kind", kind).put("conversation_id", id)
                    .put("delivered_id", latest).put("read_id", latest))
                deliveredCache[key] = maxOf(deliveredCache[key] ?: 0L, latest)
                main.post { lastReceiptKey = key; lastReceiptId = maxOf(lastReceiptId, latest) }
            } catch (_: Throwable) { /* A later refresh retries the receipt. */ }
        }
    }

    private fun showConversationMenu(row: JSONObject) {
        val items = mutableListOf(t("Поиск по переписке", "Search messages"), t("К последним", "Latest messages"))
        if (row.optLong("last_unread_id") > 0) items.add(t("К последнему непрочитанному", "Last unread message"))
        AlertDialog.Builder(this).setTitle(t("Переписка", "Conversation"))
            .setItems(items.toTypedArray()) { _, which ->
                when (which) {
                    0 -> showMessageSearch(row)
                    1 -> openLatestMessages()
                    else -> { anchorBeforeId = row.optLong("last_unread_id") + 1; lastMessageSignature = ""; refreshConversation(false) }
                }
            }.show()
    }

    private fun showMessageSearch(row: JSONObject) {
        val query = input(t("Слово или фраза", "Word or phrase"))
        AlertDialog.Builder(this).setTitle(t("Поиск по переписке", "Search messages"))
            .setView(query).setNegativeButton(t("Отмена", "Cancel"), null)
            .setPositiveButton(t("Найти", "Search")) { _, _ ->
                val (kind, id) = receiptTarget(row)
                searchMessagePage(row, kind, id, query.text.toString().trim(), null, emptyList())
            }.show()
    }

    private fun searchMessagePage(
        row: JSONObject, kind: String, id: Int, query: String,
        beforeId: Long?, previous: List<JSONObject>
    ) {
        val payload = JSONObject().put("kind", kind).put("conversation_id", id)
            .put("query", query).put("limit", 30)
        beforeId?.let { payload.put("before_id", it) }
        busyRequest(t("Ищу…", "Searching…"), "search_messages", payload) { result ->
            if (page != "conversation" || current !== row) return@busyRequest
            val pageMatches = jsonObjects(result.optJSONArray("matches"))
            val matches = previous + pageMatches
            if (matches.isEmpty()) { toast(t("Ничего не найдено", "No matches")); return@busyRequest }
            val labels = matches.map {
                "${it.optString("sender_username")} · ${shortDate(it.optString("created_at"))}\n" +
                    it.optString("body").ifBlank { it.optString("file_name") }.take(100)
            }.toMutableList()
            val hasMore = result.optBoolean("has_more") && pageMatches.isNotEmpty()
            if (hasMore) labels += t("Показать более ранние результаты…", "Show older results…")
            AlertDialog.Builder(this).setTitle(t("Результаты", "Results"))
                .setItems(labels.toTypedArray()) { _, index ->
                    if (index == matches.size && hasMore) {
                        searchMessagePage(row, kind, id, query, pageMatches.last().optLong("id"), matches)
                    } else {
                        anchorBeforeId = matches[index].optLong("id") + 1
                        lastMessageSignature = ""; refreshConversation(false)
                    }
                }.show()
        }
    }

    private fun renderMessages(messages: List<JSONObject>) {
        val box = messageBox ?: return
        val scroll = messageScroll ?: return
        val follow = box.childCount == 0 || chatAtBottom
        val previousY = scroll.scrollY
        val latest = messages.lastOrNull()?.optLong("id") ?: 0
        if (anchorBeforeId == null && !follow && lastDisplayedMessage > 0) {
            pendingNewMessages += messages.count { it.optLong("id") > lastDisplayedMessage }
        }
        lastDisplayedMessage = latest
        box.removeAllViews()
        photoViews.clear(); photoStatuses.clear()
        val automaticPhotos = messages.filter(::isInlinePhoto).takeLast(MAX_AUTOMATIC_PHOTOS)
            .map { it.optInt("attachment_id") }.toSet()
        val me = user?.optString("public_id") ?: ""
        for (message in messages) {
            val mine = message.optString("sender_public_id") == me
            val hasFile = message.has("attachment_id") && !message.isNull("attachment_id")
            val bubble = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(12), dp(9), dp(12), dp(9))
                background = rounded(if (mine) OUTGOING else INCOMING, 16f)
                addView(row().apply {
                    addView(TextView(this@MainActivity).apply {
                        text = senderName(message)
                        textSize = 13f; setTextColor(MUTED); setTypeface(typeface, Typeface.BOLD)
                    }, LinearLayout.LayoutParams(0, wrap, 1f))
                    val menu = TextView(this@MainActivity).apply {
                        text = "⋮"; textSize = 22f; setTextColor(DARK); gravity = Gravity.CENTER
                        contentDescription = t("Действия с сообщением", "Message actions")
                    }
                    menu.setOnClickListener { showMessageActions(message, menu) }
                    addView(menu, LinearLayout.LayoutParams(dp(42), dp(44)))
                })
                setOnLongClickListener { showMessageActions(message, this); true }
                if (message.optLong("reply_to_id") > 0) {
                    val citedName = fieldText(message, "reply_sender_display_name").ifBlank {
                        fieldText(message, "reply_sender_username")
                    }
                    val citedText = fieldText(message, "reply_body").ifBlank {
                        fieldText(message, "reply_file_name").ifBlank { t("Сообщение недоступно", "Message unavailable") }
                    }
                    addView(body(listOf(citedName, citedText).filter(String::isNotBlank).joinToString("\n")).apply {
                        maxLines = 3
                        background = rounded(FIELD, 8f, STROKE)
                        setPadding(dp(9), dp(5), dp(9), dp(5))
                    })
                }
                if (message.optString("body").isNotBlank()) addView(TextView(this@MainActivity).apply {
                    text = message.optString("body"); textSize = 16f; setTextColor(DARK); setPadding(0, dp(3), 0, dp(3))
                })
                if (hasFile) {
                    if (isInlinePhoto(message)) {
                        addInlinePhoto(this, message, message.optInt("attachment_id") in automaticPhotos)
                    } else {
                        addView(TextView(this@MainActivity).apply {
                            text = "📎 ${message.optString("file_name", t("Файл", "File"))} · ${formatBytes(message.optLong("attachment_size"))}"
                            textSize = 15f; setTextColor(DARK); setPadding(0, dp(5), 0, dp(3))
                        })
                        addView(button(t("Скачать", "Download")) { chooseDownloadDestination(message) })
                    }
                }
                addView(TextView(this@MainActivity).apply {
                    val status = when (message.optString("delivery_status")) {
                        "read" -> "  ✓✓"
                        "delivered", "sent" -> "  ✓"
                        else -> ""
                    }
                    text = shortDate(message.optString("created_at")) + if (mine) status else ""
                    textSize = 11f; setTextColor(MUTED); gravity = Gravity.END
                })
            }
            val holder = LinearLayout(this).apply {
                gravity = if (mine) Gravity.END else Gravity.START
                addView(bubble, LinearLayout.LayoutParams(resources.displayMetrics.widthPixels * 4 / 5, wrap))
            }
            box.addView(holder, LinearLayout.LayoutParams(match, wrap).apply { setMargins(0, dp(4), 0, dp(4)) })
        }
        scroll.post {
            if (messageScroll !== scroll || page != "conversation") return@post
            scroll.scrollTo(0, if (follow) box.height else previousY)
            chatAtBottom = !scroll.canScrollVertically(1)
            if (chatAtBottom && anchorBeforeId == null) {
                pendingNewMessages = 0
                current?.takeIf { latest > 0 }?.let { acknowledgeConversation(it, latest) }
            }
            updateJumpButton()
        }
    }

    private fun updateJumpButton() {
        jumpToLatest?.apply {
            visibility = if (!chatAtBottom || anchorBeforeId != null) View.VISIBLE else View.GONE
            text = if (pendingNewMessages > 0) t("Новых: $pendingNewMessages", "$pendingNewMessages new")
                else t("К последним", "Latest")
        }
    }

    private fun openLatestMessages() {
        pendingNewMessages = 0
        chatAtBottom = true
        if (anchorBeforeId != null) {
            anchorBeforeId = null
            lastMessageSignature = ""
            refreshConversation(false)
        } else messageScroll?.scrollTo(0, messageBox?.height ?: 0)
        updateJumpButton()
    }

    private fun fieldText(row: JSONObject, field: String): String = (row.opt(field) as? String).orEmpty()

    private fun senderName(message: JSONObject): String = fieldText(message, "sender_display_name").ifBlank {
        fieldText(message, "sender_username").ifBlank { t("Пользователь", "User") }
    }

    private fun setReply(message: JSONObject?) {
        replyTo = message
        replyBar?.apply {
            removeAllViews()
            visibility = if (message == null) View.GONE else View.VISIBLE
            if (message != null) {
                val preview = message.optString("body").ifBlank { message.optString("file_name") }
                addView(body("${senderName(message)} · $preview").apply { maxLines = 2 },
                    LinearLayout.LayoutParams(0, wrap, 1f))
                addView(button("×") { setReply(null) }.apply {
                    contentDescription = t("Отменить ответ", "Cancel reply")
                })
            }
        }
    }

    private fun showMessageActions(message: JSONObject, anchor: View) {
        val conversation = current ?: return
        val text = message.optString("body")
        val id = message.optLong("id")
        PopupMenu(this, anchor).apply {
            if (composer != null && id > 0) menu.add(0, 1, 0, t("Ответить", "Reply"))
            if (text.isNotBlank()) menu.add(0, 2, 1, t("Копировать текст", "Copy text"))
            if (text.isNotBlank() || message.optInt("attachment_id") > 0) menu.add(0, 3, 2, t("Переслать", "Forward"))
            if (id > 0) menu.add(0, 4, 3, t("Удалить", "Delete"))
            setOnMenuItemClickListener { item ->
                when (item.itemId) {
                    1 -> { setReply(message); composer?.requestFocus() }
                    2 -> clipboard().setPrimaryClip(ClipData.newPlainText(t("Сообщение", "Message"), text))
                    3 -> showForwardTargets(message)
                    4 -> confirmDeleteMessage(conversation, message)
                }
                true
            }
            show()
        }
    }

    private fun confirmDeleteMessage(conversation: JSONObject, message: JSONObject) {
        val (kind, conversationId) = receiptTarget(conversation)
        val own = user?.optString("public_id") == message.optString("sender_public_id")
        val scope = CheckBox(this).apply {
            text = t("Также удалить для всех", "Also delete for everyone")
            setTextColor(DARK)
        }
        val dialog = AlertDialog.Builder(this).setTitle(t("Удалить это сообщение?", "Delete this message?"))
            .setNegativeButton(t("Отмена", "Cancel"), null)
            .setPositiveButton(t("Удалить", "Delete")) { _, _ ->
                busyRequest(null, "delete_message", JSONObject().put("kind", kind)
                    .put("conversation_id", conversationId).put("message_id", message.optLong("id"))
                    .put("for_everyone", own && scope.isChecked)) {
                    if (current === conversation) {
                        if (replyTo?.optLong("id") == message.optLong("id")) setReply(null)
                        refreshConversation(false)
                    }
                }
            }
        if (own) dialog.setView(dialogContainer().apply { addView(scope) })
        dialog.show()
    }

    private fun showForwardTargets(message: JSONObject) {
        val account = user?.optString("public_id") ?: return
        io.execute {
            try {
                val targets = jsonObjects(serviceRequest("list_chats").optJSONArray("chats"))
                    .map { it.put("_kind", "chat") } +
                    jsonObjects(serviceRequest("list_groups").optJSONArray("groups")).map { it.put("_kind", "group") }
                main.post {
                    if (user?.optString("public_id") != account || isFinishing) return@post
                    if (targets.isEmpty()) { toast(t("Нет получателей", "No recipients available")); return@post }
                    val selected = BooleanArray(targets.size)
                    val chooser = AlertDialog.Builder(this).setTitle(t("Кому переслать?", "Forward to"))
                        .setMultiChoiceItems(targets.map(::conversationTitle).toTypedArray(), selected) { dialog, index, checked ->
                            selected[index] = checked
                            (dialog as AlertDialog).getButton(AlertDialog.BUTTON_POSITIVE).isEnabled = selected.any { it }
                        }
                        .setNegativeButton(t("Отмена", "Cancel"), null)
                        .setPositiveButton(t("Переслать", "Forward")) { _, _ ->
                            val recipients = targets.filterIndexed { index, _ -> selected[index] }
                            runFileJob(t("Пересылка", "Forwarding")) { transfer, cancelled ->
                                for (recipient in recipients) {
                                    if (cancelled()) throw IOException("Transfer cancelled")
                                    val text = message.optString("body")
                                    if (text.isNotBlank()) {
                                        val (action, payload) = outgoingMessage(recipient, text)
                                        serviceRequest(action, payload)
                                    }
                                    if (message.optInt("attachment_id") > 0) {
                                        transfer.forward(message, recipient.getString("_kind"), recipient.getInt("id"))
                                    }
                                }
                            }
                        }.show()
                    chooser.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled = false
                }
            } catch (error: Exception) { main.post { showError(error) } }
        }
    }

    private fun chooseUpload(conversation: JSONObject) {
        pendingUpload = conversation
        startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            type = "*/*"
            addCategory(Intent.CATEGORY_OPENABLE)
        }, UPLOAD_FILE_REQUEST)
    }

    private fun uploadAttachment(conversation: JSONObject, uri: Uri) {
        runFileJob(t("Отправка файла", "Uploading file")) { transfer, _ ->
            val name = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null }
                ?.take(255)?.takeIf(String::isNotBlank) ?: "attachment"
            val mime = contentResolver.getType(uri)?.take(128) ?: "application/octet-stream"
            transfer.upload(name, mime, conversation.getString("_kind"), conversation.getInt("id")) {
                contentResolver.openInputStream(uri) ?: throw IOException("Could not open the file")
            }
        }
    }

    private fun runFileJob(label: String, work: (MessageFiles, () -> Boolean) -> Unit) {
        val service = connectionService ?: return
        val account = user?.optString("public_id") ?: return
        val cancelled = AtomicBoolean(false)
        val entry = startTransfer(label)
        val detail = body(t("Подготовка…", "Preparing…"))
        val dialog = AlertDialog.Builder(this).setTitle(label)
            .setView(dialogContainer().apply { addView(detail) })
            .setNegativeButton(t("Отмена", "Cancel")) { _, _ -> cancelled.set(true) }.show()
        dialog.setOnCancelListener { cancelled.set(true) }
        val isCancelled = { cancelled.get() || service.currentUser()?.optString("public_id") != account }
        files.execute {
            try {
                val transfer = MessageFiles(service, isCancelled) { done, total ->
                    main.post {
                        val status = "${formatBytes(done)} / ${formatBytes(total)}"
                        detail.text = status; updateTransfer(entry, status)
                    }
                }
                work(transfer, isCancelled)
                main.post {
                    dialog.dismiss()
                    if (!isCancelled()) {
                        updateTransfer(entry, t("Готово", "Done"))
                        toast(t("Готово", "Done"))
                        if (page == "conversation") refreshConversation(false)
                    } else updateTransfer(entry, t("Отменено", "Cancelled"))
                }
            } catch (error: Exception) {
                main.post {
                    dialog.dismiss()
                    updateTransfer(entry, if (isCancelled()) t("Отменено", "Cancelled") else t("Ошибка", "Failed"))
                    if (!isCancelled() && !isFinishing) showError(error)
                }
            }
        }
    }

    private fun startTransfer(name: String): TransferEntry =
        TransferEntry(name, t("Подготовка…", "Preparing…")).also {
            transfers.add(0, it)
            if (transfers.size > 40) transfers.removeAt(transfers.lastIndex)
            renderTransfers()
        }

    private fun updateTransfer(entry: TransferEntry, status: String) {
        if (entry.status == status) return
        entry.status = status
        renderTransfers()
    }

    private fun showTransfers() {
        page = "transfers"
        val screen = scrollScreen()
        screen.content.addView(button(t("Назад в настройки", "Back to settings")) { showSettings() })
        screen.content.addView(title(t("Передачи", "Transfers"), 24f))
        transferList = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }.also(screen.content::addView)
        setContentView(screen.root)
        renderTransfers()
    }

    private fun renderTransfers() {
        if (page != "transfers") return
        transferList?.apply {
            removeAllViews()
            if (transfers.isEmpty()) addView(body(t("Передач пока нет", "No transfers yet")))
            transfers.forEach { addView(body("${it.name}\n${it.status}")) }
        }
    }

    private fun isInlinePhoto(message: JSONObject): Boolean {
        val size = message.optLong("attachment_size")
        val mime = message.optString("mime_type").lowercase(Locale.ROOT)
        val name = message.optString("file_name").lowercase(Locale.ROOT)
        val supportedMime = mime in setOf("image/jpeg", "image/png", "image/webp", "image/gif", "image/bmp")
        val supportedName = IMAGE_EXTENSIONS.any(name::endsWith)
        return message.optInt("attachment_id") > 0 && size in 1..MAX_INLINE_IMAGE_SIZE && (supportedMime || supportedName)
    }

    private fun addInlinePhoto(container: LinearLayout, message: JSONObject, automatic: Boolean) {
        val attachmentId = message.optInt("attachment_id")
        photoMetadata[attachmentId] = JSONObject(message.toString())
        container.addView(TextView(this).apply {
            text = "${message.optString("file_name", t("Фото", "Photo"))} · ${formatBytes(message.optLong("attachment_size"))}"
            textSize = 13f; setTextColor(MUTED); setPadding(0, dp(5), 0, dp(3)); maxLines = 2
        })

        val frame = FrameLayout(this).apply {
            background = rounded(Color.rgb(24, 23, 28), 12f)
            layoutParams = LinearLayout.LayoutParams(match, dp(280)).apply { setMargins(0, dp(3), 0, dp(3)) }
        }
        val image = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            contentDescription = t("Открыть фотографию", "Open photo")
            setPadding(dp(4), dp(4), dp(4), dp(4))
            setOnClickListener {
                if (photoCache.containsKey(attachmentId)) showPhotoViewer(attachmentId)
                else requestPhotoPreview(attachmentId)
            }
        }
        frame.addView(image, FrameLayout.LayoutParams(match, match))
        val status = TextView(this).apply {
            text = t("Нажмите, чтобы загрузить фото", "Tap to load photo")
            textSize = 14f; setTextColor(Color.WHITE); gravity = Gravity.CENTER
            setPadding(dp(14), dp(14), dp(14), dp(14))
            setOnClickListener { requestPhotoPreview(attachmentId) }
        }
        frame.addView(status, FrameLayout.LayoutParams(match, match))
        val save = button("⇩") { chooseDownloadDestination(message) }.apply {
            textSize = 22f; contentDescription = t("Скачать фотографию", "Download photo")
        }
        frame.addView(save, FrameLayout.LayoutParams(dp(52), dp(52), Gravity.TOP or Gravity.END).apply {
            setMargins(dp(5), dp(5), dp(5), dp(5))
        })
        container.addView(frame)
        photoViews.getOrPut(attachmentId) { mutableListOf() }.add(image)
        photoStatuses.getOrPut(attachmentId) { mutableListOf() }.add(status)

        val cached = photoCache[attachmentId]
        if (cached != null) displayPhotoPreview(attachmentId, cached)
        else if (automatic) requestPhotoPreview(attachmentId)
    }

    private fun requestPhotoPreview(attachmentId: Int) {
        if (attachmentId <= 0 || attachmentId in photoLoading || photoCache.containsKey(attachmentId)) return
        val metadata = photoMetadata[attachmentId] ?: return
        val service = connectionService
        if (service == null) {
            setPhotoStatus(attachmentId, t("Нет соединения", "Not connected"))
            return
        }
        photoLoading += attachmentId
        setPhotoStatus(attachmentId, t("Загрузка фото… 0%", "Loading photo… 0%"))
        service.loadImagePreview(attachmentId, metadata.optLong("attachment_size"), object : EnigmaConnectionService.PreviewCallback {
            override fun onProgress(completed: Long, total: Long) {
                val percent = ((completed * 100L) / maxOf(1L, total)).toInt().coerceIn(0, 100)
                setPhotoStatus(attachmentId, t("Загрузка фото… $percent%", "Loading photo… $percent%"))
            }

            override fun onReady(data: ByteArray) {
                photoLoading -= attachmentId
                cachePhoto(attachmentId, data)
                displayPhotoPreview(attachmentId, data)
            }

            override fun onError(error: Throwable) {
                photoLoading -= attachmentId
                setPhotoStatus(attachmentId, t("Не удалось загрузить фото. Нажмите для повтора", "Could not load photo. Tap to retry"))
            }
        })
    }

    private fun setPhotoStatus(attachmentId: Int, text: String) {
        photoStatuses[attachmentId]?.forEach { status -> status.text = text; status.visibility = View.VISIBLE }
    }

    private fun displayPhotoPreview(attachmentId: Int, data: ByteArray) {
        try {
            val width = (resources.displayMetrics.widthPixels * 4 / 5).coerceAtLeast(320)
            val bitmap = decodePhoto(data, width, dp(560), fullQuality = false)
            photoViews[attachmentId]?.forEach { it.setImageBitmap(bitmap) }
            photoStatuses[attachmentId]?.forEach { it.visibility = View.GONE }
        } catch (_: Throwable) {
            setPhotoStatus(attachmentId, t("Формат фото не поддерживается", "Unsupported photo format"))
        }
    }

    private fun cachePhoto(attachmentId: Int, data: ByteArray) {
        photoCache.remove(attachmentId)?.let { photoCacheBytes -= it.size }
        photoCache[attachmentId] = data
        photoCacheBytes += data.size
        val iterator = photoCache.entries.iterator()
        while (photoCacheBytes > PHOTO_CACHE_LIMIT && photoCache.size > 1 && iterator.hasNext()) {
            val entry = iterator.next()
            photoCacheBytes -= entry.value.size
            iterator.remove()
        }
    }

    private fun decodePhoto(data: ByteArray, maxWidth: Int, maxHeight: Int, fullQuality: Boolean): Bitmap {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(data, 0, data.size, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) throw IllegalArgumentException("Unsupported image")
        if (bounds.outWidth.toLong() * bounds.outHeight.toLong() > MAX_IMAGE_PIXELS) {
            throw IllegalArgumentException("Image dimensions are too large")
        }
        var sample = 1
        while (bounds.outWidth / sample > maxWidth * 2 || bounds.outHeight / sample > maxHeight * 2) sample *= 2
        val options = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = if (fullQuality) Bitmap.Config.ARGB_8888 else Bitmap.Config.RGB_565
        }
        return BitmapFactory.decodeByteArray(data, 0, data.size, options)
            ?: throw IllegalArgumentException("Could not decode image")
    }

    private fun showPhotoViewer(attachmentId: Int) {
        val data = photoCache[attachmentId] ?: return
        val metadata = photoMetadata[attachmentId] ?: return
        val dialog = Dialog(this, android.R.style.Theme_Black_NoTitleBar_Fullscreen)
        val frame = FrameLayout(this).apply { setBackgroundColor(Color.BLACK) }
        val image = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            setImageBitmap(decodePhoto(data, resources.displayMetrics.widthPixels * 2, resources.displayMetrics.heightPixels * 2, fullQuality = true))
        }
        frame.addView(image, FrameLayout.LayoutParams(match, match))
        val close = button("✕") { dialog.dismiss() }.apply { textSize = 20f }
        frame.addView(close, FrameLayout.LayoutParams(dp(54), dp(54), Gravity.TOP or Gravity.START).apply { setMargins(dp(8), dp(8), dp(8), dp(8)) })
        val save = button("⇩") { chooseDownloadDestination(metadata) }.apply { textSize = 22f }
        frame.addView(save, FrameLayout.LayoutParams(dp(54), dp(54), Gravity.TOP or Gravity.END).apply { setMargins(dp(8), dp(8), dp(8), dp(8)) })
        dialog.setContentView(frame)
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.BLACK))
        dialog.show()
    }

    private fun chooseDownloadDestination(message: JSONObject) {
        if (pendingDownload != null) return
        pendingDownload = JSONObject(message.toString())
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = message.optString("mime_type", "application/octet-stream")
            putExtra(Intent.EXTRA_TITLE, message.optString("file_name", "download.bin"))
        }
        try {
            startActivityForResult(intent, SAVE_FILE_REQUEST)
        } catch (error: Throwable) {
            pendingDownload = null; showError(error)
        }
    }

    private fun downloadAttachment(message: JSONObject, destination: Uri) {
        val entry = startTransfer(message.optString("file_name", t("Файл", "File")))
        val cached = photoCache[message.optInt("attachment_id")]
        if (cached != null) {
            toast(t("Сохранение фотографии…", "Saving photo…"))
            io.execute {
                try {
                    contentResolver.openOutputStream(destination, "w")?.use { it.write(cached) }
                        ?: throw ApiException("storage", t("Android не открыл выбранный файл", "Android could not open the selected file"))
                    main.post { updateTransfer(entry, t("Сохранено", "Saved")); toast(t("Фотография сохранена", "Photo saved")) }
                } catch (error: Throwable) {
                    try { DocumentsContract.deleteDocument(contentResolver, destination) } catch (_: Throwable) {}
                    main.post { updateTransfer(entry, t("Ошибка", "Failed")); showError(error) }
                }
            }
            return
        }
        val progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply { max = 100 }
        val status = body(t("Подготовка…", "Preparing…"))
        val cancelled = AtomicBoolean(false)
        val dialog = AlertDialog.Builder(this)
            .setTitle(message.optString("file_name", t("Файл", "File")))
            .setView(dialogContainer().apply { addView(progress); addView(status) })
            .setNegativeButton(t("Отмена", "Cancel")) { _, _ -> cancelled.set(true) }
            .setCancelable(false).create()
        dialog.show(); pollBusy = true
        io.execute {
            try {
                val digest = MessageDigest.getInstance("SHA-256")
                var offset = 0L
                var total = maxOf(0L, message.optLong("attachment_size"))
                var expectedHash = message.optString("attachment_sha256")
                contentResolver.openOutputStream(destination, "w")?.use { output ->
                    while (true) {
                        if (cancelled.get()) throw ApiException("cancelled", "Download cancelled")
                        val result = try {
                            serviceRequest("download_file_chunk", JSONObject()
                                .put("attachment_id", message.optInt("attachment_id")).put("offset", offset))
                        } catch (error: Throwable) {
                            val transient = error is IOException ||
                                (error is ApiException && error.code in setOf("not_connected", "tor_proxy", "tor_connect"))
                            if (!transient) throw error
                            main.post { status.text = t("Связь прервана — продолжаю после подключения", "Connection lost — resuming when connected") }
                            while (!cancelled.get() &&
                                connectionService?.snapshot()?.phase != EnigmaConnectionService.Phase.CONNECTED) {
                                Thread.sleep(1_000)
                            }
                            if (cancelled.get()) throw ApiException("cancelled", "Download cancelled")
                            continue
                        }
                        val chunk = Base64.decode(result.optString("data"), Base64.DEFAULT)
                        if (total <= 0) total = result.optLong("size")
                        if (expectedHash.isBlank()) expectedHash = result.optString("sha256")
                        if (chunk.isEmpty() && !result.optBoolean("done")) throw ApiException("empty_chunk", t("Сервер вернул пустую часть файла", "Server returned an empty file chunk"))
                        output.write(chunk); digest.update(chunk)
                        offset = result.optLong("next_offset", offset + chunk.size)
                        val percent = if (total > 0) ((offset * 100L) / total).toInt().coerceIn(0, 100) else 0
                        main.post {
                            progress.progress = percent
                            status.text = "${t("Скачивание", "Downloading")}: $percent% · ${formatBytes(offset)} / ${formatBytes(total)}"
                            updateTransfer(entry, "$percent%")
                        }
                        if (result.optBoolean("done")) break
                    }
                } ?: throw ApiException("storage", t("Android не открыл выбранный файл", "Android could not open the selected file"))
                val actualHash = digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
                if (expectedHash.isNotBlank() && !actualHash.equals(expectedHash, ignoreCase = true)) {
                    throw ApiException("hash_mismatch", t("Проверка целостности скачанного файла не пройдена", "Downloaded file integrity check failed"))
                }
                main.post { pollBusy = false; dialog.dismiss(); updateTransfer(entry, t("Сохранено", "Saved")); toast(t("Файл сохранён", "File saved")) }
            } catch (error: Throwable) {
                try { DocumentsContract.deleteDocument(contentResolver, destination) } catch (_: Throwable) {}
                main.post {
                    pollBusy = false; dialog.dismiss()
                    updateTransfer(entry, if (cancelled.get()) t("Отменено", "Cancelled") else t("Ошибка", "Failed"))
                    if (!cancelled.get()) showError(error)
                }
            }
        }
    }

    private fun sendCurrentMessage() {
        val row = current ?: return
        val text = composer?.text?.toString()?.trim().orEmpty()
        if (text.isBlank()) return
        val (action, payload) = outgoingMessage(row, text)
        replyTo?.optLong("id")?.takeIf { it > 0 }?.let { payload.put("reply_to_id", it) }
        val input = composer
        syncText?.text = t("Отправка…", "Sending…")
        busyRequest(null, action, payload) { result ->
            if (current !== row) return@busyRequest
            if (input?.text?.toString()?.trim() == text) input.text.clear()
            setReply(null); anchorBeforeId = null; lastMessageSignature = ""
            if (result.optBoolean("queued")) {
                syncText?.text = t("Нет связи — сообщение в очереди", "Offline — message queued")
            } else refreshConversation(false)
        }
    }

    private fun outgoingMessage(row: JSONObject, text: String): Pair<String, JSONObject> {
        val request = row.optBoolean("_request")
        val payload = JSONObject().put("message", text)
        return when {
            row.optString("_kind") == "chat" && request ->
                "send_chat_request_message" to payload.put("request_id", row.optInt("id"))
            row.optString("_kind") == "chat" -> "send_message" to payload.put("chat_id", row.optInt("id"))
            request -> "send_group_invitation_message" to payload.put("group_id", row.optInt("group_id"))
            else -> "send_group_message" to payload.put("group_id", row.optInt("id"))
        }
    }

    private fun respond(accept: Boolean) {
        val row = current ?: return
        val group = row.optString("_kind") == "group"
        val action = if (group) "respond_group_invite" else "respond_chat_request"
        val payload = if (group) JSONObject().put("invite_id", row.optInt("id")).put("accept", accept)
        else JSONObject().put("request_id", row.optInt("id")).put("accept", accept)
        busyRequest(if (accept) t("Принятие заявки…", "Accepting request…") else t("Отклонение заявки…", "Rejecting request…"), action, payload) {
            toast(if (accept) t("Заявка принята", "Request accepted") else t("Заявка отклонена", "Request rejected")); showHome(if (accept) "chats" else "requests")
        }
    }

    private fun showCreateMenu() {
        AlertDialog.Builder(this).setTitle(t("Создать", "Create"))
            .setItems(arrayOf(t("Новая заявка на чат", "New chat request"), t("Новая группа", "New group"))) { _, which -> if (which == 0) createChatDialog() else createGroupDialog() }
            .show()
    }

    private fun createChatDialog() {
        val id = input(t("ID пользователя", "User ID"))
        val text = input(t("Первое сообщение", "First message"), multi = true)
        val body = dialogContainer().apply { addView(id); addView(text) }
        AlertDialog.Builder(this).setTitle(t("Заявка на чат", "Chat request")).setView(body).setNegativeButton(t("Отмена", "Cancel"), null)
            .setPositiveButton(t("Отправить", "Send")) { _, _ ->
                busyRequest(t("Отправка заявки…", "Sending request…"), "create_chat", JSONObject().put("peer_id", id.text.toString()).put("message", text.text.toString())) {
                    toast(t("Заявка отправлена", "Request sent")); showHome("requests")
                }
            }.show()
    }

    private fun createGroupDialog() {
        val name = input(t("Название группы", "Group name"))
        val ids = input(t("ID участников через запятую", "Member IDs separated by commas"), multi = true)
        val text = input(t("Описание / первое сообщение", "Description / first message"), multi = true)
        val body = dialogContainer().apply { addView(name); addView(ids); addView(text) }
        AlertDialog.Builder(this).setTitle(t("Новая группа", "New group")).setView(body).setNegativeButton(t("Отмена", "Cancel"), null)
            .setPositiveButton(t("Создать", "Create")) { _, _ ->
                val members = JSONArray(); ids.text.toString().split(',', '\n').map(String::trim).filter(String::isNotBlank).forEach(members::put)
                busyRequest(t("Создание группы…", "Creating group…"), "create_group", JSONObject().put("name", name.text.toString()).put("member_ids", members).put("message", text.text.toString())) {
                    toast(t("Группа создана, заявки отправлены", "Group created and invitations sent")); showHome("requests")
                }
            }.show()
    }

    private fun showMembers(groupId: Int) {
        busyRequest(t("Загрузка участников…", "Loading members…"), "list_group_members", JSONObject().put("group_id", groupId)) { result ->
            val members = jsonObjects(result.optJSONArray("members"))
            val lines = members.map { "${it.optString("username")} · ${it.optString("public_id")} · ${it.optString("role")}" }.toTypedArray()
            AlertDialog.Builder(this).setTitle(t("Участники группы", "Group members")).setItems(lines, null)
                .setNeutralButton(t("Добавить", "Add")) { _, _ -> addMembersDialog(groupId) }.setPositiveButton(t("Закрыть", "Close"), null).show()
        }
    }

    private fun addMembersDialog(groupId: Int) {
        val ids = input(t("ID через запятую", "IDs separated by commas"), multi = true)
        AlertDialog.Builder(this).setTitle(t("Добавить участников", "Add members")).setView(dialogContainer().apply { addView(ids) })
            .setNegativeButton(t("Отмена", "Cancel"), null).setPositiveButton(t("Отправить заявки", "Send invitations")) { _, _ ->
                val values = JSONArray(); ids.text.toString().split(',', '\n').map(String::trim).filter(String::isNotBlank).forEach(values::put)
                busyRequest(t("Отправка заявок…", "Sending invitations…"), "add_group_members", JSONObject().put("group_id", groupId).put("member_ids", values)) { toast(t("Заявки отправлены", "Invitations sent")) }
            }.show()
    }

    private fun showSettings() {
        page = "settings"
        val screen = scrollScreen()
        screen.content.apply {
            addView(row().apply {
                addView(button("‹") { showHome(homeTab) }.apply { textSize = 28f })
                addView(title(t("Настройки", "Settings"), 24f), LinearLayout.LayoutParams(0, wrap, 1f))
            })
            addView(section(t("Внешний вид", "Appearance")))
            addView(body("${t("Тема", "Theme")}: ${if (darkTheme) t("тёмная", "dark") else t("светлая", "light")}"))
            addView(button(t("Выбрать тему", "Choose theme")) {
                val labels = arrayOf(t("Светлая", "Light"), t("Тёмная", "Dark"),
                    t("Голубая", "Pale blue"), t("Чёрно-фиолетовая", "Black-purple"))
                AlertDialog.Builder(this@MainActivity).setTitle(t("Тема", "Theme")).setItems(labels) { _, i ->
                    val selected = listOf("light", "dark", "blue", "purple")[i]
                    colorTheme = selected
                    darkTheme = selected == "dark" || selected == "purple"
                    prefs.edit().putString("color_theme", selected).putBoolean("dark_theme", darkTheme).apply()
                    showSettings()
                }.show()
            })
            addView(button(t("Цвет кнопок", "Button color")) { chooseAccent() })
            addView(button(t("Выбрать обои чатов", "Choose chat wallpaper")) { selectImage(WALLPAPER_REQUEST) })
            addView(button(t("Сбросить обои чатов", "Reset chat wallpaper")) {
                AlertDialog.Builder(this@MainActivity).setTitle(t("Обои чатов", "Chat wallpaper"))
                    .setItems(arrayOf(t("Обои по умолчанию", "Default wallpaper"), t("Однотонный фон", "Solid background"))) { _, i ->
                        prefs.edit().putString("chat_wallpaper", if (i == 0) "default" else "none").apply()
                        wallpaperBitmap = null
                        java.io.File(filesDir, "chat-wallpaper.jpg").delete()
                    }.show()
            })
            addView(body("${t("Язык", "Language")}: ${if (language == "en") "English" else "Русский"}"))
            addView(row().apply {
                addView(button("Русский") { language = "ru"; prefs.edit().putString("language", language).apply(); showSettings() }, LinearLayout.LayoutParams(0, wrap, 1f))
                addView(button("English") { language = "en"; prefs.edit().putString("language", language).apply(); showSettings() }, LinearLayout.LayoutParams(0, wrap, 1f))
            })
            addView(section(t("Учётная запись", "Account")))
            addView(button(t("Профиль", "Profile")) { showProfile() })
            addView(body("${t("Логин", "Username")}: ${user?.optString("username")}\nID: ${user?.optString("public_id")}"))
            addView(button(t("Скопировать мой ID", "Copy my ID")) {
                clipboard().setPrimaryClip(ClipData.newPlainText("Enigma ID", user?.optString("public_id"))); toast(t("ID скопирован", "ID copied"))
            })
            addView(button(t("Безопасность", "Security")) { showSecurity() })
            addView(button(t("Передачи", "Transfers")) { showTransfers() })
            addView(section(t("Приложение", "App")))
            addView(button(t("Настроить работу в фоне", "Configure background operation")) {
                try { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
                catch (error: Throwable) { showError(error) }
            })
            addView(button(t("Открыть системные настройки приложения", "Open system app settings")) {
                startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
            })
            addView(button(t("Выйти и отключиться", "Sign out and disconnect")) {
                io.execute {
                    try { serviceRequest("logout") } catch (_: Exception) { }
                    main.post { disconnectAll(); showConnect() }
                }
            })
            addView(section(t("О версии", "About")))
            addView(body("Enigma Mobile ${packageManager.getPackageInfo(packageName, 0).versionName}"))
        }
        setContentView(screen.root)
    }

    private fun selectImage(request: Int) {
        startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "image/*"
        }, request)
    }

    private fun chatWallpaper(): Bitmap? {
        if (prefs.getString("chat_wallpaper", "default") == "none") return null
        wallpaperBitmap?.let { return it }
        val options = BitmapFactory.Options().apply { inSampleSize = 4 }
        wallpaperBitmap = if (prefs.getString("chat_wallpaper", "default") == "custom") {
            BitmapFactory.decodeFile(java.io.File(filesDir, "chat-wallpaper.jpg").path)
        } else runCatching { assets.open("chat_wallpaper.jpg").use { BitmapFactory.decodeStream(it, null, options) } }.getOrNull()
        return wallpaperBitmap
    }

    private fun chooseAccent() {
        val hex = input(t("Цвет в формате #RRGGBB", "Color in #RRGGBB format")).apply {
            setText(String.format(Locale.ROOT, "#%06X", PURPLE and 0xFFFFFF))
        }
        val picker = AlertDialog.Builder(this).setTitle(t("Цвет кнопок", "Button color"))
            .setView(dialogContainer().apply { addView(hex) })
            .setNeutralButton(t("По умолчанию", "Default")) { _, _ ->
                prefs.edit().remove("button_color").apply()
                showSettings()
            }
            .setNegativeButton(t("Отмена", "Cancel"), null)
            .setPositiveButton(t("Применить", "Apply"), null).show()
        picker.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            val value = hex.text.toString().trim()
            if (!Regex("#[0-9a-fA-F]{6}").matches(value)) {
                hex.error = t("Введите шесть шестнадцатеричных цифр после #", "Enter six hexadecimal digits after #")
            } else {
                prefs.edit().putInt("button_color", Color.parseColor(value)).apply()
                picker.dismiss()
                showSettings()
            }
        }
    }

    private fun showProfile() {
        val screen = scrollScreen()
        page = "profile"
        screen.content.addView(button(t("Назад в настройки", "Back to settings")) { showSettings() })
        screen.content.addView(title(t("Профиль", "Profile"), 24f))
        val fields = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        screen.content.addView(fields)
        setContentView(screen.root)
        busyRequest(null, "get_profile", JSONObject()) { profile ->
            if (page != "profile" || !fields.isAttachedToWindow) return@busyRequest
            val name = input(t("Отображаемое имя", "Display name")).apply {
                setText(profile.optString("display_name"))
                hint = profile.optString("username")
                filters = arrayOf(android.text.InputFilter.LengthFilter(48))
            }
            val id = profile.optString("public_id")
            var encoded: String? = profile.optString("avatar").takeIf { it.isNotBlank() && it != "null" }
            var photoChanged = false
            val photo = ImageView(this).apply {
                background = rounded(FIELD, 100f); clipToOutline = true; scaleType = ImageView.ScaleType.CENTER_CROP
                contentDescription = t("Фото профиля", "Profile photo")
            }
            fun displayPhoto() { photo.setImageBitmap(encoded?.let(::decodeAvatar)) }
            displayPhoto()
            fields.addView(photo, LinearLayout.LayoutParams(dp(96), dp(96)).apply { gravity = Gravity.CENTER_HORIZONTAL })
            fields.addView(button(t("Выбрать фото", "Choose photo")) {
                profilePhotoResult = { bitmap ->
                    val crop = AvatarCrop(this, bitmap)
                    val layout = dialogContainer().apply {
                        addView(body(t("Перетащите рамку и измените масштаб двумя пальцами.",
                            "Drag the selection and pinch to resize it.")))
                        addView(crop, LinearLayout.LayoutParams(match, dp(320)))
                    }
                    AlertDialog.Builder(this).setTitle(t("Область фото", "Crop photo")).setView(layout)
                        .setNegativeButton(t("Отмена", "Cancel"), null)
                        .setPositiveButton(t("Применить", "Apply")) { _, _ ->
                            encoded = crop.encodedAvatar(); photoChanged = true; displayPhoto()
                        }.show()
                }
                selectImage(AVATAR_REQUEST)
            })
            fields.addView(button(t("Удалить фото", "Remove photo")) {
                encoded = null; photoChanged = true; displayPhoto()
            })
            fields.addView(section(t("Отображаемое имя", "Display name")))
            fields.addView(name)
            fields.addView(body(t("Пустое поле оставляет имя, указанное при регистрации.",
                "Leave blank to show your registration name.")))
            fields.addView(body("ID · $id"))
            fields.addView(button(t("Скопировать ID", "Copy ID")) {
                clipboard().setPrimaryClip(ClipData.newPlainText("Enigma ID", id))
                toast(t("ID скопирован", "ID copied"))
            })
            fields.addView(button(t("Сохранить профиль", "Save profile")) {
                val payload = JSONObject().put("display_name", name.text.toString())
                if (photoChanged) payload.put("avatar", encoded ?: JSONObject.NULL)
                busyRequest(null, "update_profile", payload) {
                    if (page == "profile") {
                        toast(t("Профиль сохранён", "Profile saved"))
                        showSettings()
                    }
                }
            })
        }
    }

    private fun passwordMatches(password: String, confirm: String): Boolean {
        if (Character.codePointCount(password, 0, password.length) !in 10..256) {
            toast(t("Пароль должен содержать от 10 до 256 символов.", "Use 10–256 characters for the password."))
            return false
        }
        if (password != confirm) {
            toast(t("Пароли не совпадают.", "Passwords do not match."))
            return false
        }
        return true
    }

    private fun showSecurity() {
        page = "security"
        val screen = scrollScreen()
        val root = screen.content
        root.addView(button(t("Назад в настройки", "Back to settings")) { showSettings() })
        root.addView(title(t("Безопасность", "Security"), 24f))
        val currentPassword = input(t("Текущий пароль", "Current password"), password = true)
        val password = input(t("Новый пароль", "New password"), password = true)
        val confirm = input(t("Повторите пароль", "Confirm password"), password = true)
        root.addView(currentPassword)
        root.addView(password)
        root.addView(confirm)
        root.addView(body(t("После смены пароля потребуется войти заново на всех устройствах.",
                           "All devices will be signed out when you change your password.")))
        root.addView(button(t("Сменить пароль", "Change password")) {
            val newPassword = password.text.toString()
            if (currentPassword.text.isEmpty()) { toast(t("Введите текущий пароль.", "Enter the current password.")); return@button }
            if (!passwordMatches(newPassword, confirm.text.toString())) return@button
            val payload = JSONObject().put("current_password", currentPassword.text.toString()).put("new_password", newPassword)
            currentPassword.text.clear()
            password.text.clear()
            confirm.text.clear()
            busyRequest(null, "change_password", payload) {
                clearAccountView()
                showAuth()
                toast(t("Пароль изменён. Войдите с новым паролем.", "Password changed. Sign in with the new password."))
            }
        })
        root.addView(section(t("Активные устройства", "Active devices")))
        root.addView(button(t("Обновить список", "Refresh devices")) { showSecurity() })
        val devices = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(devices)
        setContentView(screen.root)
        busyRequest(null, "list_devices", JSONObject()) { result ->
            if (page != "security") return@busyRequest
            devices.removeAllViews()
            for (device in jsonObjects(result.optJSONArray("devices"))) {
                val platform = when (device.optString("platform")) {
                    "windows" -> "Windows"
                    "android" -> "Android"
                    else -> t("Неизвестное устройство", "Unknown device")
                }
                val current = device.optBoolean("is_current")
                val seen = shortDate(device.optString("last_seen").ifBlank { device.optString("started_at") })
                devices.addView(body(listOf(platform, if (current) t("Этот сеанс", "This session") else "", seen)
                    .filter(String::isNotBlank).joinToString(" · ")))
                if (!current) devices.addView(button(t("Завершить сеанс", "End session")) {
                    busyRequest(null, "terminate_device", JSONObject().put("session_id", device.optString("session_id"))) {
                        if (page == "security") showSecurity()
                    }
                })
            }
        }
    }

    private fun renderServiceState(state: EnigmaConnectionService.Snapshot) {
        torProgress?.progress = state.progress
        torStatus?.text = when (state.phase) {
            EnigmaConnectionService.Phase.STARTING_TOR -> t("Подключаемся к Tor… ${state.progress}%", "Connecting to Tor… ${state.progress}%")
            EnigmaConnectionService.Phase.CONNECTING -> t("Подключаемся к серверу…", "Connecting to the server…")
            EnigmaConnectionService.Phase.RECONNECTING -> t("Восстанавливаем соединение…", "Reconnecting…")
            EnigmaConnectionService.Phase.CONNECTED -> t("Подключено", "Connected")
            EnigmaConnectionService.Phase.IDLE -> t("Ожидание подключения", "Waiting to connect")
            EnigmaConnectionService.Phase.FAILED -> t("Подключение не удалось", "Connection failed")
        }
        torLog?.apply {
            text = state.log
            post {
                val lastLine = (layout?.lineCount ?: 0) - 1
                if (lastLine >= 0) {
                    val bottom = layout.getLineBottom(lastLine)
                    scrollTo(0, (bottom - height + compoundPaddingBottom).coerceAtLeast(0))
                }
            }
        }
        torConnectButton?.isEnabled = state.phase == EnigmaConnectionService.Phase.IDLE ||
            state.phase == EnigmaConnectionService.Phase.FAILED

        when (state.phase) {
            EnigmaConnectionService.Phase.CONNECTED -> {
                val restoredUser = connectionService?.currentUser()
                if (restoredUser != null) user = restoredUser
                else if (user != null && page !in setOf("connect", "auth", "recovery")) {
                    clearAccountView()
                    showAuth()
                }
                if (page == "connect") {
                    if (user == null) showAuth() else showHome("chats")
                } else if (page == "auth" && user != null) {
                    showHome("chats")
                }
            }
            EnigmaConnectionService.Phase.IDLE -> {
                if (page != "connect") {
                    user = null
                    showConnect()
                }
            }
            EnigmaConnectionService.Phase.FAILED -> {
                if (state.error != null && state.revision != lastServiceErrorRevision) {
                    lastServiceErrorRevision = state.revision
                    showError(IllegalStateException(state.error))
                }
            }
            else -> Unit
        }
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFICATION_PERMISSION_REQUEST)
        }
    }

    private fun serviceRequest(action: String, payload: JSONObject = JSONObject()): JSONObject {
        val service = connectionService
            ?: throw ApiException("not_connected", t("Служба подключения ещё загружается", "Connection service is still loading"))
        return service.request(action, payload)
    }

    private fun busyRequest(message: String?, action: String, payload: JSONObject, success: (JSONObject) -> Unit) {
        if (message != null) toast(message)
        io.execute {
            try {
                val result = serviceRequest(action, payload)
                main.post { success(result) }
            } catch (e: Throwable) { main.post { showError(e) } }
        }
    }

    private fun showError(error: Throwable) {
        val text = when (error) {
            is ApiException -> when (error.code) {
                "unknown_action" -> t("Для этой функции нужно обновить сервер.", "This feature requires a server update.")
                "invalid_recovery_code" -> t("Код недействителен или просрочен.", "Recovery code is invalid or has expired.")
                "session_expired", "authentication_required" -> t("Сеанс завершён. Войдите заново.", "Session ended. Please sign in again.")
                else -> error.message
            }
            else -> error.message ?: error.javaClass.simpleName
        }
        AlertDialog.Builder(this).setTitle(t("Ошибка", "Error")).setMessage(text).setPositiveButton("OK", null).show()
    }

    private fun fixedRoot(): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(14))
            setBackgroundColor(BACKGROUND)
            applySystemInsets(this)
        }
    }

    private data class ScrollScreen(val root: ScrollView, val content: LinearLayout)

    private fun scrollScreen(): ScrollScreen {
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(14), dp(14), dp(14), dp(14)); setBackgroundColor(BACKGROUND)
        }
        val root = ScrollView(this).apply {
            isFillViewport = true
            setBackgroundColor(BACKGROUND)
            addView(content, ViewGroup.LayoutParams(match, wrap))
            applySystemInsets(this)
        }
        return ScrollScreen(root, content)
    }

    private fun applySystemInsets(view: View) {
        val baseLeft = view.paddingLeft
        val baseTop = view.paddingTop
        val baseRight = view.paddingRight
        val baseBottom = view.paddingBottom
        if (Build.VERSION.SDK_INT < 30) return
        view.setOnApplyWindowInsetsListener { target, insets ->
            val safe = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout()
                or WindowInsets.Type.ime())
            target.setPadding(baseLeft + safe.left, baseTop + safe.top,
                              baseRight + safe.right, baseBottom + safe.bottom)
            insets
        }
        view.post { view.requestApplyInsets() }
    }

    private fun showStartupFailure(error: Throwable) {
        val trace = android.util.Log.getStackTraceString(error)
        val message = TextView(this).apply {
            text = "Enigma Mobile не смог запустить интерфейс.\n\n$trace"
            setTextColor(Color.WHITE); textSize = 13f; setTextIsSelectable(true)
            setPadding(dp(16), dp(16), dp(16), dp(16))
            setBackgroundColor(Color.rgb(35, 20, 25))
        }
        setContentView(ScrollView(this).apply { addView(message) })
    }

    private fun dialogContainer() = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(6), dp(20), 0) }
    private fun row() = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
    private fun title(text: String, size: Float) = TextView(this).apply { this.text = text; textSize = size; setTextColor(DARK); setTypeface(typeface, Typeface.BOLD); setPadding(dp(4), dp(8), dp(4), dp(8)) }
    private fun section(text: String) = title(text, 19f).apply { setPadding(dp(4), dp(18), dp(4), dp(7)) }
    private fun body(text: String) = TextView(this).apply { this.text = text; textSize = 15f; setTextColor(MUTED); setPadding(dp(4), dp(6), dp(4), dp(8)); setLineSpacing(0f, 1.12f) }
    private fun button(text: String, click: () -> Unit) = Button(this).apply {
        this.text = text; textSize = 15f; minHeight = dp(48); isAllCaps = false
        setTextColor(if (Color.luminance(PURPLE) > 0.18f) Color.BLACK else Color.WHITE)
        background = rounded(PURPLE, 12f); setPadding(dp(12), dp(8), dp(12), dp(8)); setOnClickListener { click() }
        layoutParams = LinearLayout.LayoutParams(wrap, wrap).apply { setMargins(dp(4), dp(5), dp(4), dp(5)) }
    }
    private fun input(hint: String, password: Boolean = false, email: Boolean = false, number: Boolean = false, multi: Boolean = false) = EditText(this).apply {
        this.hint = hint; textSize = 16f; setTextColor(DARK); setHintTextColor(MUTED); setPadding(dp(12), dp(10), dp(12), dp(10)); minHeight = dp(50)
        inputType = when {
            password -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            email -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
            number -> InputType.TYPE_CLASS_NUMBER
            multi -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
            else -> InputType.TYPE_CLASS_TEXT
        }
        if (multi) { gravity = Gravity.TOP or Gravity.START; isSingleLine = false }
        background = rounded(FIELD, 12f, STROKE)
        layoutParams = LinearLayout.LayoutParams(match, wrap).apply { setMargins(dp(4), dp(5), dp(4), dp(5)) }
    }
    private fun rounded(color: Int, radius: Float, stroke: Int? = null) = GradientDrawable().apply {
        setColor(color); cornerRadius = dp(radius.toInt()).toFloat(); if (stroke != null) setStroke(dp(1), stroke)
    }
    private fun clipboard() = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_SHORT).show()
    private fun jsonObjects(array: JSONArray?): List<JSONObject> = if (array == null) emptyList() else (0 until array.length()).mapNotNull(array::optJSONObject)
    private fun clock() = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())
    private fun shortDate(value: String): String = try {
        val input = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssXXX", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
        SimpleDateFormat("dd.MM HH:mm", Locale.getDefault()).format(input.parse(value) ?: Date())
    } catch (_: Exception) { value.take(16).replace('T', ' ') }
    private fun formatBytes(value: Long): String {
        if (value < 1024) return "$value B"
        val kb = value / 1024.0
        if (kb < 1024) return String.format(Locale.getDefault(), "%.1f KB", kb)
        return String.format(Locale.getDefault(), "%.1f MB", kb / 1024.0)
    }
    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    private fun t(ru: String, en: String): String = if (language == "en") en else ru

    private val BACKGROUND: Int get() = when (colorTheme) {
        "blue" -> Color.rgb(232, 243, 251)
        "purple" -> Color.rgb(16, 13, 24)
        else -> if (darkTheme) Color.rgb(21, 19, 25) else Color.rgb(247, 244, 251)
    }
    private val DARK: Int get() = if (darkTheme) Color.rgb(244, 239, 249) else Color.rgb(35, 31, 42)
    private val MUTED: Int get() = if (darkTheme) Color.rgb(190, 181, 201) else Color.rgb(94, 86, 105)
    private val PURPLE: Int get() = prefs.getInt("button_color", Color.rgb(174, 44, 186))
    private val STROKE: Int get() = if (darkTheme) Color.rgb(86, 75, 99) else Color.rgb(205, 196, 216)
    private val FIELD: Int get() = if (darkTheme) Color.rgb(40, 35, 47) else Color.WHITE
    private val INCOMING: Int get() = if (darkTheme) Color.rgb(48, 43, 55) else Color.rgb(234, 228, 242)
    private val OUTGOING: Int get() = if (darkTheme) Color.rgb(72, 52, 105) else Color.rgb(221, 205, 250)

    companion object {
        private const val match = ViewGroup.LayoutParams.MATCH_PARENT
        private const val wrap = ViewGroup.LayoutParams.WRAP_CONTENT
        private const val SAVE_FILE_REQUEST = 701
        private const val NOTIFICATION_PERMISSION_REQUEST = 702
        private const val UPLOAD_FILE_REQUEST = 703
        private const val AVATAR_REQUEST = 704
        private const val WALLPAPER_REQUEST = 705
        private const val MAX_INLINE_IMAGE_SIZE = 25L * 1024L * 1024L
        private const val PHOTO_CACHE_LIMIT = 64L * 1024L * 1024L
        private const val MAX_IMAGE_PIXELS = 80_000_000L
        private const val MAX_AUTOMATIC_PHOTOS = 8
        private val IMAGE_EXTENSIONS = setOf(".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp")
    }
}
