package org.enigma.mobile

import com.goterl.lazysodium.SodiumAndroid
import org.json.JSONException
import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.concurrent.atomic.AtomicLong

/** SOCKS5 with domain-name forwarding: the .onion host never goes to Android DNS. */
private object Socks5 {
    fun connect(socket: Socket, host: String, port: Int, socksPort: Int, onStage: (String) -> Unit) {
        var onionRequestStarted = false
        try {
            socket.connect(InetSocketAddress("127.0.0.1", socksPort), 8_000)
            socket.soTimeout = 15_000
            socket.keepAlive = true
            val input = DataInputStream(socket.getInputStream())
            val output = DataOutputStream(socket.getOutputStream())

            output.write(byteArrayOf(0x05, 0x01, 0x00)); output.flush()
            val hello = ByteArray(2); input.readFully(hello)
            if (hello[0].toInt() != 5 || hello[1].toInt() != 0) {
                throw ApiException("tor_proxy", "Встроенный Tor не принял SOCKS-соединение")
            }
            onStage("Подключаюсь к onion-серверу через Tor…")
            onionRequestStarted = true
            socket.soTimeout = 75_000

            val domain = host.toByteArray(StandardCharsets.US_ASCII)
            if (domain.size !in 1..255) throw ApiException("bad_address", "Некорректный onion-адрес")
            output.write(byteArrayOf(0x05, 0x01, 0x00, 0x03, domain.size.toByte()))
            output.write(domain)
            output.writeShort(port)
            output.flush()

            val reply = ByteArray(4); input.readFully(reply)
            if (reply[0].toInt() != 5 || reply[1].toInt() != 0) {
                val label = when (reply[1].toInt() and 0xff) {
                1 -> "ошибка Tor"
                3 -> "сеть недоступна"
                4 -> "onion-сервис недоступен"
                5 -> "сервер отклонил соединение"
                6 -> "истёк TTL"
                else -> "код 0x%02x".format(reply[1].toInt() and 0xff)
                }
                throw ApiException("tor_connect", "Tor не подключился к серверу: $label")
            }
            when (reply[3].toInt() and 0xff) {
                1 -> input.readFully(ByteArray(4))
                3 -> input.readFully(ByteArray(input.readUnsignedByte()))
                4 -> input.readFully(ByteArray(16))
                else -> throw ApiException("tor_proxy", "Некорректный ответ SOCKS")
            }
            input.readFully(ByteArray(2))
            return
        } catch (error: SocketTimeoutException) {
            try { socket.close() } catch (_: Throwable) {}
            if (onionRequestStarted) {
                throw ApiException("tor_connect_timeout", "Onion-сервер не ответил за 75 секунд")
            }
            throw ApiException("tor_proxy", "Локальный Tor SOCKS не ответил за 15 секунд")
        } catch (error: Throwable) {
            try { socket.close() } catch (_: Throwable) {}
            throw error
        }
    }
}

private class SecureChannel(
    private val frames: FrameStream,
    private val sodium: SodiumAndroid,
    private val sendKey: ByteArray,
    private val recvKey: ByteArray,
    private val noncePrefix: ByteArray,
) {
    private var sendCounter = 0UL
    private var recvCounter = 0UL
    private val aad = "enigma-rpc-v2".toByteArray(StandardCharsets.US_ASCII)

    private fun nonce(counter: ULong): ByteArray {
        if (counter == ULong.MAX_VALUE) throw ApiException("protocol", "Исчерпан счётчик защищённого канала")
        return noncePrefix + ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(counter.toLong()).array()
    }

    fun send(value: JSONObject) {
        val plain = value.toString().toByteArray(StandardCharsets.UTF_8)
        if (plain.size > MAX_FRAME - 16) throw ApiException("protocol", "Слишком большой пакет")
        val nonce = nonce(sendCounter++)
        val encrypted = ByteArray(plain.size + 16)
        val encryptedLength = LongArray(1)
        val rc = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            encrypted, encryptedLength, plain, plain.size.toLong(), aad, aad.size.toLong(),
            null, nonce, sendKey
        )
        if (rc != 0) throw ApiException("crypto", "Не удалось зашифровать пакет")
        frames.write(encrypted.copyOf(encryptedLength[0].toInt()))
    }

    fun receive(): JSONObject {
        val encrypted = frames.read(idleMillis = 60_000, frameMillis = 30_000, maximum = MAX_FRAME)
        if (encrypted.size < 16) throw ApiException("protocol", "Повреждённый зашифрованный пакет")
        val plain = ByteArray(encrypted.size - 16)
        val plainLength = LongArray(1)
        val rc = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
            plain, plainLength, null, encrypted, encrypted.size.toLong(), aad, aad.size.toLong(),
            nonce(recvCounter), recvKey
        )
        if (rc != 0) throw ApiException("crypto", "Проверка подлинности пакета не пройдена")
        val response = JSONObject(String(plain, 0, plainLength[0].toInt(), StandardCharsets.UTF_8))
        recvCounter++
        return response
    }

    fun clear() {
        sendKey.fill(0)
        recvKey.fill(0)
        noncePrefix.fill(0)
    }
}

class EnigmaApi {
    private val sodium = SodiumAndroid()
    private val requestIds = AtomicLong(1)
    private var socket: Socket? = null
    @Volatile private var transport: Socket? = null
    private var channel: SecureChannel? = null

    init {
        if (sodium.sodium_init() < 0) throw IllegalStateException("libsodium initialization failed")
    }

    @Synchronized
    fun connect(address: EnigmaAddress, socksPort: Int, onStage: (String) -> Unit = {}) {
        close()
        onStage("Проверяю локальный Tor SOCKS…")
        val raw = Socket().also { transport = it }
        var tls: Socket? = null
        try {
            Socks5.connect(raw, address.host, address.port, socksPort, onStage)
            onStage("Проверяю сертификат сервера и устанавливаю TLS…")
            tls = pinnedTls(raw, address)
            onStage("Создаю защищённый канал Enigma v2…")
            val frames = FrameStream(tls)
            val ready = JSONObject(String(frames.read(10_000, 10_000, 4096), StandardCharsets.UTF_8))
            if (ready.opt("type") != "ready" || ready.opt("version") != 2) {
                throw ApiException("handshake", "Сервер не поддерживает протокол Enigma v2")
            }
            val encoded = ready.opt("keys") as? String
            val keys = try {
                if (encoded == null || !Regex("[A-Za-z0-9_-]{107}").matches(encoded)) throw IllegalArgumentException()
                Base64.getUrlDecoder().decode(encoded)
            } catch (_: IllegalArgumentException) {
                throw ApiException("handshake", "Сервер вернул неверные ключи канала")
            }
            try {
                if (keys.size != 80 || keys.copyOfRange(0, 32).contentEquals(keys.copyOfRange(32, 64))) {
                    throw ApiException("handshake", "Сервер вернул неверные ключи канала")
                }
                channel = SecureChannel(frames, sodium, keys.copyOfRange(0, 32),
                                        keys.copyOfRange(32, 64), keys.copyOfRange(64, 80))
            } finally {
                keys.fill(0)
            }
            socket = tls
            onStage("Защищённое соединение установлено")
        } catch (error: Exception) {
            runCatching { (tls ?: raw).close() }
            close()
            throw error
        }
    }

    @Synchronized
    fun request(action: String, payload: JSONObject = JSONObject()): JSONObject {
        val secure = channel ?: throw ApiException("not_connected", "Нет соединения с сервером")
        val id = requestIds.getAndIncrement()
        try {
            secure.send(JSONObject().put("id", id).put("action", action).put("payload", payload))
            val response = secure.receive()
            val responseId = response.opt("id")
            val ok = response.opt("ok")
            if ((responseId !is Int && responseId !is Long) || (responseId as Number).toLong() != id || ok !is Boolean) {
                throw ApiException("protocol", "Ответ не соответствует запросу")
            }
            if (!ok) {
                val error = response.optJSONObject("error")
                val code = error?.opt("code") as? String
                val message = error?.opt("message") as? String
                if (code == null || code.length !in 1..64 || message == null || message.length > 512) {
                    throw ApiException("protocol", "Некорректная ошибка сервера")
                }
                throw ApiException(code, message)
            }
            return response.optJSONObject("result") ?: throw ApiException("protocol", "Некорректный результат сервера")
        } catch (error: ApiException) {
            if (error.code == "protocol" || error.code == "crypto") close()
            throw error
        } catch (error: JSONException) {
            close()
            throw ApiException("protocol", "Некорректный ответ сервера")
        } catch (error: Exception) {
            close()
            throw error
        }
    }

    @Synchronized
    fun close() {
        try { socket?.close() } catch (_: Exception) {}
        abortTransport()
        transport = null
        channel?.clear()
        socket = null; channel = null
    }

    fun abortTransport() {
        runCatching { transport?.close() }
    }
}

private const val MAX_FRAME = 2 * 1024 * 1024

private class FrameStream(private val socket: Socket) {
    private val input = DataInputStream(socket.getInputStream())
    private val output = DataOutputStream(socket.getOutputStream())

    fun write(payload: ByteArray) {
        if (payload.size !in 1..MAX_FRAME) throw ApiException("protocol", "Некорректный размер пакета")
        output.writeInt(payload.size)
        output.write(payload)
        output.flush()
    }

    fun read(idleMillis: Int, frameMillis: Int, maximum: Int): ByteArray {
        val previous = socket.soTimeout
        try {
            socket.soTimeout = idleMillis
            val header = ByteArray(4)
            header[0] = input.readUnsignedByte().toByte()
            val deadline = System.nanoTime() + frameMillis.toLong() * 1_000_000
            readUntil(header, 1, deadline)
            val size = ByteBuffer.wrap(header).int
            if (size !in 1..maximum) throw ApiException("protocol", "Некорректный размер пакета")
            return ByteArray(size).also { readUntil(it, 0, deadline) }
        } finally {
            runCatching { socket.soTimeout = previous }
        }
    }

    private fun readUntil(bytes: ByteArray, from: Int, deadline: Long) {
        var offset = from
        while (offset < bytes.size) {
            val remaining = deadline - System.nanoTime()
            if (remaining <= 0) throw SocketTimeoutException("Истекло время приёма пакета")
            socket.soTimeout = ((remaining + 999_999) / 1_000_000).toInt()
            val count = input.read(bytes, offset, bytes.size - offset)
            if (count < 0) throw java.io.EOFException("Соединение закрыто")
            offset += count
        }
    }
}
