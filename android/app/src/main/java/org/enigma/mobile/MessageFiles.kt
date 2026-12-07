package org.enigma.mobile

import org.json.JSONObject
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID

internal const val MESSAGE_FILE_LIMIT = 100L * 1024 * 1024

/** Relays attachments through separately scoped server channels, keeping forwarded bytes in memory. */
internal class MessageFiles(
    private val service: EnigmaConnectionService,
    private val cancelled: () -> Boolean,
    private val progress: (Long, Long) -> Unit,
) {
    fun upload(name: String, mime: String, kind: String, id: Int, source: () -> InputStream) {
        val digest = MessageDigest.getInstance("SHA-256")
        var size = 0L
        source().use { input ->
            val buffer = ByteArray(CHUNK)
            while (true) {
                checkCancelled()
                val count = input.read(buffer)
                if (count < 0) break
                size += count
                require(size <= MESSAGE_FILE_LIMIT) { "File exceeds 100 MB" }
                digest.update(buffer, 0, count)
            }
        }
        require(size > 0) { "The file is empty" }
        val checksum = digest.hex()
        publish(name, mime, size, checksum, kind, id) { chunk ->
            source().use { input ->
                val buffer = ByteArray(CHUNK)
                var consumed = 0L
                while (consumed < size) {
                    checkCancelled()
                    val wanted = minOf(buffer.size.toLong(), size - consumed).toInt()
                    val count = input.read(buffer, 0, wanted)
                    if (count < 0) throw IOException("The source file changed")
                    if (count == 0) continue
                    chunk(buffer.copyOf(count))
                    consumed += count
                }
                if (input.read() != -1) throw IOException("The source file changed")
            }
        }
    }

    fun forward(message: JSONObject, kind: String, id: Int) {
        val attachment = message.getInt("attachment_id")
        val size = message.getLong("attachment_size")
        require(size in 1..MESSAGE_FILE_LIMIT) { "Invalid attachment size" }
        val fileName = message.getString("file_name")
        val mime = message.optString("mime_type").ifBlank { "application/octet-stream" }
        val expected = message.optString("attachment_sha256")
        publish(fileName, mime, size, expected, kind, id) { chunk ->
            service.fileChannel("download", attachment) { download ->
                var offset = 0L
                while (offset < size) {
                    checkCancelled()
                    val part = download.request("download_file_chunk", JSONObject()
                        .put("attachment_id", attachment).put("offset", offset))
                    val encoded = part.getString("data")
                    require(encoded.length <= 1_398_104) { "Invalid attachment block" }
                    val bytes = Base64.getDecoder().decode(encoded)
                    val next = offset + bytes.size
                    require(part.getLong("size") == size && part.getLong("offset") == offset &&
                        part.getLong("next_offset") == next && bytes.isNotEmpty() && next <= size &&
                        part.getBoolean("done") == (next == size)) { "Invalid attachment range" }
                    if (expected.isNotBlank()) require(part.getString("sha256") == expected) { "Attachment changed" }
                    chunk(bytes)
                    offset = next
                }
            }
        }
    }

    private fun publish(
        name: String, mime: String, size: Long, expected: String, kind: String, id: Int,
        read: ((ByteArray) -> Unit) -> Unit,
    ) {
        val uploadId = UUID.randomUUID().toString()
        val settings = JSONObject().put("upload_id", uploadId).put("target", kind).put("target_id", id)
            .put("file_name", name).put("mime_type", mime).put("size", size).put("sha256", expected)
        for (attempt in 0 until 3) {
            checkCancelled()
            try {
                service.fileChannel("upload", uploadId) { upload ->
                    val started = upload.request("start_file_upload", settings)
                    if (started.optBoolean("completed") || started.has("attachment_id")) {
                        progress(size, size)
                        return@fileChannel
                    }
                    var sent = started.getLong("received")
                    if (sent !in 0..size || started.getString("upload_id") != uploadId) {
                        throw IllegalArgumentException("Invalid upload offset")
                    }
                    progress(sent, size)
                    var consumed = 0L
                    val digest = MessageDigest.getInstance("SHA-256")
                    try {
                        read { bytes ->
                            checkCancelled()
                            digest.update(bytes)
                            val skip = (sent - consumed).coerceIn(0L, bytes.size.toLong()).toInt()
                            consumed += bytes.size
                            if (skip < bytes.size) {
                                val part = if (skip == 0) bytes else bytes.copyOfRange(skip, bytes.size)
                                val accepted = upload.request("upload_file_chunk", JSONObject().put("upload_id", uploadId)
                                    .put("offset", sent).put("data", Base64.getEncoder().encodeToString(part)))
                                sent += part.size
                                require(accepted.getLong("received") == sent) { "Invalid upload acknowledgement" }
                                progress(sent, size)
                            }
                        }
                        val actual = digest.hex()
                        require(consumed == size && sent == size && (expected.isBlank() || expected == actual)) {
                            "File integrity check failed"
                        }
                        checkCancelled()
                        upload.request("finish_file_upload", JSONObject().put("upload_id", uploadId).put("sha256", actual))
                    } catch (error: Exception) {
                        if (cancelled() || error is IllegalArgumentException) {
                            runCatching { upload.request("cancel_file_upload", JSONObject().put("upload_id", uploadId)) }
                        }
                        throw error
                    }
                }
                return
            } catch (error: Exception) {
                val temporary = error is IOException || (error is ApiException && error.code in
                    setOf("not_connected", "tor_proxy", "tor_connect", "tor_connect_timeout"))
                if (attempt == 2 || !temporary || cancelled()) throw error
                Thread.sleep(800L * (attempt + 1))
                for (unused in 0 until 60) {
                    checkCancelled()
                    val phase = service.snapshot().phase
                    if (phase == EnigmaConnectionService.Phase.CONNECTED) break
                    if (phase == EnigmaConnectionService.Phase.IDLE || phase == EnigmaConnectionService.Phase.FAILED) throw error
                    Thread.sleep(650)
                }
            }
        }
    }

    private fun checkCancelled() {
        if (cancelled() || Thread.currentThread().isInterrupted) throw IOException("Transfer cancelled")
    }

    private fun MessageDigest.hex() = digest().joinToString("") { "%02x".format(it.toInt() and 255) }

    private companion object {
        const val CHUNK = 512 * 1024
    }
}
