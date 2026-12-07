package org.enigma.mobile

import java.io.ByteArrayInputStream
import java.net.Socket
import java.net.URI
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Locale
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

data class EnigmaAddress(val host: String, val port: Int, val certificate: ByteArray)

class ApiException(val code: String, override val message: String) : Exception(message)

object AddressParser {
    private val onion = Regex("[a-z2-7]{56}\\.onion")
    private val base64Url = Regex("[A-Za-z0-9_-]+")

    fun parse(raw: String): EnigmaAddress {
        fun invalid(): Nothing = throw ApiException("bad_address", "Нужна актуальная ссылка Enigma v2 с сертификатом")
        if (raw.length > 16_000) invalid()
        val uri = try { URI(raw.trim()) } catch (_: Exception) { invalid() }
        val host = uri.host?.lowercase(Locale.ROOT) ?: invalid()
        if (uri.scheme != "enigma" || !onion.matches(host) || uri.rawUserInfo != null ||
            !uri.rawPath.isNullOrEmpty() || uri.rawFragment != null) invalid()
        val port = if (uri.port == -1) 80 else uri.port
        if (port !in 1..65535 || uri.rawAuthority.endsWith(':')) invalid()
        val fields = uri.rawQuery?.split('&') ?: invalid()
        if (fields.size != 2 || "v=2" !in fields) invalid()
        val encoded = fields.singleOrNull { it.startsWith("cert=") }?.substring(5) ?: invalid()
        if (!base64Url.matches(encoded)) invalid()
        val certificate = try { Base64.getUrlDecoder().decode(encoded) } catch (_: IllegalArgumentException) { invalid() }
        if (certificate.size !in 1..8192) invalid()
        return EnigmaAddress(host, port, certificate)
    }
}

internal const val ENIGMA_ALPN = "enigma-rpc/2"

/** Authenticate the pinned server before exchanging any keys or credentials. */
internal fun pinnedTls(raw: Socket, address: EnigmaAddress): SSLSocket {
    val certificate = try {
        val parsed = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(address.certificate)) as X509Certificate
        parsed.checkValidity()
        val matchingName = parsed.subjectAlternativeNames?.any { entry ->
            entry.getOrNull(0) == 2 && entry.getOrNull(1) == address.host
        } ?: false
        if (!matchingName || !MessageDigest.isEqual(parsed.encoded, address.certificate)) {
            throw IllegalArgumentException("Invalid certificate in Enigma link")
        }
        parsed
    } catch (_: Exception) {
        throw ApiException("tls_identity", "Сертификат в ссылке недействителен для этого onion-адреса")
    }
    val trust = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
        load(null)
        setCertificateEntry("enigma-server", certificate)
    }
    val managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
    val context = SSLContext.getInstance("TLSv1.3").apply { init(null, managers.trustManagers, null) }
    val tls = context.socketFactory.createSocket(raw, address.host, address.port, true) as SSLSocket
    try {
        tls.soTimeout = 25_000
        tls.sslParameters = tls.sslParameters.apply {
            protocols = arrayOf("TLSv1.3")
            applicationProtocols = arrayOf(ENIGMA_ALPN)
            endpointIdentificationAlgorithm = "HTTPS"
        }
        tls.startHandshake()
        if (tls.session.protocol != "TLSv1.3" || tls.applicationProtocol != ENIGMA_ALPN ||
            !MessageDigest.isEqual(tls.session.peerCertificates.first().encoded, address.certificate)) {
            throw ApiException("tls_identity", "Сервер не подтвердил сертификат и протокол Enigma v2")
        }
        return tls
    } catch (error: Exception) {
        runCatching { tls.close() }
        if (error is SSLHandshakeException) {
            throw ApiException("tls_identity", "Не удалось подтвердить сертификат сервера из ссылки")
        }
        throw error
    }
}
