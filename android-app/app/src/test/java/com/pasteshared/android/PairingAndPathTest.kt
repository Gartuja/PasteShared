package com.pasteshared.android

import com.pasteshared.android.data.FileCategory
import com.pasteshared.android.data.FileEntry
import com.pasteshared.android.data.Formatters
import com.pasteshared.android.data.GitHubUpdater
import com.pasteshared.android.data.PairingParser
import com.pasteshared.android.data.PinnedTlsClient
import com.pasteshared.android.data.ShortCodeCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

class PairingAndPathTest {

    @Test
    fun parsesPasteSharedAndLegacyQrUris() {
        val json = """
            {"v":1,"id":"srv-1","name":"PC-Casa","fp":"AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99","code":"AB23-CD45-EF67","ep":["https://100.64.0.10:8443","https://192.168.1.50:8443"]}
        """.trimIndent()
        val encoded = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(json.toByteArray(StandardCharsets.UTF_8))

        val parsedNew = PairingParser.parse("pasteshared://pair?d=$encoded")
        assertNotNull(parsedNew)
        assertEquals("PC-Casa", parsedNew!!.serverName)
        assertEquals("AB23-CD45-EF67", parsedNew.pairingCode)
        assertEquals(2, parsedNew.endpoints.size)
        assertEquals("https://100.64.0.10:8443", parsedNew.endpoints[0])

        val parsedLegacy = PairingParser.parse("vaultlink://pair?d=$encoded")
        assertNotNull(parsedLegacy)
        assertEquals("PC-Casa", parsedLegacy!!.serverName)
    }

    @Test
    fun decodesShortTailscaleAndLanCodesAndRejectsTypos() {
        val alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
        val ip22 = ((77L - 64L) shl 16) or (12L shl 8) or 5L
        val secret34 = 0x123456789L and ((1L shl 34) - 1L)
        val top56 = (ip22 shl 34) or secret34
        val buf = ByteBuffer.allocate(9).put('T'.code.toByte()).putLong(top56).array()
        val csum = (MessageDigest.getInstance("SHA-256").digest(buf)[0].toInt() and 0x0F).toLong()
        val val60 = (top56 shl 4) or csum

        val sb = StringBuilder("T-")
        for (i in 0 until 12) {
            val shift = (11 - i) * 5
            sb.append(alphabet[((val60 ushr shift) and 0x1FL).toInt()])
            if (i == 3 || i == 7) sb.append('-')
        }
        val code = sb.toString()

        val decoded = ShortCodeCodec.decode(code.lowercase().replace("-", ""))
        assertNotNull(decoded)
        assertEquals("100.77.12.5", decoded!!.ip)
        assertEquals(8443, decoded.port)
        assertTrue(decoded.isTailscale)
        assertEquals(secret34, ByteBuffer.wrap(decoded.secretBytes).long)

        val decodedPort = ShortCodeCodec.decode("$code:9443")
        assertNotNull(decodedPort)
        assertEquals(9443, decodedPort!!.port)

        val corrupted = code.substring(0, code.length - 1) + if (code.last() == '2') '3' else '2'
        assertNull(ShortCodeCodec.decode(corrupted))
    }

    @Test
    fun hmacSha256MatchesRfc4231() {
        val key = ByteArray(20) { 0x0b }
        val mac = ShortCodeCodec.hmacSha256(key, "Hi There".toByteArray(StandardCharsets.UTF_8))
        val hex = mac.joinToString("") { "%02x".format(it) }
        assertEquals("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", hex)
    }

    @Test
    fun rejectsCleartextHttpEndpointNormalization() {
        assertNull(Formatters.normalizeHttpsUrl("http://192.168.1.10:8443"))
        assertEquals("https://100.64.0.5:8443", Formatters.normalizeHttpsUrl("100.64.0.5"))
        assertEquals("https://meu-pc.ts.net:9443", Formatters.normalizeHttpsUrl("https://meu-pc.ts.net:9443/"))
    }

    @Test
    fun normalizesSha256Fingerprint() {
        val fp = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"
        val bytes = PinnedTlsClient.hexToBytes(fp)
        assertEquals(32, bytes.size)
        assertEquals(fp.uppercase(), PinnedTlsClient.formatColonSha256(bytes))
    }

    @Test
    fun categorizesCommonAndMediaDocumentFileTypes() {
        assertEquals(
            FileCategory.IMAGE,
            Formatters.categorize(FileEntry("foto.jpg", "foto.jpg", false, 1024, null, "image/jpeg"))
        )
        assertEquals(
            FileCategory.VIDEO,
            Formatters.categorize(FileEntry("filme.mp4", "filme.mp4", false, 20480, null, "video/mp4"))
        )
        assertEquals(
            FileCategory.AUDIO,
            Formatters.categorize(FileEntry("musica.mp3", "musica.mp3", false, 4096, null, "audio/mpeg"))
        )
        assertEquals(
            FileCategory.PDF,
            Formatters.categorize(FileEntry("contrato.pdf", "contrato.pdf", false, 8192, null, "application/pdf"))
        )
        assertEquals(
            FileCategory.CODE_OR_TEXT,
            Formatters.categorize(FileEntry("notas.md", "notas.md", false, 128, null, "text/markdown"))
        )
        assertEquals(
            FileCategory.FOLDER,
            Formatters.categorize(FileEntry("Documentos", "Documentos", true, 0, null, null))
        )
    }

    @Test
    fun normalizesCloudflareAndClassifiesEndpointsAndTlsMode() {
        assertEquals(
            "https://happy-blue-cloud-run.trycloudflare.com",
            Formatters.normalizeCloudflareUrl("happy-blue-cloud-run")
        )
        assertEquals(
            "https://happy-blue-cloud-run.trycloudflare.com",
            Formatters.normalizeCloudflareUrl("https://happy-blue-cloud-run.trycloudflare.com/")
        )
        assertNull(Formatters.normalizeCloudflareUrl("https://evil.example.com"))
        assertNull(Formatters.normalizeCloudflareUrl("http://happy-blue-cloud-run.trycloudflare.com"))

        assertEquals("Tailscale VPN", Formatters.classifyEndpointLabel("https://100.88.12.5:8443"))
        assertEquals("Túnel Cloudflare", Formatters.classifyEndpointLabel("https://a-b-c.trycloudflare.com"))
        assertEquals("Wi-Fi Local", Formatters.classifyEndpointLabel("https://192.168.1.40:8443"))
        assertEquals("DDNS / Direto", Formatters.classifyEndpointLabel("https://meu-pc.duckdns.org:8443"))

        assertTrue(PinnedTlsClient.shouldUseSystemCa("https://a-b-c.trycloudflare.com", false))
        assertFalse(PinnedTlsClient.shouldUseSystemCa("https://100.88.12.5:8443", true))
        assertTrue(PinnedTlsClient.shouldUseSystemCa("https://meu-pc.duckdns.org:8443", true))
    }

    @Test
    fun comparesGitHubSemverVersions() {
        assertTrue(GitHubUpdater.isNewerVersion("0.2.0", "0.2.1"))
        assertTrue(GitHubUpdater.isNewerVersion("0.2.0", "v0.3.0"))
        assertTrue(GitHubUpdater.isNewerVersion("0.2.0", "1.0.0"))
        assertFalse(GitHubUpdater.isNewerVersion("0.2.0", "v0.2.0"))
        assertFalse(GitHubUpdater.isNewerVersion("0.2.0", "0.1.9"))
    }
}
