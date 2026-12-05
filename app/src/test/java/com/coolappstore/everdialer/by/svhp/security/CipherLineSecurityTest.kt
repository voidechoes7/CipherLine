package com.coolappstore.everdialer.by.svhp.security

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.file.Files
import javax.crypto.AEADBadTagException
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

class CipherLineSecurityTest {

    @Test
    fun pbkdf2HmacSha256_matchesJdkReferenceImplementation() {
        val password = "correct-horse-battery-staple".toCharArray()
        val salt = "0123456789abcdef0123456789abcdef".toByteArray(Charsets.UTF_8)
        val iterations = 10_000

        val custom = CipherLineCrypto.pbkdf2HmacSha256(password, salt, iterations, 32)
        val jdk = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(PBEKeySpec(password, salt, iterations, 256))
            .encoded

        assertArrayEquals("API 16+ PBKDF2-HMAC-SHA256 must match JCA reference bit-for-bit", jdk, custom)
    }

    @Test
    fun encryptedBackup_roundTrip_andUniqueCiphertext() {
        val sampleJson = """{"app":"Cipherline","schemaVersion":1,"contacts":[{"name":"Alice","phoneNumbers":["+15551234567"]}],"callLogs":[{"number":"+15551234567","dateMillis":1700000000000,"durationSec":42,"type":2}]}"""
        val pass = "UltraSecurePassphrase!2026".toCharArray()

        val out1 = ByteArrayOutputStream()
        val out2 = ByteArrayOutputStream()
        CipherLineEncryptedBackup.encryptJsonToStream(sampleJson, pass, out1, iterations = 100_000)
        CipherLineEncryptedBackup.encryptJsonToStream(sampleJson, pass, out2, iterations = 100_000)

        val bytes1 = out1.toByteArray()
        val bytes2 = out2.toByteArray()

        assertFalse("Fresh salt and IV must produce distinct ciphertexts", bytes1.contentEquals(bytes2))
        assertEquals("CLBK", String(bytes1.copyOfRange(0, 4), Charsets.US_ASCII))

        val decrypted1 = CipherLineEncryptedBackup.decryptStreamToJson(ByteArrayInputStream(bytes1), pass)
        val decrypted2 = CipherLineEncryptedBackup.decryptStreamToJson(ByteArrayInputStream(bytes2), pass)

        assertEquals(sampleJson, decrypted1)
        assertEquals(sampleJson, decrypted2)
    }

    @Test
    fun encryptedBackup_wrongPassword_rejectedByGcmTag() {
        val out = ByteArrayOutputStream()
        CipherLineEncryptedBackup.encryptJsonToStream(
            payloadJson = """{"contacts":[]}""",
            password = "CorrectPassphrase#99".toCharArray(),
            outputStream = out,
            iterations = 100_000
        )
        try {
            CipherLineEncryptedBackup.decryptStreamToJson(
                ByteArrayInputStream(out.toByteArray()),
                "WrongPassphrase#99".toCharArray()
            )
            fail("Expected AEADBadTagException for wrong passphrase")
        } catch (_: AEADBadTagException) {
            // Expected
        }
    }

    @Test
    fun encryptedBackup_headerTampering_rejectedByAad() {
        val out = ByteArrayOutputStream()
        val pass = "TamperProofPassphrase!2026".toCharArray()
        CipherLineEncryptedBackup.encryptJsonToStream(
            payloadJson = """{"contacts":[{"name":"Bob"}]}""",
            password = pass,
            outputStream = out,
            iterations = 100_000
        )
        val tampered = out.toByteArray()
        // Flip a bit in the authenticated salt inside the 54-byte header
        tampered[15] = (tampered[15].toInt() xor 0x01).toByte()

        try {
            CipherLineEncryptedBackup.decryptStreamToJson(ByteArrayInputStream(tampered), pass)
            fail("Expected AEADBadTagException for header AAD tampering")
        } catch (_: AEADBadTagException) {
            // Expected
        }
    }

    @Test
    fun credentialHashing_verifiesCorrectAndRejectsWrong() {
        val secret = "847291".toCharArray()
        val stored = CipherLineCrypto.hashCredential(secret, iterations = 100_000)

        assertTrue(stored.startsWith("v1:100000:"))
        assertNotEquals("847291", stored)
        assertTrue(CipherLineCrypto.verifyCredential("847291".toCharArray(), stored))
        assertFalse(CipherLineCrypto.verifyCredential("847292".toCharArray(), stored))
        assertFalse(CipherLineCrypto.verifyCredential("847291".toCharArray(), "847291")) // Legacy plaintext rejected
    }

    @Test
    fun zipSlipGuard_blocksPathTraversalAndAllowsValidSubpaths() {
        val tmpDir = Files.createTempDirectory("cipherline_zipslip_test").toFile()
        try {
            val safe = SecurityHardening.validateZipEntryTarget(tmpDir, "notes/contact_1.txt")
            assertTrue(safe.canonicalPath.startsWith(tmpDir.canonicalPath + File.separator))

            try {
                SecurityHardening.validateZipEntryTarget(tmpDir, "../../shared_prefs/rivo_prefs.xml")
                fail("Expected IOException for Zip Slip traversal")
            } catch (_: IOException) {
                // Expected
            }
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun externalPhoneSanitizer_blocksUssdMmiAndAllowsStandardNumbers() {
        assertEquals("+52 55 1234-5678", SecurityHardening.sanitizeExternalPhoneNumber("+52 55 1234-5678"))
        assertNull("USSD MMI code must be rejected from external intents", SecurityHardening.sanitizeExternalPhoneNumber("*#06#"))
        assertNull("Carrier reset MMI code must be rejected", SecurityHardening.sanitizeExternalPhoneNumber("*2767*3855#"))
        assertNull("DTMF pause injection must be rejected", SecurityHardening.sanitizeExternalPhoneNumber("+15551234,9999"))
        assertNull(SecurityHardening.sanitizeExternalPhoneNumber("   "))
    }
}
