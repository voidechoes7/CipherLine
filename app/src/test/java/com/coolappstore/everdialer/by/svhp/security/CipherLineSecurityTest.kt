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
    fun mlKem1024_fips203_encapsulateAndDecapsulate_matchesSharedSecret() {
        val kp = CipherLinePostQuantum.generateMlKem1024KeyPair()
        assertEquals("ML-KEM-1024 public key must be 1568 bytes (FIPS 203)", 1568, kp.publicKey.size)
        assertEquals("ML-KEM-1024 private key must be 3168 bytes (FIPS 203)", 3168, kp.privateKey.size)

        val encap = CipherLinePostQuantum.encapsulateMlKem1024(kp.publicKey)
        assertEquals("ML-KEM-1024 ciphertext must be 1568 bytes (FIPS 203)", 1568, encap.ciphertext.size)
        assertEquals("ML-KEM-1024 shared secret must be 32 bytes", 32, encap.sharedSecret.size)

        val decapsulated = CipherLinePostQuantum.decapsulateMlKem1024(kp.privateKey, encap.ciphertext)
        assertArrayEquals(encap.sharedSecret, decapsulated)

        // Implicit rejection: tampering ciphertext yields a different pseudorandom secret
        val tamperedCt = encap.ciphertext.copyOf()
        tamperedCt[10] = (tamperedCt[10].toInt() xor 0xFF).toByte()
        val rejected = CipherLinePostQuantum.decapsulateMlKem1024(kp.privateKey, tamperedCt)
        assertFalse(encap.sharedSecret.contentEquals(rejected))
    }

    @Test
    fun mlDsa87_fips204_signAndVerify_andRejectTamperedMessage() {
        val kp = CipherLinePostQuantum.generateMlDsa87KeyPair()
        assertEquals("ML-DSA-87 public key must be 2592 bytes (FIPS 204)", 2592, kp.publicKey.size)

        val message = "Cipherline v1.1.0-pq release artifact SHA-512 verification payload".toByteArray(Charsets.UTF_8)
        val sig = CipherLinePostQuantum.signMlDsa87(kp.privateKey, message)
        assertEquals("ML-DSA-87 signature must be 4627 bytes (FIPS 204)", 4627, sig.size)

        assertTrue(CipherLinePostQuantum.verifyMlDsa87(kp.publicKey, message, sig))

        val tampered = message.copyOf()
        tampered[0] = (tampered[0].toInt() xor 0x01).toByte()
        assertFalse(CipherLinePostQuantum.verifyMlDsa87(kp.publicKey, tampered, sig))
    }

    @Test
    fun encryptedBackupV2_argon2idSha512Aes256Gcm_roundTripAndTamperRejection() {
        val sampleJson = """{"app":"Cipherline","schemaVersion":2,"contacts":[{"name":"Alice"}],"callingCards":{"prefs":{}}}"""
        val pass = "QuantumSafePassphrase!2026".toCharArray()

        val out1 = ByteArrayOutputStream()
        val out2 = ByteArrayOutputStream()
        CipherLineEncryptedBackup.encryptJsonToStreamV2(sampleJson, pass, out1, memoryKiB = 16_384, iterations = 2, parallelism = 1)
        CipherLineEncryptedBackup.encryptJsonToStreamV2(sampleJson, pass, out2, memoryKiB = 16_384, iterations = 2, parallelism = 1)

        val b1 = out1.toByteArray()
        val b2 = out2.toByteArray()
        assertFalse(b1.contentEquals(b2))
        assertEquals(2.toByte(), b1[4])

        assertEquals(sampleJson, CipherLineEncryptedBackup.decryptStreamToJson(ByteArrayInputStream(b1), pass))

        // Wrong password must fail GCM authentication
        try {
            CipherLineEncryptedBackup.decryptStreamToJson(ByteArrayInputStream(b1), "WrongPassphrase!2026".toCharArray())
            fail("Expected AEADBadTagException for wrong password")
        } catch (_: AEADBadTagException) {}

        // Header tampering must fail AAD authentication
        val tampered = b1.copyOf()
        tampered[20] = (tampered[20].toInt() xor 0x01).toByte()
        try {
            CipherLineEncryptedBackup.decryptStreamToJson(ByteArrayInputStream(tampered), pass)
            fail("Expected AEADBadTagException for v2 header tampering")
        } catch (_: AEADBadTagException) {}
    }

    @Test
    fun encryptedBackupV3_hybridMlKem1024Argon2id_roundTripAndDualFactorSecurity() {
        val kp = CipherLinePostQuantum.generateMlKem1024KeyPair()
        val wrongKp = CipherLinePostQuantum.generateMlKem1024KeyPair()
        val sampleJson = """{"app":"Cipherline","schemaVersion":3,"mode":"ML-KEM-1024+Argon2id+AES256GCM"}"""
        val pass = "HybridQuantumVault#2026".toCharArray()

        val out = ByteArrayOutputStream()
        CipherLineEncryptedBackup.encryptJsonHybridMlKem1024ToStream(
            payloadJson = sampleJson,
            password = pass,
            recipientMlKem1024PublicKey = kp.publicKey,
            outputStream = out,
            memoryKiB = 16_384,
            iterations = 2,
            parallelism = 1
        )
        val bytes = out.toByteArray()
        assertEquals(3.toByte(), bytes[4])

        // Valid private key + valid passphrase succeeds
        val decrypted = CipherLineEncryptedBackup.decryptStreamToJson(
            inputStream = ByteArrayInputStream(bytes),
            password = pass,
            mlKem1024PrivateKey = kp.privateKey
        )
        assertEquals(sampleJson, decrypted)

        // Wrong ML-KEM-1024 private key MUST fail even with the right passphrase
        try {
            CipherLineEncryptedBackup.decryptStreamToJson(
                inputStream = ByteArrayInputStream(bytes),
                password = pass,
                mlKem1024PrivateKey = wrongKp.privateKey
            )
            fail("Expected AEADBadTagException with wrong ML-KEM-1024 private key")
        } catch (_: AEADBadTagException) {}

        // Wrong passphrase MUST fail even with the right ML-KEM-1024 private key
        try {
            CipherLineEncryptedBackup.decryptStreamToJson(
                inputStream = ByteArrayInputStream(bytes),
                password = "WrongHybridPass#2026".toCharArray(),
                mlKem1024PrivateKey = kp.privateKey
            )
            fail("Expected AEADBadTagException with wrong passphrase")
        } catch (_: AEADBadTagException) {}
    }

    @Test
    fun encryptedBackupV1_backwardCompatibility_stillDecrypts() {
        val sampleJson = """{"app":"Cipherline","schemaVersion":1,"contacts":[{"name":"Legacy"}]}"""
        val pass = "UltraSecurePassphrase!2026".toCharArray()

        val out = ByteArrayOutputStream()
        CipherLineEncryptedBackup.encryptJsonToStream(sampleJson, pass, out, iterations = 100_000)
        assertEquals(sampleJson, CipherLineEncryptedBackup.decryptStreamToJson(ByteArrayInputStream(out.toByteArray()), pass))
    }

    @Test
    fun credentialHashing_verifiesCorrectAndRejectsWrong() {
        val secret = "847291".toCharArray()
        val stored = CipherLineCrypto.hashCredential(secret, iterations = 100_000)

        assertTrue(stored.startsWith("v1:100000:"))
        assertNotEquals("847291", stored)
        assertTrue(CipherLineCrypto.verifyCredential("847291".toCharArray(), stored))
        assertFalse(CipherLineCrypto.verifyCredential("847292".toCharArray(), stored))
        assertFalse(CipherLineCrypto.verifyCredential("847291".toCharArray(), "847291"))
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
            } catch (_: IOException) {}
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun externalPhoneSanitizer_blocksUssdMmiAndAllowsStandardNumbers() {
        assertEquals("+52 55 1234-5678", SecurityHardening.sanitizeExternalPhoneNumber("+52 55 1234-5678"))
        assertNull(SecurityHardening.sanitizeExternalPhoneNumber("*#06#"))
        assertNull(SecurityHardening.sanitizeExternalPhoneNumber("*2767*3855#"))
        assertNull(SecurityHardening.sanitizeExternalPhoneNumber("+15551234,9999"))
        assertNull(SecurityHardening.sanitizeExternalPhoneNumber("   "))
    }
}
