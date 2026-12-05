package com.coolappstore.everdialer.by.svhp.security

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cipherline zero-dependency cryptographic primitives designed for Android API 16+ and JVM.
 *
 * Key properties:
 * - RFC 2898 PBKDF2-HMAC-SHA256 implemented directly over JCA Mac("HmacSHA256") so it works
 *   identically on Android API 16–25 (where SecretKeyFactory("PBKDF2WithHmacSHA256") does not exist)
 *   and API 26–36+.
 * - AES-256-GCM authenticated encryption (128-bit auth tag, 96-bit CSPRNG IV, AAD authentication).
 * - Constant-time verification via MessageDigest.isEqual().
 * - Explicit memory wiping of secret key/password buffers.
 */
object CipherLineCrypto {

    const val AES_KEY_SIZE_BYTES = 32       // 256-bit AES key
    const val GCM_IV_SIZE_BYTES = 12        // 96-bit standard NIST SP 800-38D IV
    const val GCM_TAG_SIZE_BITS = 128       // 128-bit authentication tag
    const val SALT_SIZE_BYTES = 32          // 256-bit random salt
    const val DEFAULT_PBKDF2_ITERATIONS = 310_000 // OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256
    const val MIN_PBKDF2_ITERATIONS = 100_000

    private val secureRandom = SecureRandom()

    fun randomBytes(length: Int): ByteArray {
        val out = ByteArray(length)
        secureRandom.nextBytes(out)
        return out
    }

    /**
     * Standard RFC 2898 PBKDF2-HMAC-SHA256 using javax.crypto.Mac("HmacSHA256").
     * Works identically on Android API 16+ (where PBKDF2WithHmacSHA256 SecretKeyFactory is unavailable
     * below API 26) and standard JVM 17/21.
     */
    @Throws(GeneralSecurityException::class)
    fun pbkdf2HmacSha256(
        password: CharArray,
        salt: ByteArray,
        iterations: Int,
        keyLengthBytes: Int = AES_KEY_SIZE_BYTES
    ): ByteArray {
        require(iterations >= 1) { "iterations must be >= 1" }
        require(keyLengthBytes >= 1) { "keyLengthBytes must be >= 1" }

        val passwordBytes = charArrayToUtf8Bytes(password)
        val mac = Mac.getInstance("HmacSHA256")
        val keySpec = SecretKeySpec(passwordBytes, "HmacSHA256")
        mac.init(keySpec)

        val hLen = mac.macLength // 32 bytes for SHA-256
        val blockCount = (keyLengthBytes + hLen - 1) / hLen
        val derivedKey = ByteArray(blockCount * hLen)
        val intBlock = ByteArray(4)

        try {
            for (blockIndex in 1..blockCount) {
                intBlock[0] = (blockIndex ushr 24).toByte()
                intBlock[1] = (blockIndex ushr 16).toByte()
                intBlock[2] = (blockIndex ushr 8).toByte()
                intBlock[3] = blockIndex.toByte()

                mac.reset()
                mac.update(salt)
                mac.update(intBlock)
                var u = mac.doFinal()
                val t = u.copyOf()

                for (i in 2..iterations) {
                    mac.reset()
                    u = mac.doFinal(u)
                    for (j in t.indices) {
                        t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
                    }
                }

                System.arraycopy(t, 0, derivedKey, (blockIndex - 1) * hLen, hLen)
                Arrays.fill(t, 0)
                Arrays.fill(u, 0)
            }
            return derivedKey.copyOf(keyLengthBytes)
        } finally {
            wipe(passwordBytes)
            wipe(derivedKey)
        }
    }

    /**
     * Encrypts [plaintext] with AES-256-GCM, authenticating optional [aad].
     * Uses GCMParameterSpec on API 19+ / JVM and falls back to IvParameterSpec on API 16–18.
     */
    @Throws(GeneralSecurityException::class)
    fun encryptAesGcm(
        keyBytes: ByteArray,
        iv: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray? = null
    ): ByteArray {
        require(keyBytes.size == AES_KEY_SIZE_BYTES) { "AES-256 requires a 32-byte key" }
        require(iv.size == GCM_IV_SIZE_BYTES) { "GCM requires a 12-byte IV" }

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val keySpec = SecretKeySpec(keyBytes, "AES")
        initGcmCipher(cipher, Cipher.ENCRYPT_MODE, keySpec, iv)
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(plaintext)
    }

    /**
     * Decrypts [ciphertextWithTag] with AES-256-GCM, verifying [aad] and the 128-bit auth tag.
     * Throws AEADBadTagException if password is wrong or any byte of header/ciphertext was altered.
     */
    @Throws(GeneralSecurityException::class)
    fun decryptAesGcm(
        keyBytes: ByteArray,
        iv: ByteArray,
        ciphertextWithTag: ByteArray,
        aad: ByteArray? = null
    ): ByteArray {
        require(keyBytes.size == AES_KEY_SIZE_BYTES) { "AES-256 requires a 32-byte key" }
        require(iv.size == GCM_IV_SIZE_BYTES) { "GCM requires a 12-byte IV" }

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val keySpec = SecretKeySpec(keyBytes, "AES")
        initGcmCipher(cipher, Cipher.DECRYPT_MODE, keySpec, iv)
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(ciphertextWithTag)
    }

    private fun initGcmCipher(
        cipher: Cipher,
        mode: Int,
        keySpec: SecretKeySpec,
        iv: ByteArray
    ) {
        try {
            // Available on Android API 19+ and all standard JVMs
            cipher.init(mode, keySpec, GCMParameterSpec(GCM_TAG_SIZE_BITS, iv))
        } catch (_: NoClassDefFoundError) {
            // Android API 16–18 fallback (Conscrypt/BouncyCastle)
            cipher.init(mode, keySpec, IvParameterSpec(iv))
        }
    }

    /**
     * Hashes a local user credential (PIN / password / pattern / secret dialer code)
     * with salted PBKDF2-HMAC-SHA256 for storage instead of plaintext SharedPreferences.
     * Format: "v1:<iterations>:<saltHex>:<hashHex>"
     */
    fun hashCredential(secret: CharArray, iterations: Int = DEFAULT_PBKDF2_ITERATIONS): String {
        val salt = randomBytes(16)
        val digest = pbkdf2HmacSha256(secret, salt, iterations, 32)
        return try {
            "v1:$iterations:${toHex(salt)}:${toHex(digest)}"
        } finally {
            wipe(digest)
        }
    }

    /**
     * Verifies a candidate credential against a stored "v1:..." salted PBKDF2 hash
     * in constant time. Never accepts legacy plaintext comparisons silently unless migrated.
     */
    fun verifyCredential(candidate: CharArray, storedHash: String?): Boolean {
        if (storedHash.isNullOrBlank() || !storedHash.startsWith("v1:")) return false
        val parts = storedHash.split(':')
        if (parts.size != 4) return false
        val iterations = parts[1].toIntOrNull() ?: return false
        if (iterations < MIN_PBKDF2_ITERATIONS) return false
        val salt = fromHex(parts[2]) ?: return false
        val expected = fromHex(parts[3]) ?: return false
        val actual = pbkdf2HmacSha256(candidate, salt, iterations, expected.size)
        return try {
            MessageDigest.isEqual(expected, actual)
        } finally {
            wipe(actual)
            wipe(expected)
        }
    }

    /**
     * Verifies [candidate] against [stored] in constant time.
     * Supports PBKDF2-HMAC-SHA256 hashes ("v1:...") and falls back to constant-time comparison
     * only if a legacy unmigrated plaintext credential is present.
     */
    fun matchesStoredCredential(candidate: String, stored: String?): Boolean {
        if (stored.isNullOrEmpty()) return false
        return if (stored.startsWith("v1:")) {
            val chars = candidate.toCharArray()
            try {
                verifyCredential(chars, stored)
            } finally {
                wipe(chars)
            }
        } else {
            MessageDigest.isEqual(
                candidate.toByteArray(StandardCharsets.UTF_8),
                stored.toByteArray(StandardCharsets.UTF_8)
            )
        }
    }

    fun charArrayToUtf8Bytes(chars: CharArray): ByteArray {
        val charBuffer = java.nio.CharBuffer.wrap(chars)
        val byteBuffer: ByteBuffer = StandardCharsets.UTF_8.encode(charBuffer)
        val bytes = ByteArray(byteBuffer.remaining())
        byteBuffer.get(bytes)
        if (byteBuffer.hasArray()) {
            Arrays.fill(byteBuffer.array(), 0)
        }
        return bytes
    }

    fun wipe(bytes: ByteArray?) {
        if (bytes != null) Arrays.fill(bytes, 0.toByte())
    }

    fun wipe(chars: CharArray?) {
        if (chars != null) Arrays.fill(chars, '\u0000')
    }

    fun toHex(bytes: ByteArray): String {
        val hexChars = "0123456789abcdef"
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(hexChars[v ushr 4])
            sb.append(hexChars[v and 0x0F])
        }
        return sb.toString()
    }

    fun fromHex(hex: String): ByteArray? {
        if (hex.length % 2 != 0) return null
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(hex[i * 2], 16)
            val lo = Character.digit(hex[i * 2 + 1], 16)
            if (hi == -1 || lo == -1) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}
