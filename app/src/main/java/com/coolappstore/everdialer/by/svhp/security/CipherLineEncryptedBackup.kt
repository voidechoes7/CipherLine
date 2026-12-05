package com.coolappstore.everdialer.by.svhp.security

import android.content.ContentValues
import android.content.Context
import android.provider.CallLog
import android.util.Base64
import com.coolappstore.everdialer.by.svhp.controller.util.BackupManager
import com.coolappstore.everdialer.by.svhp.controller.util.DefaultDialerManager
import com.coolappstore.everdialer.by.svhp.controller.util.NoteManager
import com.coolappstore.everdialer.by.svhp.controller.util.PreferenceManager
import com.coolappstore.everdialer.by.svhp.controller.util.numbersLikelyMatch
import com.coolappstore.everdialer.by.svhp.modal.data.Contact
import com.coolappstore.everdialer.by.svhp.modal.`interface`.IContactsRepository
import com.coolappstore.everdialer.by.svhp.modal.repository.ContactsRepository
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

/**
 * Cipherline Local-First Post-Quantum Encrypted Backup Module (NSA CNSA 2.0 / NIST FIPS 203).
 *
 * Encrypts Contacts, Call Logs, Calling Cards (preferences + background media), and Notes
 * into a self-contained local `.clbk` file with ZERO cloud dependencies.
 *
 * Supported Container Versions:
 * - v1 (legacy compat): PBKDF2-HMAC-SHA256 (310k) + AES-256-GCM + 54B AAD header
 * - v2 (default CNSA 2.0 passphrase mode):
 *     Argon2id (64 MiB, 3 passes, 2 lanes) -> HKDF-SHA512 -> AES-256-GCM (128-bit auth tag)
 *     59-byte authenticated binary header:
 *     [0..3]   Magic "CLBK"
 *     [4]      Version 0x02
 *     [5]      KDF ID 0x02 (Argon2id + HKDF-SHA512)
 *     [6..9]   Argon2id Memory KiB (4B BE)
 *     [10..13] Argon2id Iterations (4B BE)
 *     [14]     Argon2id Parallelism (1B)
 *     [15..46] Salt (32B CSPRNG)
 *     [47..58] IV (12B CSPRNG)
 *     [59..N]  AES-256-GCM Ciphertext || 16B Auth Tag
 * - v3 (Hybrid Post-Quantum Public-Key + Passphrase mode — NIST FIPS 203):
 *     ML-KEM-1024 Encapsulation (1568B ct -> 32B PQ shared secret) + Argon2id(passphrase)
 *     combined via HKDF-SHA512 -> AES-256-GCM with full header + ML-KEM ciphertext as AAD.
 */
object CipherLineEncryptedBackup {

    private val MAGIC = byteArrayOf('C'.code.toByte(), 'L'.code.toByte(), 'B'.code.toByte(), 'K'.code.toByte())
    private const val FORMAT_VERSION_V1: Byte = 1
    private const val FORMAT_VERSION_V2: Byte = 2
    private const val FORMAT_VERSION_V3_HYBRID_MLKEM1024: Byte = 3

    private const val KDF_PBKDF2_HMAC_SHA256: Byte = 1
    private const val KDF_ARGON2ID_HKDF_SHA512: Byte = 2
    private const val KDF_HYBRID_MLKEM1024_ARGON2ID_HKDF_SHA512: Byte = 3

    private const val V1_HEADER_SIZE_BYTES = 4 + 1 + 1 + 4 + CipherLineCrypto.SALT_SIZE_BYTES + CipherLineCrypto.GCM_IV_SIZE_BYTES // 54B
    private const val V2_HEADER_SIZE_BYTES = 4 + 1 + 1 + 4 + 4 + 1 + CipherLineCrypto.SALT_SIZE_BYTES + CipherLineCrypto.GCM_IV_SIZE_BYTES // 59B
    private const val MAX_DECOMPRESSED_BYTES = 128 * 1024 * 1024 // 128 MiB anti-zip-bomb ceiling (covers calling card images)
    private const val MIN_PASSWORD_LENGTH = 10
    private const val HKDF_INFO_V2 = "Cipherline-CLBK-v2-CNSA2.0-AES256GCM"
    private const val HKDF_INFO_V3 = "Cipherline-CLBK-v3-MLKEM1024-Argon2id-CNSA2.0-AES256GCM"

    data class DecryptedBackupSummary(
        val contactsRestored: Int,
        val callLogsRestored: Int,
        val callingCardsRestored: Int = 0,
        val notesRestored: Int = 0,
        val createdAtUtcMillis: Long
    )

    fun getPrivateBackupDir(context: Context): File {
        val dir = File(context.filesDir, "cipherline_encrypted_backups")
        if (!dir.exists()) dir.mkdirs()
        return dir
    }

    /**
     * Encrypts UTF-8 JSON into a `.clbk` v2 CNSA 2.0 Post-Quantum-resistant container
     * (Argon2id memory-hard KDF + HKDF-SHA512 + AES-256-GCM).
     */
    @Throws(GeneralSecurityException::class, IOException::class)
    fun encryptJsonToStreamV2(
        payloadJson: String,
        password: CharArray,
        outputStream: OutputStream,
        memoryKiB: Int = CipherLinePostQuantum.ARGON2_DEFAULT_MEMORY_KIB,
        iterations: Int = CipherLinePostQuantum.ARGON2_DEFAULT_ITERATIONS,
        parallelism: Int = CipherLinePostQuantum.ARGON2_DEFAULT_PARALLELISM
    ) {
        require(password.size >= MIN_PASSWORD_LENGTH) {
            "Backup passphrase must be at least $MIN_PASSWORD_LENGTH characters."
        }

        val salt = CipherLineCrypto.randomBytes(CipherLineCrypto.SALT_SIZE_BYTES)
        val iv = CipherLineCrypto.randomBytes(CipherLineCrypto.GCM_IV_SIZE_BYTES)

        val header = ByteBuffer.allocate(V2_HEADER_SIZE_BYTES).apply {
            put(MAGIC)
            put(FORMAT_VERSION_V2)
            put(KDF_ARGON2ID_HKDF_SHA512)
            putInt(memoryKiB)
            putInt(iterations)
            put(parallelism.toByte())
            put(salt)
            put(iv)
        }.array()

        val compressedPlaintext = gzipCompress(payloadJson.toByteArray(StandardCharsets.UTF_8))
        val argonKey = CipherLinePostQuantum.deriveKeyArgon2id(password, salt, memoryKiB, iterations, parallelism)
        val finalKey = CipherLinePostQuantum.hkdfSha512(argonKey, salt, HKDF_INFO_V2, CipherLineCrypto.AES_KEY_SIZE_BYTES)
        try {
            val ciphertextWithTag = CipherLineCrypto.encryptAesGcm(
                keyBytes = finalKey,
                iv = iv,
                plaintext = compressedPlaintext,
                aad = header
            )
            DataOutputStream(outputStream).use { dos ->
                dos.write(header)
                dos.write(ciphertextWithTag)
                dos.flush()
            }
        } finally {
            CipherLineCrypto.wipe(argonKey)
            CipherLineCrypto.wipe(finalKey)
            CipherLineCrypto.wipe(compressedPlaintext)
        }
    }

    /**
     * Encrypts UTF-8 JSON into a `.clbk` v3 Hybrid Post-Quantum container combining:
     * - NIST FIPS 203 ML-KEM-1024 encapsulation against [recipientMlKem1024PublicKey]
     * - RFC 9106 Argon2id passphrase derivation
     * - RFC 5869 HKDF-SHA512 key combiner -> AES-256-GCM (AAD covers entire header + KEM ciphertext)
     */
    @Throws(GeneralSecurityException::class, IOException::class)
    fun encryptJsonHybridMlKem1024ToStream(
        payloadJson: String,
        password: CharArray,
        recipientMlKem1024PublicKey: ByteArray,
        outputStream: OutputStream,
        memoryKiB: Int = CipherLinePostQuantum.ARGON2_DEFAULT_MEMORY_KIB,
        iterations: Int = CipherLinePostQuantum.ARGON2_DEFAULT_ITERATIONS,
        parallelism: Int = CipherLinePostQuantum.ARGON2_DEFAULT_PARALLELISM
    ) {
        require(password.size >= MIN_PASSWORD_LENGTH) {
            "Backup passphrase must be at least $MIN_PASSWORD_LENGTH characters."
        }

        val salt = CipherLineCrypto.randomBytes(CipherLineCrypto.SALT_SIZE_BYTES)
        val iv = CipherLineCrypto.randomBytes(CipherLineCrypto.GCM_IV_SIZE_BYTES)
        val kem = CipherLinePostQuantum.encapsulateMlKem1024(recipientMlKem1024PublicKey)

        val headerSize = V2_HEADER_SIZE_BYTES + 4 + kem.ciphertext.size
        val header = ByteBuffer.allocate(headerSize).apply {
            put(MAGIC)
            put(FORMAT_VERSION_V3_HYBRID_MLKEM1024)
            put(KDF_HYBRID_MLKEM1024_ARGON2ID_HKDF_SHA512)
            putInt(memoryKiB)
            putInt(iterations)
            put(parallelism.toByte())
            put(salt)
            put(iv)
            putInt(kem.ciphertext.size)
            put(kem.ciphertext)
        }.array()

        val compressedPlaintext = gzipCompress(payloadJson.toByteArray(StandardCharsets.UTF_8))
        val argonKey = CipherLinePostQuantum.deriveKeyArgon2id(password, salt, memoryKiB, iterations, parallelism)
        val combinedIkm = ByteArray(kem.sharedSecret.size + argonKey.size).apply {
            System.arraycopy(kem.sharedSecret, 0, this, 0, kem.sharedSecret.size)
            System.arraycopy(argonKey, 0, this, kem.sharedSecret.size, argonKey.size)
        }
        val finalKey = CipherLinePostQuantum.hkdfSha512(combinedIkm, salt, HKDF_INFO_V3, CipherLineCrypto.AES_KEY_SIZE_BYTES)
        try {
            val ciphertextWithTag = CipherLineCrypto.encryptAesGcm(
                keyBytes = finalKey,
                iv = iv,
                plaintext = compressedPlaintext,
                aad = header
            )
            DataOutputStream(outputStream).use { dos ->
                dos.write(header)
                dos.write(ciphertextWithTag)
                dos.flush()
            }
        } finally {
            CipherLineCrypto.wipe(kem.sharedSecret)
            CipherLineCrypto.wipe(argonKey)
            CipherLineCrypto.wipe(combinedIkm)
            CipherLineCrypto.wipe(finalKey)
            CipherLineCrypto.wipe(compressedPlaintext)
        }
    }

    /**
     * Legacy v1 encoder retained for compatibility testing.
     */
    @Throws(GeneralSecurityException::class, IOException::class)
    fun encryptJsonToStream(
        payloadJson: String,
        password: CharArray,
        outputStream: OutputStream,
        iterations: Int = CipherLineCrypto.DEFAULT_PBKDF2_ITERATIONS
    ) {
        require(password.size >= MIN_PASSWORD_LENGTH) {
            "Backup passphrase must be at least $MIN_PASSWORD_LENGTH characters."
        }
        require(iterations >= CipherLineCrypto.MIN_PBKDF2_ITERATIONS) {
            "KDF iterations must be at least ${CipherLineCrypto.MIN_PBKDF2_ITERATIONS}."
        }

        val salt = CipherLineCrypto.randomBytes(CipherLineCrypto.SALT_SIZE_BYTES)
        val iv = CipherLineCrypto.randomBytes(CipherLineCrypto.GCM_IV_SIZE_BYTES)

        val header = ByteBuffer.allocate(V1_HEADER_SIZE_BYTES).apply {
            put(MAGIC)
            put(FORMAT_VERSION_V1)
            put(KDF_PBKDF2_HMAC_SHA256)
            putInt(iterations)
            put(salt)
            put(iv)
        }.array()

        val compressedPlaintext = gzipCompress(payloadJson.toByteArray(StandardCharsets.UTF_8))
        val keyBytes = CipherLineCrypto.pbkdf2HmacSha256(password, salt, iterations)
        try {
            val ciphertextWithTag = CipherLineCrypto.encryptAesGcm(
                keyBytes = keyBytes,
                iv = iv,
                plaintext = compressedPlaintext,
                aad = header
            )
            DataOutputStream(outputStream).use { dos ->
                dos.write(header)
                dos.write(ciphertextWithTag)
                dos.flush()
            }
        } finally {
            CipherLineCrypto.wipe(keyBytes)
            CipherLineCrypto.wipe(compressedPlaintext)
        }
    }

    /**
     * Decrypts & authenticates `.clbk` v1, v2 (Argon2id + HKDF-SHA512 + AES-256-GCM),
     * or v3 (Hybrid ML-KEM-1024 + Argon2id + HKDF-SHA512 + AES-256-GCM) containers.
     */
    @Throws(GeneralSecurityException::class, IOException::class)
    fun decryptStreamToJson(
        inputStream: InputStream,
        password: CharArray,
        mlKem1024PrivateKey: ByteArray? = null
    ): String {
        val raw = inputStream.readBytes()
        if (raw.size < V1_HEADER_SIZE_BYTES + 16) {
            throw IOException("Backup file is truncated or corrupt.")
        }

        val magic = raw.copyOfRange(0, 4)
        if (!magic.contentEquals(MAGIC)) {
            throw IOException("Invalid Cipherline backup header (magic mismatch).")
        }

        return when (val version = raw[4]) {
            FORMAT_VERSION_V1 -> decryptV1(raw, password)
            FORMAT_VERSION_V2 -> decryptV2(raw, password)
            FORMAT_VERSION_V3_HYBRID_MLKEM1024 -> {
                val priv = mlKem1024PrivateKey
                    ?: throw IOException("This v3 hybrid post-quantum backup requires your ML-KEM-1024 private key.")
                decryptV3Hybrid(raw, password, priv)
            }
            else -> throw IOException("Unsupported Cipherline backup version: $version")
        }
    }

    private fun decryptV1(raw: ByteArray, password: CharArray): String {
        val header = raw.copyOfRange(0, V1_HEADER_SIZE_BYTES)
        val ciphertextWithTag = raw.copyOfRange(V1_HEADER_SIZE_BYTES, raw.size)
        val dis = DataInputStream(ByteArrayInputStream(header))
        dis.skipBytes(5)
        val kdfId = dis.readByte()
        if (kdfId != KDF_PBKDF2_HMAC_SHA256) throw IOException("Unsupported v1 KDF ID: $kdfId")
        val iterations = dis.readInt()
        if (iterations < CipherLineCrypto.MIN_PBKDF2_ITERATIONS || iterations > 5_000_000) {
            throw IOException("Rejected unsafe KDF iteration count: $iterations")
        }
        val salt = ByteArray(CipherLineCrypto.SALT_SIZE_BYTES).also { dis.readFully(it) }
        val iv = ByteArray(CipherLineCrypto.GCM_IV_SIZE_BYTES).also { dis.readFully(it) }

        val keyBytes = CipherLineCrypto.pbkdf2HmacSha256(password, salt, iterations)
        return decryptAndDecompress(keyBytes, iv, ciphertextWithTag, header)
    }

    private fun decryptV2(raw: ByteArray, password: CharArray): String {
        if (raw.size < V2_HEADER_SIZE_BYTES + 16) throw IOException("Backup v2 file is truncated.")
        val header = raw.copyOfRange(0, V2_HEADER_SIZE_BYTES)
        val ciphertextWithTag = raw.copyOfRange(V2_HEADER_SIZE_BYTES, raw.size)
        val dis = DataInputStream(ByteArrayInputStream(header))
        dis.skipBytes(5)
        val kdfId = dis.readByte()
        if (kdfId != KDF_ARGON2ID_HKDF_SHA512) throw IOException("Unsupported v2 KDF ID: $kdfId")
        val memoryKiB = dis.readInt()
        val iterations = dis.readInt()
        val parallelism = dis.readByte().toInt() and 0xFF
        val salt = ByteArray(CipherLineCrypto.SALT_SIZE_BYTES).also { dis.readFully(it) }
        val iv = ByteArray(CipherLineCrypto.GCM_IV_SIZE_BYTES).also { dis.readFully(it) }

        val argonKey = CipherLinePostQuantum.deriveKeyArgon2id(password, salt, memoryKiB, iterations, parallelism)
        val finalKey = CipherLinePostQuantum.hkdfSha512(argonKey, salt, HKDF_INFO_V2, CipherLineCrypto.AES_KEY_SIZE_BYTES)
        CipherLineCrypto.wipe(argonKey)
        return decryptAndDecompress(finalKey, iv, ciphertextWithTag, header)
    }

    private fun decryptV3Hybrid(raw: ByteArray, password: CharArray, mlKem1024PrivateKey: ByteArray): String {
        if (raw.size < V2_HEADER_SIZE_BYTES + 4 + 16) throw IOException("Backup v3 file is truncated.")
        val dis = DataInputStream(ByteArrayInputStream(raw))
        dis.skipBytes(5)
        val kdfId = dis.readByte()
        if (kdfId != KDF_HYBRID_MLKEM1024_ARGON2ID_HKDF_SHA512) throw IOException("Unsupported v3 KDF ID: $kdfId")
        val memoryKiB = dis.readInt()
        val iterations = dis.readInt()
        val parallelism = dis.readByte().toInt() and 0xFF
        val salt = ByteArray(CipherLineCrypto.SALT_SIZE_BYTES).also { dis.readFully(it) }
        val iv = ByteArray(CipherLineCrypto.GCM_IV_SIZE_BYTES).also { dis.readFully(it) }
        val kemCtLen = dis.readInt()
        if (kemCtLen <= 0 || kemCtLen > 4096 || raw.size < V2_HEADER_SIZE_BYTES + 4 + kemCtLen + 16) {
            throw IOException("Invalid ML-KEM-1024 ciphertext length: $kemCtLen")
        }
        val kemCt = ByteArray(kemCtLen).also { dis.readFully(it) }

        val headerLen = V2_HEADER_SIZE_BYTES + 4 + kemCtLen
        val header = raw.copyOfRange(0, headerLen)
        val ciphertextWithTag = raw.copyOfRange(headerLen, raw.size)

        val pqSharedSecret = CipherLinePostQuantum.decapsulateMlKem1024(mlKem1024PrivateKey, kemCt)
        val argonKey = CipherLinePostQuantum.deriveKeyArgon2id(password, salt, memoryKiB, iterations, parallelism)
        val combinedIkm = ByteArray(pqSharedSecret.size + argonKey.size).apply {
            System.arraycopy(pqSharedSecret, 0, this, 0, pqSharedSecret.size)
            System.arraycopy(argonKey, 0, this, pqSharedSecret.size, argonKey.size)
        }
        val finalKey = CipherLinePostQuantum.hkdfSha512(combinedIkm, salt, HKDF_INFO_V3, CipherLineCrypto.AES_KEY_SIZE_BYTES)
        CipherLineCrypto.wipe(pqSharedSecret)
        CipherLineCrypto.wipe(argonKey)
        CipherLineCrypto.wipe(combinedIkm)

        return decryptAndDecompress(finalKey, iv, ciphertextWithTag, header)
    }

    private fun decryptAndDecompress(
        keyBytes: ByteArray,
        iv: ByteArray,
        ciphertextWithTag: ByteArray,
        aadHeader: ByteArray
    ): String {
        var decompressed: ByteArray? = null
        return try {
            val compressed = CipherLineCrypto.decryptAesGcm(
                keyBytes = keyBytes,
                iv = iv,
                ciphertextWithTag = ciphertextWithTag,
                aad = aadHeader
            )
            try {
                decompressed = gzipDecompressBounded(compressed, MAX_DECOMPRESSED_BYTES)
                String(decompressed, StandardCharsets.UTF_8)
            } finally {
                CipherLineCrypto.wipe(compressed)
            }
        } finally {
            CipherLineCrypto.wipe(keyBytes)
            CipherLineCrypto.wipe(decompressed)
        }
    }

    /**
     * Exports Contacts, Call Logs, Calling Cards (prefs + background images), and Notes
     * into a `.clbk` v2 Post-Quantum-resistant (Argon2id + HKDF-SHA512 + AES-256-GCM) local file.
     */
    @Throws(GeneralSecurityException::class, IOException::class)
    fun exportLocalBackup(
        context: Context,
        outputStream: OutputStream,
        password: CharArray,
        includeContacts: Boolean = true,
        includeCallLogs: Boolean = true,
        includeCallingCards: Boolean = true,
        includeNotes: Boolean = true,
        contactsRepository: IContactsRepository = ContactsRepository(context.contentResolver, context)
    ): Int {
        val passCopy = password.copyOf()
        try {
            val root = JSONObject().apply {
                put("app", "Cipherline")
                put("schemaVersion", 2)
                put("cryptoSuite", "CNSA2.0-Argon2id-HKDF-SHA512-AES256GCM")
                put("createdAtUtcMillis", System.currentTimeMillis())
            }

            var exportedCount = 0

            if (includeContacts) {
                val contactsArr = JSONArray()
                val contacts = contactsRepository.getContacts()
                for (c in contacts) {
                    contactsArr.put(
                        JSONObject().apply {
                            put("name", c.name)
                            put("isFavorite", c.isFavorite)
                            put("phoneNumbers", JSONArray(c.phoneNumbers))
                            put("emails", JSONArray(c.emails))
                            put("addresses", JSONArray(c.addresses))
                        }
                    )
                    exportedCount++
                }
                root.put("contacts", contactsArr)
            }

            if (includeCallLogs && DefaultDialerManager.isCallLogAccessAllowed(context)) {
                val logsArr = JSONArray()
                context.contentResolver.query(
                    CallLog.Calls.CONTENT_URI,
                    arrayOf(
                        CallLog.Calls.NUMBER,
                        CallLog.Calls.CACHED_NAME,
                        CallLog.Calls.DATE,
                        CallLog.Calls.DURATION,
                        CallLog.Calls.TYPE
                    ),
                    null,
                    null,
                    "${CallLog.Calls.DATE} DESC"
                )?.use { cursor ->
                    val numIdx = cursor.getColumnIndex(CallLog.Calls.NUMBER)
                    val nameIdx = cursor.getColumnIndex(CallLog.Calls.CACHED_NAME)
                    val dateIdx = cursor.getColumnIndex(CallLog.Calls.DATE)
                    val durIdx = cursor.getColumnIndex(CallLog.Calls.DURATION)
                    val typeIdx = cursor.getColumnIndex(CallLog.Calls.TYPE)

                    while (cursor.moveToNext()) {
                        val number = if (numIdx >= 0) cursor.getString(numIdx) ?: "" else ""
                        if (number.isBlank()) continue
                        logsArr.put(
                            JSONObject().apply {
                                put("number", number)
                                put("cachedName", if (nameIdx >= 0) cursor.getString(nameIdx) ?: "" else "")
                                put("dateMillis", if (dateIdx >= 0) cursor.getLong(dateIdx) else 0L)
                                put("durationSec", if (durIdx >= 0) cursor.getLong(durIdx) else 0L)
                                put("type", if (typeIdx >= 0) cursor.getInt(typeIdx) else CallLog.Calls.INCOMING_TYPE)
                            }
                        )
                        exportedCount++
                    }
                }
                root.put("callLogs", logsArr)
            }

            if (includeCallingCards) {
                val rivoPrefs = context.getSharedPreferences(BackupManager.PREFS_RIVO, Context.MODE_PRIVATE)
                val ccPrefsJson = JSONObject()
                rivoPrefs.all.forEach { (key, value) ->
                    if (value != null && BackupManager.isCallingCardKey(key)) {
                        val entry = JSONObject()
                        when (value) {
                            is Boolean -> { entry.put("type", "boolean"); entry.put("value", value) }
                            is Int -> { entry.put("type", "int"); entry.put("value", value) }
                            is Long -> { entry.put("type", "long"); entry.put("value", value) }
                            is Float -> { entry.put("type", "float"); entry.put("value", value.toDouble()) }
                            is String -> { entry.put("type", "string"); entry.put("value", value) }
                        }
                        if (entry.has("type")) {
                            ccPrefsJson.put(key, entry)
                            exportedCount++
                        }
                    }
                }
                val bgMediaArr = JSONArray()
                val bgDir = BackupManager.getBackgroundsDir(context)
                bgDir.listFiles()?.forEach { f ->
                    if (f.isFile && f.length() in 1L..(10L * 1024 * 1024)) {
                        bgMediaArr.put(
                            JSONObject().apply {
                                put("name", f.name)
                                put("dataBase64", Base64.encodeToString(f.readBytes(), Base64.NO_WRAP))
                            }
                        )
                        exportedCount++
                    }
                }
                root.put(
                    "callingCards",
                    JSONObject().apply {
                        put("prefs", ccPrefsJson)
                        put("backgrounds", bgMediaArr)
                    }
                )
            }

            if (includeNotes) {
                val notesArr = JSONArray()
                NoteManager.getNotesDir(context).listFiles()?.filter { it.isFile && it.extension == "txt" }?.forEach { nf ->
                    notesArr.put(
                        JSONObject().apply {
                            put("name", nf.name)
                            put("content", nf.readText(Charsets.UTF_8))
                        }
                    )
                    exportedCount++
                }
                root.put("notes", notesArr)
            }

            encryptJsonToStreamV2(root.toString(), passCopy, outputStream)
            return exportedCount
        } finally {
            CipherLineCrypto.wipe(passCopy)
        }
    }

    /**
     * Decrypts and restores Contacts, Call Logs, Calling Cards, and Notes from a `.clbk` (v1/v2/v3) backup.
     */
    @Throws(GeneralSecurityException::class, IOException::class)
    fun importLocalBackup(
        context: Context,
        inputStream: InputStream,
        password: CharArray,
        restoreContacts: Boolean = true,
        restoreCallLogs: Boolean = true,
        restoreCallingCards: Boolean = true,
        restoreNotes: Boolean = true,
        mlKem1024PrivateKey: ByteArray? = null,
        contactsRepository: IContactsRepository = ContactsRepository(context.contentResolver, context)
    ): DecryptedBackupSummary {
        val passCopy = password.copyOf()
        try {
            val jsonString = decryptStreamToJson(inputStream, passCopy, mlKem1024PrivateKey)
            val root = JSONObject(jsonString)
            val createdAt = root.optLong("createdAtUtcMillis", 0L)

            var contactsRestored = 0
            var callLogsRestored = 0
            var callingCardsRestored = 0
            var notesRestored = 0

            if (restoreContacts && root.has("contacts")) {
                val contactsArr = root.getJSONArray("contacts")
                val existingContacts = contactsRepository.getContacts()
                for (i in 0 until contactsArr.length()) {
                    val obj = contactsArr.getJSONObject(i)
                    val name = obj.optString("name", "")
                    val isFav = obj.optBoolean("isFavorite", false)
                    val phones = jsonArrayToList(obj.optJSONArray("phoneNumbers"))
                    val emails = jsonArrayToList(obj.optJSONArray("emails"))
                    val addresses = jsonArrayToList(obj.optJSONArray("addresses"))

                    val alreadyExists = existingContacts.any { ec ->
                        ec.name.equals(name, ignoreCase = true) &&
                            (phones.isEmpty() || ec.phoneNumbers.any { ep -> phones.any { numbersLikelyMatch(ep, it) } })
                    }
                    if (!alreadyExists && (name.isNotBlank() || phones.isNotEmpty())) {
                        contactsRepository.saveContact(
                            Contact(
                                id = "",
                                name = name.ifBlank { phones.firstOrNull() ?: "Unknown" },
                                phoneNumbers = phones,
                                emails = emails,
                                addresses = addresses,
                                isFavorite = isFav
                            )
                        )
                        contactsRestored++
                    }
                }
            }

            if (restoreCallLogs && root.has("callLogs") && DefaultDialerManager.isCallLogAccessAllowed(context)) {
                val existingKeys = HashSet<String>()
                context.contentResolver.query(
                    CallLog.Calls.CONTENT_URI,
                    arrayOf(CallLog.Calls.NUMBER, CallLog.Calls.DATE, CallLog.Calls.TYPE),
                    null,
                    null,
                    null
                )?.use { c ->
                    while (c.moveToNext()) {
                        existingKeys.add("${c.getString(0)}|${c.getLong(1)}|${c.getInt(2)}")
                    }
                }

                val logsArr = root.getJSONArray("callLogs")
                for (i in 0 until logsArr.length()) {
                    val obj = logsArr.getJSONObject(i)
                    val number = obj.optString("number", "")
                    val dateMillis = obj.optLong("dateMillis", 0L)
                    val type = obj.optInt("type", CallLog.Calls.INCOMING_TYPE)
                    if (number.isBlank() || dateMillis <= 0L) continue

                    val key = "$number|$dateMillis|$type"
                    if (existingKeys.add(key)) {
                        val values = ContentValues().apply {
                            put(CallLog.Calls.NUMBER, number)
                            put(CallLog.Calls.CACHED_NAME, obj.optString("cachedName", ""))
                            put(CallLog.Calls.DATE, dateMillis)
                            put(CallLog.Calls.DURATION, obj.optLong("durationSec", 0L))
                            put(CallLog.Calls.TYPE, type)
                            put(CallLog.Calls.NEW, 0)
                        }
                        context.contentResolver.insert(CallLog.Calls.CONTENT_URI, values)
                        callLogsRestored++
                    }
                }
            }

            if (restoreCallingCards && root.has("callingCards")) {
                val ccObj = root.getJSONObject("callingCards")
                val bgDir = BackupManager.getBackgroundsDir(context)
                val bgArr = ccObj.optJSONArray("backgrounds")
                if (bgArr != null) {
                    for (i in 0 until bgArr.length()) {
                        val item = bgArr.getJSONObject(i)
                        val name = item.optString("name", "")
                        val dataB64 = item.optString("dataBase64", "")
                        if (name.isNotBlank() && dataB64.isNotBlank()) {
                            val target = SecurityHardening.validateZipEntryTarget(bgDir, name)
                            target.writeBytes(Base64.decode(dataB64, Base64.NO_WRAP))
                            callingCardsRestored++
                        }
                    }
                }
                val ccPrefs = ccObj.optJSONObject("prefs")
                if (ccPrefs != null) {
                    val editor = context.getSharedPreferences(BackupManager.PREFS_RIVO, Context.MODE_PRIVATE).edit()
                    val keys = ccPrefs.keys()
                    while (keys.hasNext()) {
                        val k = keys.next()
                        if (!BackupManager.isCallingCardKey(k)) continue
                        val entry = ccPrefs.getJSONObject(k)
                        when (entry.optString("type")) {
                            "boolean" -> editor.putBoolean(k, entry.getBoolean("value"))
                            "int" -> editor.putInt(k, entry.getInt("value"))
                            "long" -> editor.putLong(k, entry.getLong("value"))
                            "float" -> editor.putFloat(k, entry.getDouble("value").toFloat())
                            "string" -> {
                                var v = entry.getString("value")
                                if ((k.endsWith("_bg_path") || k.endsWith("_pfp_path") ||
                                        k == PreferenceManager.KEY_INCOMING_CUSTOM_PFP_PATH ||
                                        k == PreferenceManager.KEY_ONGOING_CUSTOM_PFP_PATH) && v.isNotBlank()
                                ) {
                                    val migrated = File(bgDir, File(v).name)
                                    if (migrated.exists()) v = migrated.absolutePath
                                }
                                editor.putString(k, v)
                            }
                        }
                        callingCardsRestored++
                    }
                    editor.apply()
                }
            }

            if (restoreNotes && root.has("notes")) {
                val notesDir = NoteManager.getNotesDir(context)
                val notesArr = root.getJSONArray("notes")
                for (i in 0 until notesArr.length()) {
                    val item = notesArr.getJSONObject(i)
                    val name = item.optString("name", "")
                    val content = item.optString("content", "")
                    if (name.isNotBlank() && name.endsWith(".txt")) {
                        val target = SecurityHardening.validateZipEntryTarget(notesDir, name)
                        target.writeText(content, Charsets.UTF_8)
                        notesRestored++
                    }
                }
            }

            return DecryptedBackupSummary(
                contactsRestored = contactsRestored,
                callLogsRestored = callLogsRestored,
                callingCardsRestored = callingCardsRestored,
                notesRestored = notesRestored,
                createdAtUtcMillis = createdAt
            )
        } finally {
            CipherLineCrypto.wipe(passCopy)
        }
    }

    private fun jsonArrayToList(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        val list = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            val v = arr.optString(i, "")
            if (v.isNotBlank()) list.add(v)
        }
        return list
    }

    private fun gzipCompress(data: ByteArray): ByteArray {
        val baos = ByteArrayOutputStream()
        GZIPOutputStream(baos).use { it.write(data) }
        return baos.toByteArray()
    }

    @Throws(IOException::class)
    private fun gzipDecompressBounded(compressed: ByteArray, maxBytes: Int): ByteArray {
        val baos = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        GZIPInputStream(ByteArrayInputStream(compressed)).use { gis ->
            while (true) {
                val read = gis.read(buffer)
                if (read == -1) break
                total += read
                if (total > maxBytes) {
                    throw IOException("Decompressed backup exceeds safety limit ($maxBytes bytes).")
                }
                baos.write(buffer, 0, read)
            }
        }
        return baos.toByteArray()
    }
}
