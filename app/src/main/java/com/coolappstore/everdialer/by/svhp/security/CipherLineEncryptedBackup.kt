package com.coolappstore.everdialer.by.svhp.security

import android.content.ContentValues
import android.content.Context
import android.provider.CallLog
import com.coolappstore.everdialer.by.svhp.controller.util.DefaultDialerManager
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
 * Cipherline Local-First Encrypted Backup Module (Android API 16+ compatible).
 *
 * Encrypts Contacts and Call Logs into a self-contained local `.clbk` file with:
 * - Key Derivation: PBKDF2-HMAC-SHA256 (310,000 iterations, 256-bit CSPRNG salt, API 16+ compatible)
 * - Authenticated Encryption: AES-256-GCM (96-bit CSPRNG IV, 128-bit GCM auth tag)
 * - Header Integrity: Entire 54-byte binary header is authenticated as GCM AAD (prevents tampering/downgrade)
 * - Compression: GZIP before encryption (size-bounded on restore to prevent decompression bombs)
 * - Zero Cloud: Writes exclusively to app-private storage or user-chosen local SAF DocumentFile streams.
 *
 * Binary Container Format (`.clbk` v1):
 * [0..3]   Magic bytes: "CLBK" (0x43 0x4C 0x42 0x4B)
 * [4]      Format Version: 0x01
 * [5]      KDF Algorithm ID: 0x01 (PBKDF2-HMAC-SHA256)
 * [6..9]   PBKDF2 Iterations: 4-byte big-endian unsigned int (>= 100,000; default 310,000)
 * [10..41] Salt: 32 bytes CSPRNG
 * [42..53] IV / Nonce: 12 bytes CSPRNG
 * [54..N]  AES-256-GCM Ciphertext || 16-byte GCM Authentication Tag
 */
object CipherLineEncryptedBackup {

    private val MAGIC = byteArrayOf('C'.code.toByte(), 'L'.code.toByte(), 'B'.code.toByte(), 'K'.code.toByte())
    private const val FORMAT_VERSION: Byte = 1
    private const val KDF_PBKDF2_HMAC_SHA256: Byte = 1
    private const val HEADER_SIZE_BYTES = 4 + 1 + 1 + 4 + CipherLineCrypto.SALT_SIZE_BYTES + CipherLineCrypto.GCM_IV_SIZE_BYTES // 54 bytes
    private const val MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024 // 64 MiB anti-zip-bomb ceiling
    private const val MIN_PASSWORD_LENGTH = 10

    data class BackupCallLogRecord(
        val number: String,
        val cachedName: String,
        val dateMillis: Long,
        val durationSec: Long,
        val type: Int
    )

    data class BackupContactRecord(
        val name: String,
        val phoneNumbers: List<String>,
        val emails: List<String>,
        val addresses: List<String>,
        val isFavorite: Boolean
    )

    data class DecryptedBackupSummary(
        val contactsRestored: Int,
        val callLogsRestored: Int,
        val createdAtUtcMillis: Long
    )

    /**
     * Returns the app-private local directory for encrypted backups (never synced to Google Drive/iCloud).
     */
    fun getPrivateBackupDir(context: Context): File {
        val dir = File(context.filesDir, "cipherline_encrypted_backups")
        if (!dir.exists()) dir.mkdirs()
        return dir
    }

    /**
     * Pure-JVM/API 16+ encryption of a UTF-8 JSON payload into a `.clbk` authenticated container.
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

        val header = ByteBuffer.allocate(HEADER_SIZE_BYTES).apply {
            put(MAGIC)
            put(FORMAT_VERSION)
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
     * Pure-JVM/API 16+ decryption & authentication of a `.clbk` stream back to UTF-8 JSON.
     * Throws AEADBadTagException if passphrase is wrong or header/ciphertext was modified.
     */
    @Throws(GeneralSecurityException::class, IOException::class)
    fun decryptStreamToJson(
        inputStream: InputStream,
        password: CharArray
    ): String {
        val raw = inputStream.readBytes()
        if (raw.size < HEADER_SIZE_BYTES + 16) {
            throw IOException("Backup file is truncated or corrupt.")
        }

        val header = raw.copyOfRange(0, HEADER_SIZE_BYTES)
        val ciphertextWithTag = raw.copyOfRange(HEADER_SIZE_BYTES, raw.size)

        val dis = DataInputStream(ByteArrayInputStream(header))
        val magic = ByteArray(4).also { dis.readFully(it) }
        if (!magic.contentEquals(MAGIC)) {
            throw IOException("Invalid Cipherline backup header (magic mismatch).")
        }
        val version = dis.readByte()
        if (version != FORMAT_VERSION) {
            throw IOException("Unsupported Cipherline backup version: $version")
        }
        val kdfId = dis.readByte()
        if (kdfId != KDF_PBKDF2_HMAC_SHA256) {
            throw IOException("Unsupported KDF algorithm ID: $kdfId")
        }
        val iterations = dis.readInt()
        if (iterations < CipherLineCrypto.MIN_PBKDF2_ITERATIONS || iterations > 5_000_000) {
            throw IOException("Rejected unsafe KDF iteration count: $iterations")
        }
        val salt = ByteArray(CipherLineCrypto.SALT_SIZE_BYTES).also { dis.readFully(it) }
        val iv = ByteArray(CipherLineCrypto.GCM_IV_SIZE_BYTES).also { dis.readFully(it) }

        val keyBytes = CipherLineCrypto.pbkdf2HmacSha256(password, salt, iterations)
        var decompressed: ByteArray? = null
        return try {
            val compressed = CipherLineCrypto.decryptAesGcm(
                keyBytes = keyBytes,
                iv = iv,
                ciphertextWithTag = ciphertextWithTag,
                aad = header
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
     * Exports local device Contacts and Call Logs into a strongly encrypted `.clbk` stream.
     * Caller should zeroize [password] after invocation (this method wipes its own copy).
     */
    @Throws(GeneralSecurityException::class, IOException::class)
    fun exportLocalBackup(
        context: Context,
        outputStream: OutputStream,
        password: CharArray,
        includeContacts: Boolean = true,
        includeCallLogs: Boolean = true,
        contactsRepository: IContactsRepository = ContactsRepository(context.contentResolver, context)
    ): Int {
        val passCopy = password.copyOf()
        try {
            val root = JSONObject().apply {
                put("app", "Cipherline")
                put("schemaVersion", 1)
                put("createdAtUtcMillis", System.currentTimeMillis())
            }

            var exportedCount = 0

            if (includeContacts) {
                val contactsArr = JSONArray()
                val contacts = contactsRepository.getContacts()
                for (c in contacts) {
                    val obj = JSONObject().apply {
                        put("name", c.name)
                        put("isFavorite", c.isFavorite)
                        put("phoneNumbers", JSONArray(c.phoneNumbers))
                        put("emails", JSONArray(c.emails))
                        put("addresses", JSONArray(c.addresses))
                    }
                    contactsArr.put(obj)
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
                        val obj = JSONObject().apply {
                            put("number", number)
                            put("cachedName", if (nameIdx >= 0) cursor.getString(nameIdx) ?: "" else "")
                            put("dateMillis", if (dateIdx >= 0) cursor.getLong(dateIdx) else 0L)
                            put("durationSec", if (durIdx >= 0) cursor.getLong(durIdx) else 0L)
                            put("type", if (typeIdx >= 0) cursor.getInt(typeIdx) else CallLog.Calls.INCOMING_TYPE)
                        }
                        logsArr.put(obj)
                        exportedCount++
                    }
                }
                root.put("callLogs", logsArr)
            }

            encryptJsonToStream(root.toString(), passCopy, outputStream)
            return exportedCount
        } finally {
            CipherLineCrypto.wipe(passCopy)
        }
    }

    /**
     * Decrypts and restores Contacts and Call Logs from a `.clbk` encrypted local backup.
     * Deduplicates against existing contacts and call logs before inserting.
     */
    @Throws(GeneralSecurityException::class, IOException::class)
    fun importLocalBackup(
        context: Context,
        inputStream: InputStream,
        password: CharArray,
        restoreContacts: Boolean = true,
        restoreCallLogs: Boolean = true,
        contactsRepository: IContactsRepository = ContactsRepository(context.contentResolver, context)
    ): DecryptedBackupSummary {
        val passCopy = password.copyOf()
        try {
            val jsonString = decryptStreamToJson(inputStream, passCopy)
            val root = JSONObject(jsonString)
            val createdAt = root.optLong("createdAtUtcMillis", 0L)

            var contactsRestored = 0
            var callLogsRestored = 0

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

            return DecryptedBackupSummary(
                contactsRestored = contactsRestored,
                callLogsRestored = callLogsRestored,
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
