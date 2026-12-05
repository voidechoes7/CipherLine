package com.coolappstore.everdialer.by.svhp.security

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Cipherline Post-Quantum Cryptography Engine (NSA CNSA 2.0 / NIST FIPS 203 & FIPS 204).
 *
 * Implements standardized NIST Category-5 Post-Quantum algorithms via BouncyCastle:
 * - ML-KEM-1024 (NIST FIPS 203): Quantum-resistant Key Encapsulation Mechanism (1568B pk, 1568B ct, 32B ss)
 * - ML-DSA-87   (NIST FIPS 204): Quantum-resistant Digital Signature Algorithm (2592B pk, 4627B sig)
 * - Argon2id    (RFC 9106):      Memory-hard KDF resistant to GPU/ASIC & quantum Grover speedup
 * - HKDF-SHA512 (RFC 5869):      CNSA 2.0 SHA-512 key combiner for hybrid classical + PQ secrets
 */
object CipherLinePostQuantum {

    const val ARGON2_DEFAULT_MEMORY_KIB = 65_536 // 64 MiB
    const val ARGON2_MIN_MEMORY_KIB = 16_384     // 16 MiB minimum
    const val ARGON2_MAX_MEMORY_KIB = 262_144    // 256 MiB ceiling (DoS guard)
    const val ARGON2_DEFAULT_ITERATIONS = 3
    const val ARGON2_DEFAULT_PARALLELISM = 2

    private val secureRandom = SecureRandom()

    data class PqKeyPair(
        val publicKey: ByteArray,
        val privateKey: ByteArray
    )

    data class MlKemEncapsulation(
        val ciphertext: ByteArray,
        val sharedSecret: ByteArray
    )

    /**
     * Derives a 256-bit key using Argon2id (RFC 9106) with memory-hard parameters.
     */
    fun deriveKeyArgon2id(
        password: CharArray,
        salt: ByteArray,
        memoryKiB: Int = ARGON2_DEFAULT_MEMORY_KIB,
        iterations: Int = ARGON2_DEFAULT_ITERATIONS,
        parallelism: Int = ARGON2_DEFAULT_PARALLELISM,
        outputLengthBytes: Int = CipherLineCrypto.AES_KEY_SIZE_BYTES
    ): ByteArray {
        require(memoryKiB in ARGON2_MIN_MEMORY_KIB..ARGON2_MAX_MEMORY_KIB) {
            "Argon2id memoryKiB out of safe bounds: $memoryKiB"
        }
        require(iterations in 1..20) { "Argon2id iterations out of safe bounds: $iterations" }
        require(parallelism in 1..8) { "Argon2id parallelism out of safe bounds: $parallelism" }

        val passBytes = CipherLineCrypto.charArrayToUtf8Bytes(password)
        val out = ByteArray(outputLengthBytes)
        return try {
            val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withMemoryAsKB(memoryKiB)
                .withIterations(iterations)
                .withParallelism(parallelism)
                .build()
            val generator = Argon2BytesGenerator()
            generator.init(params)
            generator.generateBytes(passBytes, out, 0, outputLengthBytes)
            out
        } finally {
            CipherLineCrypto.wipe(passBytes)
        }
    }

    /**
     * RFC 5869 HKDF-SHA-512 (NSA CNSA 2.0 compliant hash) for combining multiple secret inputs
     * (e.g., ML-KEM-1024 shared secret || Argon2id key) with domain separation.
     */
    fun hkdfSha512(
        ikm: ByteArray,
        salt: ByteArray,
        info: String,
        outputLengthBytes: Int = CipherLineCrypto.AES_KEY_SIZE_BYTES
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA512")
        val actualSalt = if (salt.isEmpty()) ByteArray(64) else salt
        mac.init(SecretKeySpec(actualSalt, "HmacSHA512"))
        val prk = mac.doFinal(ikm)

        val infoBytes = info.toByteArray(StandardCharsets.UTF_8)
        val hashLen = 64
        val n = (outputLengthBytes + hashLen - 1) / hashLen
        require(n <= 255) { "HKDF output length too large" }

        val okm = ByteArray(n * hashLen)
        var t = ByteArray(0)
        return try {
            mac.init(SecretKeySpec(prk, "HmacSHA512"))
            for (i in 1..n) {
                mac.reset()
                mac.update(t)
                mac.update(infoBytes)
                mac.update(i.toByte())
                t = mac.doFinal()
                System.arraycopy(t, 0, okm, (i - 1) * hashLen, hashLen)
            }
            okm.copyOf(outputLengthBytes)
        } finally {
            CipherLineCrypto.wipe(prk)
            CipherLineCrypto.wipe(t)
            CipherLineCrypto.wipe(okm)
        }
    }

    // ── NIST FIPS 203: ML-KEM-1024 (Category 5, CNSA 2.0) ────────────────────

    fun generateMlKem1024KeyPair(): PqKeyPair {
        val gen = MLKEMKeyPairGenerator()
        gen.init(MLKEMKeyGenerationParameters(secureRandom, MLKEMParameters.ml_kem_1024))
        val kp = gen.generateKeyPair()
        val pub = kp.public as MLKEMPublicKeyParameters
        val priv = kp.private as MLKEMPrivateKeyParameters
        return PqKeyPair(publicKey = pub.encoded, privateKey = priv.encoded)
    }

    fun encapsulateMlKem1024(publicKeyEncoded: ByteArray): MlKemEncapsulation {
        val pubParams = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, publicKeyEncoded)
        val kemGen = MLKEMGenerator(secureRandom)
        val secretWithEncap = kemGen.generateEncapsulated(pubParams)
        return MlKemEncapsulation(
            ciphertext = secretWithEncap.encapsulation,
            sharedSecret = secretWithEncap.secret
        )
    }

    fun decapsulateMlKem1024(privateKeyEncoded: ByteArray, ciphertext: ByteArray): ByteArray {
        val privParams = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, privateKeyEncoded)
        val extractor = MLKEMExtractor(privParams)
        return extractor.extractSecret(ciphertext)
    }

    // ── NIST FIPS 204: ML-DSA-87 (Category 5, CNSA 2.0) ──────────────────────

    fun generateMlDsa87KeyPair(): PqKeyPair {
        val gen = MLDSAKeyPairGenerator()
        gen.init(MLDSAKeyGenerationParameters(secureRandom, MLDSAParameters.ml_dsa_87))
        val kp = gen.generateKeyPair()
        val pub = kp.public as MLDSAPublicKeyParameters
        val priv = kp.private as MLDSAPrivateKeyParameters
        return PqKeyPair(publicKey = pub.encoded, privateKey = priv.encoded)
    }

    fun signMlDsa87(privateKeyEncoded: ByteArray, message: ByteArray): ByteArray {
        val privParams = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, privateKeyEncoded)
        val signer = MLDSASigner()
        signer.init(true, privParams)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    fun verifyMlDsa87(publicKeyEncoded: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        val pubParams = MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, publicKeyEncoded)
        val verifier = MLDSASigner()
        verifier.init(false, pubParams)
        verifier.update(message, 0, message.size)
        return verifier.verifySignature(signature)
    }
}
