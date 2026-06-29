package moe.kurenai.coneshell

import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import okio.Buffer
import java.security.GeneralSecurityException
import java.security.SecureRandom

class ConeshellV4(
    private val serverPublicKey: X25519PublicKeyParameters,
    private val versionKey: ByteArray,
    private val deviceUuid: ByteArray,
    private val sessionId: ByteArray,
    private val authInfo: ByteArray? = null,
) : Coneshell() {
    init {
        require(versionKey.size == 20) { "Version key must be 20 bytes in length." }
        require(deviceUuid.size == 16) { "Device UUID must be 16 bytes in length." }
        require(sessionId.size == 16) { "Session ID must be 16 bytes in length." }
        require(authInfo == null || authInfo.size == 50) { "Auth info must be 50 bytes in length." }
    }

    data class ConeshellRequestData(
        val data: ByteArray,
        val sharedSecret: ByteArray,
        val nonce: ByteArray,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false

            other as ConeshellRequestData

            if (!data.contentEquals(other.data)) return false
            if (!sharedSecret.contentEquals(other.sharedSecret)) return false
            if (!nonce.contentEquals(other.nonce)) return false

            return true
        }

        override fun hashCode(): Int {
            var result = data.contentHashCode()
            result = 31 * result + sharedSecret.contentHashCode()
            result = 31 * result + nonce.contentHashCode()
            return result
        }
    }

    fun encryptRequest(data: ByteArray, clientPrivateKey: X25519PrivateKeyParameters? = null): ConeshellRequestData {
        val privateKey = clientPrivateKey ?: generateKeyPair().private as X25519PrivateKeyParameters
        val sharedSecret = generateSharedSecret(serverPublicKey, privateKey)
        val clientPublicKey = ByteArray(32)
        privateKey.generatePublicKey().encode(clientPublicKey, 0)

        val authenticationData = ByteArray(0x24)
        val nonce = ByteArray(16)
        val scrambleKey = ByteArray(16)

        if (authInfo != null) {
            authenticationData[0] = 1
            authenticationData[1] = 0
            authInfo.copyInto(authenticationData, destinationOffset = 2, startIndex = 0, endIndex = 0x22)
            authInfo.copyInto(nonce, startIndex = 0x22, endIndex = 0x32)
            md5(sessionId, nonce, deviceUuid).copyInto(scrambleKey)
        } else {
            authenticationData[0] = 0
            authenticationData[1] = 0
            deviceUuid.copyInto(nonce)
            deviceUuid.copyInto(scrambleKey)
            deviceUuid.copyInto(authenticationData, destinationOffset = 2)
            secureRandom.nextBytes(authenticationData, 0x12, 0x24)
        }

        val encryptedAuthInfo = aesCtrCrypt(authenticationData, sharedSecret, clientPublicKey.copyOfRange(0, 16))
        val gcmKey = deriveRequestGcmKey(sharedSecret, scrambleKey)
        val gcmNonce = deriveRequestGcmNonce(clientPublicKey)
        val associatedData = deriveRequestAssociatedData()
        val encryptedPayload = aesGcmEncrypt(gcmKey, gcmNonce, associatedData, data)

        val request = Buffer()
            .writeIntLe(REQUEST_HEADER_SIZE + data.size - 4)
            .write(clientPublicKey)
            .write(encryptedAuthInfo)
            .write(encryptedPayload.tag)
            .write(encryptedPayload.data)
            .readByteArray()
        return ConeshellRequestData(request, sharedSecret, nonce)
    }

    fun decryptRequest(
        data: ByteArray,
        serverPrivateKey: X25519PrivateKeyParameters,
        deriveNonceCallback: ((ByteArray) -> ByteArray)? = null,
    ): ConeshellRequestData {
        val clientPublicKey = data.copyOfRange(4, 0x24)
        val encryptedAuthInfo = data.copyOfRange(0x24, 0x48)
        val tag = data.copyOfRange(0x48, REQUEST_HEADER_SIZE)
        val encryptedData = data.copyOfRange(REQUEST_HEADER_SIZE, data.size)
        val sharedSecret = generateSharedSecret(X25519PublicKeyParameters(clientPublicKey, 0), serverPrivateKey)
        val authenticationInfo = aesCtrCrypt(encryptedAuthInfo, sharedSecret, clientPublicKey.copyOfRange(0, 16))

        val scrambleKey = ByteArray(16)
        val authNonce = ByteArray(16)
        if (authenticationInfo[0].toInt() == 1) {
            val callback = deriveNonceCallback
                ?: throw IllegalArgumentException("Nonce derivation callback must be provided for authenticated requests.")
            val nonce = callback(authenticationInfo.copyOfRange(2, authenticationInfo.size))
            if (nonce.size != 16) throw GeneralSecurityException("Derived nonce must be 16 bytes in length.")
            md5(sessionId, nonce, deviceUuid).copyInto(scrambleKey)
            nonce.copyInto(authNonce)
        } else {
            val uuid = authenticationInfo.copyOfRange(2, 0x12)
            if (!constantTimeEquals(uuid, deviceUuid)) {
                throw GeneralSecurityException("UUID mismatch in request authentication.")
            }
            uuid.copyInto(scrambleKey)
            uuid.copyInto(authNonce)
        }

        val decrypted = aesGcmDecrypt(
            deriveRequestGcmKey(sharedSecret, scrambleKey),
            deriveRequestGcmNonce(clientPublicKey),
            deriveRequestAssociatedData(),
            encryptedData,
            tag,
        )

        return ConeshellRequestData(decrypted, sharedSecret, authNonce)
    }

    fun encryptResponse(
        data: ByteArray,
        requestData: ConeshellRequestData,
        shouldCompress: Boolean = false,
    ): ByteArray {
        val nonce = ByteArray(16)
        secureRandom.nextBytes(nonce)
        val dataToEncrypt: ByteArray
        val decompressedSize: Int
        if (shouldCompress) {
            decompressedSize = data.size
            dataToEncrypt = Lz4.compress(data)
        } else {
            decompressedSize = 0
            dataToEncrypt = data
        }

        val encrypted = aesGcmEncrypt(
            deriveResponseGcmKey(requestData),
            nonce,
            deriveResponseGcmAssociatedData(requestData),
            dataToEncrypt,
        )

        return Buffer()
            .writeIntLe(decompressedSize)
            .write(nonce)
            .write(encrypted.tag)
            .write(encrypted.data)
            .readByteArray()
    }

    fun decryptResponse(response: ByteArray, requestData: ConeshellRequestData): ByteArray {
        val decompressedSize = Buffer().write(response, 0, Int.SIZE_BYTES).readIntLe()
        val nonce = response.copyOfRange(4, 0x14)
        val tag = response.copyOfRange(0x14, RESPONSE_HEADER_SIZE)
        val encryptedData = response.copyOfRange(RESPONSE_HEADER_SIZE, response.size)
        val decrypted = aesGcmDecrypt(
            deriveResponseGcmKey(requestData),
            nonce,
            deriveResponseGcmAssociatedData(requestData),
            encryptedData,
            tag,
        )
        return if (decompressedSize != 0) Lz4.decompress(decrypted, decompressedSize) else decrypted
    }

    private fun scrambleData(data: ByteArray, key: ByteArray, key2: ByteArray) {
        for (i in 0 until 16) {
            val kb = key[i].toInt() and 0xff
            val db = data[i].toInt() and 0xff
            val mixed1 = kb xor db
            val mixed2 = (key2[mixed1 and 0xf].toInt() and 0xff) xor kb
            val mixed3 = (data[mixed2 and 0xf].toInt() and 0xff) xor kb
            val mixed4 = (versionKey[mixed3 and 0xf].toInt() and 0xff) xor kb
            data[mixed2 and 0xf] = (data[mixed2 and 0xf].toInt() xor mixed1).toByte()
            data[mixed3 and 0xf] = (data[mixed3 and 0xf].toInt() xor mixed2).toByte()
            data[mixed4 and 0xf] = (data[mixed4 and 0xf].toInt() xor mixed3).toByte()
            data[mixed1 and 0xf] = (data[mixed1 and 0xf].toInt() xor mixed4).toByte()
        }
    }

    private fun deriveRequestGcmKey(sharedSecret: ByteArray, scrambleKey: ByteArray): ByteArray {
        val scrambledData = sharedSecret.copyOfRange(0, 16)
        scrambleData(scrambledData, scrambleKey, sharedSecret)
        return md5(scrambledData, sharedSecret, scrambleKey, versionKey)
    }

    private fun deriveRequestGcmNonce(clientPublicKey: ByteArray): ByteArray =
        md5(clientPublicKey, sessionId, deviceUuid)

    private fun deriveRequestAssociatedData(): ByteArray =
        ByteArray(0x34).also {
            versionKey.copyInto(it, 0)
            sessionId.copyInto(it, 0x14)
            deviceUuid.copyInto(it, 0x24)
        }

    private fun deriveResponseGcmKey(requestData: ConeshellRequestData): ByteArray =
        md5(requestData.sharedSecret, sessionId, requestData.nonce)

    private fun deriveResponseGcmAssociatedData(requestData: ConeshellRequestData): ByteArray =
        ByteArray(0x20).also {
            sessionId.copyInto(it, 0)
            requestData.nonce.copyInto(it, 0x10)
        }

    private data class AesGcmResult(val data: ByteArray, val tag: ByteArray)

    private fun aesGcmEncrypt(key: ByteArray, nonce: ByteArray, associatedData: ByteArray, data: ByteArray): AesGcmResult {
        val cipher = GCMBlockCipher(AESEngine())
        cipher.init(true, AEADParameters(KeyParameter(key), GCM_TAG_SIZE * 8, nonce, associatedData))
        val encryptedWithTag = ByteArray(cipher.getOutputSize(data.size))
        val processed = cipher.processBytes(data, 0, data.size, encryptedWithTag, 0)
        cipher.doFinal(encryptedWithTag, processed)
        return AesGcmResult(
            encryptedWithTag.copyOfRange(0, data.size),
            encryptedWithTag.copyOfRange(data.size, encryptedWithTag.size),
        )
    }

    private fun aesGcmDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        associatedData: ByteArray,
        data: ByteArray,
        tag: ByteArray,
    ): ByteArray {
        val cipher = GCMBlockCipher(AESEngine())
        cipher.init(false, AEADParameters(KeyParameter(key), GCM_TAG_SIZE * 8, nonce, associatedData))
        val encryptedWithTag = data + tag
        val decrypted = ByteArray(cipher.getOutputSize(encryptedWithTag.size))
        try {
            val processed = cipher.processBytes(encryptedWithTag, 0, encryptedWithTag.size, decrypted, 0)
            cipher.doFinal(decrypted, processed)
        } catch (ex: InvalidCipherTextException) {
            throw GeneralSecurityException("Failed to decrypt message: ${ex.message}", ex)
        }
        return decrypted
    }

    companion object {
        private const val GCM_TAG_SIZE = 16
        private const val REQUEST_HEADER_SIZE = 0x58
        private const val RESPONSE_HEADER_SIZE = 0x24

        fun fromCommonHeader(
            commonHeader: ByteArray,
            deviceUuid: ByteArray,
            sessionId: ByteArray,
            authInfo: ByteArray? = null,
        ): ConeshellV4 {
            require(commonHeader.size >= 52) { "Common header must contain at least 52 bytes." }
            val publicKey = commonHeader.copyOfRange(0, 32).reversedArray()
            val salt = commonHeader.copyOfRange(32, 52)
            return ConeshellV4(X25519PublicKeyParameters(publicKey, 0), salt, deviceUuid, sessionId, authInfo)
        }
    }
}

private fun SecureRandom.nextBytes(buffer: ByteArray, fromIndex: Int, toIndex: Int) {
    val temp = ByteArray(toIndex - fromIndex)
    nextBytes(temp)
    temp.copyInto(buffer, fromIndex)
}
