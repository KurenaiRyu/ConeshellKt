package moe.kurenai.coneshell

import okio.Buffer
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.encodings.PKCS1Encoding
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.RSAEngine
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.params.*
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.*

open class ConeshellV2(
    deviceUdid: ByteArray = ByteArray(16),
    var serverPublicKey: X25519PublicKeyParameters? = null,
) : Coneshell() {
    var deviceUdid: ByteArray = deviceUdid.copyOf()
        protected set

    init {
        require(this.deviceUdid.size == DEVICE_UDID_LENGTH) {
            "The device udid must be ${DEVICE_UDID_LENGTH} bytes in length."
        }
    }

    protected open val headerMagic: UInt = 0x0200DEC0u
    protected open val vfsHeaderMagic: UInt = 0x02007ADAu

    protected open fun deriveDeviceSecret(sharedSecret: ByteArray): ByteArray {
        require(sharedSecret.size == SHARED_SECRET_LENGTH) {
            "The shared secret must be ${SHARED_SECRET_LENGTH} bytes in length."
        }

        val result = sharedSecret.copyOfRange(0, 16)
        for (i in 0 until 16) {
            val udid = deviceUdid[i].toInt() and 0xff
            val secret = result[i].toInt() and 0xff
            val mixed1 = udid xor secret
            val mixed2 = (deviceUdid[mixed1 and 0xf].toInt() and 0xff) xor udid
            val mixed3 = (result[mixed2 and 0xf].toInt() and 0xff) xor udid
            result[mixed3 and 0xf] = (result[mixed3 and 0xf].toInt() xor mixed2).toByte()
            result[mixed2 and 0xf] = (result[mixed2 and 0xf].toInt() xor mixed1).toByte()
            result[mixed1 and 0xf] = (result[mixed1 and 0xf].toInt() xor mixed3).toByte()
        }

        return md5(sharedSecret, result)
    }

    data class MessageResult(val message: ByteArray, val secret: ByteArray) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false

            other as MessageResult

            if (!message.contentEquals(other.message)) return false
            if (!secret.contentEquals(other.secret)) return false

            return true
        }

        override fun hashCode(): Int {
            var result = message.contentHashCode()
            result = 31 * result + secret.contentHashCode()
            return result
        }
    }

    data class EncryptResult(val encrypted: ByteArray, val secret: ByteArray) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false

            other as EncryptResult

            if (!encrypted.contentEquals(other.encrypted)) return false
            if (!secret.contentEquals(other.secret)) return false

            return true
        }

        override fun hashCode(): Int {
            var result = encrypted.contentHashCode()
            result = 31 * result + secret.contentHashCode()
            return result
        }
    }

    fun encryptRequestMessage(
        message: ByteArray,
        clientPrivateKey: X25519PrivateKeyParameters? = null,
        shouldCompress: Boolean = false,
    ): EncryptResult {
        val serverKey = serverPublicKey ?: throw IOException("No server public key provided.")
        val privateKey = clientPrivateKey ?: generateKeyPair().private as X25519PrivateKeyParameters
        val publicKey = privateKey.generatePublicKey()
        val clientEncodedPublicKey = ByteArray(32)
        publicKey.encode(clientEncodedPublicKey, 0)
        val sharedSecret = generateSharedSecret(serverKey, privateKey)
        val key = deriveDeviceSecret(sharedSecret)
        val iv = md5(clientEncodedPublicKey, deviceUdid)

        val output = Buffer()
        output.writeIntLe(headerMagic.toInt())
        output.write(clientEncodedPublicKey)
        val encrypted = encryptMessageInternal(message, key, iv, clientEncodedPublicKey, shouldCompress)
        output.write(encrypted)
        return EncryptResult(output.readByteArray(), sharedSecret)
    }

    fun encryptResponseMessage(message: ByteArray, sharedSecret: ByteArray, shouldCompress: Boolean = false): ByteArray {
        val iv = ByteArray(16)
        secureRandom.nextBytes(iv)
        val key = deriveDeviceSecret(sharedSecret)

        return Buffer()
            .writeIntLe(headerMagic.toInt())
            .write(iv)
            .write(encryptMessageInternal(message, key, iv, iv, shouldCompress))
            .readByteArray()
    }

    private fun encryptMessageInternal(
        message: ByteArray,
        key: ByteArray,
        iv: ByteArray,
        checksumBlock: ByteArray,
        shouldCompress: Boolean,
    ): ByteArray {
        val body = if (shouldCompress) {
            val compressed = Lz4.compress(message)
            Buffer().writeIntLe(compressed.size + 4).write(compressed).readByteArray()
        } else {
            ByteArray(message.size + 4).also { message.copyInto(it, 4) }
        }

        val encryptedBody = aesCtrCrypt(body, key, iv)
        val first = md5(deviceUdid, body)
        val checksum = md5(checksumBlock, first)
        return Buffer().write(checksum).write(encryptedBody).readByteArray()
    }

    fun decryptRequestMessage(encrypted: ByteArray, serverPrivateKey: X25519PrivateKeyParameters): MessageResult {
        val input = Buffer().write(encrypted)
        if (input.readIntLe().toUInt() != headerMagic) throw IOException("Invalid message header.")
        val clientEncodedPublicKey = input.readByteArray(32)
        val expectedChecksum = input.readByteArray(16)
        val clientPublicKey = X25519PublicKeyParameters(clientEncodedPublicKey, 0)
        val sharedSecret = generateSharedSecret(clientPublicKey, serverPrivateKey)
        val key = deriveDeviceSecret(sharedSecret)
        val iv = md5(clientEncodedPublicKey, deviceUdid)
        val message = decryptMessageInternal(input.readByteArray(), key, iv, clientEncodedPublicKey, expectedChecksum)
        return MessageResult(message, sharedSecret)
    }

    fun decryptResponseMessage(encrypted: ByteArray, sharedSecret: ByteArray): ByteArray {
        val input = Buffer().write(encrypted)
        if (input.readIntLe().toUInt() != headerMagic) throw IOException("Invalid message header.")
        val iv = input.readByteArray(16)
        val expectedChecksum = input.readByteArray(16)
        val key = deriveDeviceSecret(sharedSecret)
        return decryptMessageInternal(input.readByteArray(), key, iv, iv, expectedChecksum)
    }

    private fun decryptMessageInternal(
        encryptedBody: ByteArray,
        key: ByteArray,
        iv: ByteArray,
        checksumBlock: ByteArray,
        expectedChecksum: ByteArray,
    ): ByteArray {
        val body = aesCtrCrypt(encryptedBody, key, iv)
        val checksum = md5(checksumBlock, md5(deviceUdid, body))
        if (!constantTimeEquals(checksum, expectedChecksum)) {
            throw GeneralSecurityException("Body checksum mismatch.")
        }

        val decompressedLength = body.readIntLe()
        return if (decompressedLength != 0) {
            Lz4.decompress(body.dropPrefix(4), decompressedLength)
        } else {
            body.dropPrefix(4)
        }
    }

    open fun decryptVfs(dbData: ByteArray, skipVerification: Boolean = false): ByteArray {
        if (dbData.readUIntLe() != vfsHeaderMagic) throw IOException("Invalid database header.")
        val dataBuff = Buffer().write(dbData).also { it.skip(4) }
        val publicKey = if (skipVerification) "" else deriveVfsPublicKey(VFS_CERT_CONSTANTS)
        return decryptVfsInternal(dbData, dataBuff, skipVerification, publicKey)
    }

    companion object {
        val TRANSFORM_CONSTANT: ULong = 0x5851F42D4C957F2Du

        @OptIn(ExperimentalUnsignedTypes::class)
        private val VFS_CERT_CONSTANTS = uintArrayOf(
            0xA6D3137Cu, 0xAA02BB19u, 0xEF3635A3u, 0xA5582A32u, 0x542D973Eu, 0x815A36DFu, 0xCD785F45u, 0xAC83658Au,
            0x42BFAE14u, 0x08614929u, 0x86133A68u, 0x89D7C415u, 0xB8B303ACu, 0x6E7CEEB5u, 0x9DC7367Bu, 0x3579BB20u,
            0x061C9807u, 0x2C13FFCDu, 0xBE449765u, 0x6D9118F3u, 0x950CA8B2u, 0x99F8FC64u, 0x4D7F0584u, 0x0D67A7E6u,
            0x39CDB4A5u, 0x1E408A1Du, 0x3C02AEBDu, 0xD686B9ACu, 0x2E22883Bu, 0xB45CD96Bu, 0xA03A1F1Au, 0x6473AA4Eu,
            0x4439AFE6u, 0x49BC8398u, 0xD1ADE5FEu, 0x2EB04BE2u, 0x88D94B0Fu, 0x7F4CF164u, 0xE4D8A217u, 0x859B9087u,
            0xA397DC52u, 0x7ACF276Eu, 0x96AB85E7u, 0x023530A4u, 0xFEE6AC6Bu, 0x80F2A6FEu, 0xC89F2D8Fu, 0x8115C9A0u,
            0xD9859AE8u, 0x4ABC8347u, 0xF165888Fu, 0x8501B547u, 0x5BAE6F91u, 0xEEF88E91u, 0xB6D92571u, 0x68F361E8u,
            0x1A6195B0u, 0xFA739F4Bu, 0x5E939B01u, 0xCE112E18u, 0x267828E5u, 0x55FB6252u, 0xE822DFB7u, 0x6B9B7B54u,
            0xD2BA1EEBu, 0x4B737FD0u, 0x184FB715u, 0x3C430912u, 0x9E33A9EDu, 0x12897909u, 0xBC2A4AEEu, 0x953F3ABBu,
            0x5E7136D5u, 0x5187BDDBu, 0xAC5430E8u, 0x03CD645Du, 0xACBA200Cu, 0xE1E3EDC1u, 0x077DB1ACu, 0x91E0F0B8u,
            0x913F230Du, 0x411ADB08u, 0x001F7A6Eu, 0x2F4C3C66u, 0x48B4676Du, 0x6D0DAE76u, 0x48AD72A8u, 0x32224BF7u,
            0x4D553DCDu, 0x35CE98F2u, 0x88B8C1FAu, 0xFA957EC6u, 0x76C98E88u, 0x47505B5Au, 0x31B0D018u, 0x97B2F4E5u,
            0xF9DCEF6Fu, 0x99CB24BEu, 0xEBBE76B2u, 0x30B9953Bu, 0x07F95F8Cu, 0x75813038u, 0xB556CDF4u, 0x0C5F9555u,
            0xACAA0380u, 0x9A53A8B6u, 0xE85EE132u, 0xFEED78E4u, 0x15497261u, 0x36CA63E6u, 0x47ECDEA1u, 0x912D20C4u,
            0x1C3AF78Eu
        )

        fun decryptVfsInternal(
            dbData: ByteArray,
            dataBuff: Buffer,
            skipVerification: Boolean,
            publicKeyPem: String = "",
            headerOffset: Int = 0,
        ): ByteArray {
            val fullHeaderSize = 4 + 4 + 16 + 16 + 4 + 16 + 256
            val headerSize = fullHeaderSize - headerOffset
            if (dbData.size < headerSize) throw IOException("Encrypted database too short.")

            val gcmAdd1 = dataBuff.readByteArray(4)
            val gcmKey = dataBuff.readByteArray(16)
            val gcmIv = dataBuff.readByteArray(16)
            val gcmAdd2 = dataBuff.readByteArray(4)
            val gcmTag = dataBuff.readByteArray(16)
            val signature = dataBuff.readByteArray(256)
            val encryptedLength = dbData.size - headerSize
            if (dataBuff.size < encryptedLength) throw IOException("Failed to read encrypted data from database.")
            val encryptedData = dataBuff.readByteArray(encryptedLength.toLong())

            if (!skipVerification) {
                val signedData = Buffer()
                    .write(gcmTag)
                    .writeIntLe(encryptedLength - 4)
                    .readByteArray()
                verifyRsaSha1(publicKeyPem, signedData, signature)
            }

            val cipher = GCMBlockCipher.newInstance(AESEngine.newInstance())
            cipher.init(false, AEADParameters(KeyParameter(gcmKey), gcmTag.size * 8, gcmIv, Buffer().write(gcmAdd1).write(gcmAdd2).readByteArray()))
            val encryptedWithTag = Buffer().write(encryptedData).write(gcmTag).readByteArray()
            val decrypted = ByteArray(cipher.getOutputSize(encryptedWithTag.size))
            try {
                val processed = cipher.processBytes(encryptedWithTag, 0, encryptedWithTag.size, decrypted, 0)
                cipher.doFinal(decrypted, processed)
            } catch (ex: InvalidCipherTextException) {
                throw GeneralSecurityException("Failed to decrypt database: ${ex.message}", ex)
            }

            val decompressedLength = decrypted.readIntLe()
            return if (decompressedLength != 0) {
                Lz4.decompress(decrypted.dropPrefix(4), decompressedLength)
            } else {
                decrypted.dropPrefix(4)
            }
        }

        private fun verifyRsaSha1(publicKeyPem: String, signedData: ByteArray, signatureBytes: ByteArray) {
            val body = publicKeyPem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replace(Regex("\\s+"), "")
            val publicKey = KeyFactory.getInstance("RSA")
                .generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(body))) as RSAPublicKey
            val cipher = PKCS1Encoding(RSAEngine())
            cipher.init(false, RSAKeyParameters(false, publicKey.modulus, publicKey.publicExponent))
            val decoded = cipher.processBlock(signatureBytes, 0, signatureBytes.size)
            val sha1DigestInfoPrefix = hexToBytes("3021300906052b0e03021a05000414")
            val expected = Buffer().write(sha1DigestInfoPrefix).write(signedData).readByteArray()
            if (!constantTimeEquals(decoded, expected)) {
                throw GeneralSecurityException("Failed to verify VFS signature.")
            }
        }

        @OptIn(ExperimentalUnsignedTypes::class)
        fun deriveVfsPublicKey(
            encCert: UIntArray,
            seed: ULong = 0x8BE53A46A921AF07u,
            add: ULong = 0x31D7038E3C2AB8Bu,
        ): String {
            var round = seed
            val result = ByteArray(0x1c4)
            var offset = 0
            for (i in 0 until 0x1c4 / 4) {
                val rk = encCert[i]
                val rg = (round xor (round shr 18)) shr 27
                val rv = rg.toUInt().rotateRight((round shr 59).toInt()) xor rk
                Buffer().writeIntLe(rv.toInt()).readByteArray().copyInto(result, offset)
                offset += 4
                round = TRANSFORM_CONSTANT * round + add
            }
            return result.copyOf(result.size - 1).toString(Charsets.UTF_8)
        }
    }
}

internal fun UInt.rotateRight(bits: Int): UInt =
    Integer.rotateRight(toInt(), bits).toUInt()

private fun ByteArray.readIntLe(offset: Int = 0): Int =
    Buffer().write(this, offset, Int.SIZE_BYTES).readIntLe()

internal fun ByteArray.readUIntLe(offset: Int = 0): UInt =
    readIntLe(offset).toUInt()

private fun ByteArray.dropPrefix(byteCount: Int): ByteArray = copyOfRange(byteCount, this.size)
