package moe.kurenai.coneshell

import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import okio.Buffer
import java.io.ByteArrayInputStream
import java.io.IOException
import java.util.UUID

class ConeshellV3 : ConeshellV2 {
    private val versionKey: ByteArray
    private var vfsCert: ByteArray? = null

    constructor() : super() {
        versionKey = ByteArray(20)
    }

    constructor(deviceUdid: ByteArray, versionKey: ByteArray) : super(deviceUdid) {
        require(versionKey.size == VERSION_KEY_LENGTH) { "The version key must be $VERSION_KEY_LENGTH bytes in length." }
        this.versionKey = versionKey.copyOf()
    }

    constructor(deviceUdid: ByteArray, versionKey: ByteArray, serverPublicKey: X25519PublicKeyParameters) :
        this(deviceUdid, versionKey) {
        this.serverPublicKey = serverPublicKey
    }

    constructor(
        deviceUdid: ByteArray,
        versionKey: ByteArray,
        serverPublicKey: X25519PublicKeyParameters,
        vfsCert: ByteArray,
    ) : this(deviceUdid, versionKey, serverPublicKey) {
        require(vfsCert.size == VFS_CERT_LENGTH) { "The VFS certificate must be $VFS_CERT_LENGTH bytes in length." }
        this.vfsCert = vfsCert.copyOf()
    }

    override val headerMagic: UInt = 0x0300DEC0u
    override val vfsHeaderMagic: UInt = 0x03007ADAu

    override fun deriveDeviceSecret(sharedSecret: ByteArray): ByteArray {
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
            val mixed4 = (versionKey[mixed3 and 0xf].toInt() and 0xff) xor udid
            result[mixed4 and 0xf] = (result[mixed4 and 0xf].toInt() xor mixed1).toByte()
            result[mixed3 and 0xf] = (result[mixed3 and 0xf].toInt() xor mixed2).toByte()
            result[mixed2 and 0xf] = (result[mixed2 and 0xf].toInt() xor mixed4).toByte()
            result[mixed1 and 0xf] = (result[mixed1 and 0xf].toInt() xor mixed3).toByte()
        }

        return md5(sharedSecret, result, versionKey)
    }

    override fun decryptVfs(dbData: ByteArray, skipVerification: Boolean): ByteArray {
        if (!skipVerification && vfsCert == null) {
            throw IllegalArgumentException("You need to supply a VFS certificate for signature verification.")
        }
        if (dbData.readUIntLe() != vfsHeaderMagic) throw IOException("Invalid database header.")

        val processedData = preprocessVfs(ByteArrayInputStream(dbData.copyOfRange(4, dbData.size)), dbData.size - 4)
        val input = ByteArrayInputStream(processedData)

        val publicKey = if (!skipVerification) {
            val cert = vfsCert!!
            val transformConstant1 = cert.readULongBe(4)
            val transformConstant2 = cert.readULongBe(12)
            val transformMixed1 = (2uL * transformConstant2) or 1uL
            val transformMixed2 = transformMixed1 + TRANSFORM_CONSTANT * (transformMixed1 + transformConstant1)
            val encCert = UIntArray(0x1c4 / 4)
            var offset = 20
            for (i in encCert.indices) {
                encCert[i] = cert.readUIntLe(offset)
                offset += 4
            }
            deriveVfsPublicKey(encCert, transformMixed2, transformMixed1)
        } else {
            ""
        }

        return decryptVfsInternal(processedData, input, skipVerification, publicKey, 4)
    }

    companion object {
        private const val VERSION_KEY_LENGTH = 20
        private const val VFS_CERT_LENGTH = 472
        private const val TALLY_LENGTH = 524

        fun fromTally(deviceUdid: UUID, tally: ByteArray): ConeshellV3 {
            require(tally.size == TALLY_LENGTH) { "The tally must be $TALLY_LENGTH bytes in length." }
            val uuidHex = deviceUdid.toString().replace("-", "")
            val udid = hexToBytes(uuidHex)
            val serverKey = tally.copyOfRange(0x1d8, 0x1f8).reversedArray()
            return ConeshellV3(udid, tally.copyOfRange(0x1f8, tally.size), X25519PublicKeyParameters(serverKey, 0), tally.copyOfRange(0, 0x1d8))
        }

        private fun preprocessVfs(reader: ByteArrayInputStream, remainingLength: Int): ByteArray {
            val data = reader.readNBytes(remainingLength)
            val transformInputConstant1 = data.readULongBe(0)
            val transformInputConstant2 = data.readULongBe(8)
            val transformInputConstant3 = data.readULongBe(20)
            val transformInputConstant4 = data.readULongBe(28)

            var transformMixed1 = (2uL * transformInputConstant4) or 1uL
            var transformMixed2 = transformMixed1 + TRANSFORM_CONSTANT * (transformMixed1 + transformInputConstant3)
            var transformMixed3 = (2uL * transformInputConstant2) or 1uL
            var transformMixed4 = transformMixed3 + TRANSFORM_CONSTANT * (transformMixed3 + transformInputConstant1)
            val transformArray = ByteArray(16)

            for (i in 0 until 16) {
                val transformCombined1 = transformMixed1 + TRANSFORM_CONSTANT * transformMixed2
                val transformRotated1 = ((transformMixed2 xor (transformMixed2 shr 18)) shr 27).toUInt()
                    .rotateRight((transformMixed2 shr 59).toInt())
                val transformRotated2 = ((transformMixed4 xor (transformMixed4 shr 18)) shr 27).toUInt()
                    .rotateRight((transformMixed4 shr 59).toInt())
                transformArray[i] = (transformRotated1 xor transformRotated2).toByte()

                transformMixed2 = if (transformRotated2 != 0u) {
                    val loop = internalVfsPreprocessLoop(transformMixed1, transformRotated2.toULong())
                    loop.first + loop.second * transformCombined1
                } else {
                    transformCombined1
                }

                val transformCombined2 = transformMixed3 + TRANSFORM_CONSTANT * transformMixed4
                transformMixed4 = if (transformRotated1 != 0u) {
                    val loop = internalVfsPreprocessLoop(transformMixed3, transformRotated1.toULong())
                    loop.first + loop.second * transformCombined2
                } else {
                    transformCombined2
                }
            }

            val processedData = data.copyOf()
            for (i in 0 until 4) processedData[i] = processedData[16 + i]
            for (i in 0 until 16) processedData[4 + i] = transformArray[i]
            return processedData
        }

        private fun internalVfsPreprocessLoop(input: ULong, loopInput: ULong): Pair<ULong, ULong> {
            var transformBase = 0uL
            var transformAdd = 1uL
            var loopBase = input
            var loopAdd = TRANSFORM_CONSTANT
            var loopCondition = loopInput.toUInt()

            do {
                if ((loopCondition and 1u) == 1u) {
                    transformAdd *= loopAdd
                    transformBase = loopBase + loopAdd * transformBase
                }
                loopBase *= loopAdd + 1u
                loopAdd *= loopAdd
                loopCondition = loopCondition shr 1
            } while (loopCondition != 0u)

            return transformBase to transformAdd
        }
    }
}

internal fun hexToBytes(hex: String): ByteArray {
    require(hex.length % 2 == 0) { "Hex string must have an even length." }
    return ByteArray(hex.length / 2) { i ->
        hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}

internal fun ByteArray.reversedArray(): ByteArray =
    ByteArray(size) { this[size - 1 - it] }

private fun ByteArray.readULongBe(offset: Int): ULong =
    Buffer().write(this, offset, Long.SIZE_BYTES).readLong().toULong()
