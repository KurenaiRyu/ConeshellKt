package moe.kurenai.coneshell

import net.jpountz.lz4.LZ4Factory
import okio.CipherSink
import org.bouncycastle.crypto.DefaultBufferedBlockCipher
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.modes.SICBlockCipher
import java.security.MessageDigest
import java.security.SecureRandom

internal val secureRandom: SecureRandom = SecureRandom()

internal fun md5(vararg blocks: ByteArray): ByteArray {
    val digest = MessageDigest.getInstance("MD5")
    for (block in blocks) {
        digest.update(block)
    }
    return digest.digest()
}

internal fun constantTimeEquals(left: ByteArray, right: ByteArray): Boolean =
    MessageDigest.isEqual(left, right)

internal object Lz4 {
    private val factory = LZ4Factory.fastestInstance()
    private val compressor = factory.fastCompressor()
    private val decompressor = factory.safeDecompressor()

    fun maxCompressedLength(length: Int): Int = compressor.maxCompressedLength(length)

    fun compress(data: ByteArray): ByteArray {
        val output = ByteArray(maxCompressedLength(data.size))
        val length = compressor.compress(data, 0, data.size, output, 0, output.size)
        return output.copyOf(length)
    }

    fun decompress(data: ByteArray, outputLength: Int): ByteArray {
        val output = ByteArray(outputLength)
        val written = decompressor.decompress(data, 0, data.size, output, 0, output.size)
        return output.copyOf(written)
    }
}
