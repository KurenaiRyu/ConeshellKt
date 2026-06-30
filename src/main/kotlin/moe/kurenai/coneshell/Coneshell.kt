package moe.kurenai.coneshell

import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.bouncycastle.crypto.BufferedBlockCipher
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.modes.SICBlockCipher
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.DefaultBufferedBlockCipher

abstract class Coneshell {
    companion object {
        internal const val SHARED_SECRET_LENGTH = 32
        internal const val DEVICE_UDID_LENGTH = 16

        @JvmStatic
        fun generateKeyPair(): AsymmetricCipherKeyPair {
            val generator = X25519KeyPairGenerator()
            generator.init(X25519KeyGenerationParameters(secureRandom))
            return generator.generateKeyPair()
        }

        internal fun aesCtrCrypt(message: ByteArray, key: ByteArray, iv: ByteArray): ByteArray {
            require(key.size == 16 || key.size == 32) { "The key must be 16 or 32 bytes in length." }
            require(iv.size == 16) { "The IV must be 16 bytes in length." }

            val cipher = DefaultBufferedBlockCipher(SICBlockCipher.newInstance(AESEngine.newInstance()))
            val output = ByteArray(cipher.getOutputSize(message.size))
            cipher.init(true, ParametersWithIV(KeyParameter(key), iv))
            val processed = cipher.processBytes(message, 0, message.size, output, 0)
            cipher.doFinal(output, processed)
            return output
        }

        internal fun generateSharedSecret(
            publicKey: X25519PublicKeyParameters,
            privateKey: X25519PrivateKeyParameters,
        ): ByteArray {
            val secret = ByteArray(X25519PrivateKeyParameters.SECRET_SIZE)
            privateKey.generateSecret(publicKey, secret, 0)
            return secret
        }
    }
}
