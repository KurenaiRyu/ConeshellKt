package moe.kurenai.coneshell

import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import kotlin.test.Test
import kotlin.test.assertContentEquals

class ConeshellV3Test {
    @Test
    fun clientServerRoundtrip() {
        val keypair = Coneshell.generateKeyPair()
        val serverPrivateKey = keypair.private as X25519PrivateKeyParameters
        val serverPublicKey = keypair.public as X25519PublicKeyParameters
        val message = "ConeshellTestMessage".encodeToByteArray()
        val coneshell = ConeshellV3(randomBytes(16), randomBytes(20), serverPublicKey)
        val encrypted = coneshell.encryptRequestMessage(message)
        val decrypted = coneshell.decryptRequestMessage(encrypted.encrypted, serverPrivateKey)
        assertContentEquals(encrypted.secret, decrypted.secret)
        assertContentEquals(message, decrypted.message)
    }

    @Test
    fun serverClientRoundtrip() {
        val secret = randomBytes(32)
        val message = "ConeshellTestMessage".encodeToByteArray()
        val coneshell = ConeshellV3(randomBytes(16), randomBytes(20))
        assertContentEquals(message, coneshell.decryptResponseMessage(coneshell.encryptResponseMessage(message, secret), secret))
    }

    @Test
    fun compressedRoundtrips() {
        val keypair = Coneshell.generateKeyPair()
        val serverPrivateKey = keypair.private as X25519PrivateKeyParameters
        val serverPublicKey = keypair.public as X25519PublicKeyParameters
        val message = "ConeshellTestMessage".encodeToByteArray()
        val coneshell = ConeshellV3(randomBytes(16), randomBytes(20), serverPublicKey)
        val encrypted = coneshell.encryptRequestMessage(message, shouldCompress = true)
        assertContentEquals(message, coneshell.decryptRequestMessage(encrypted.encrypted, serverPrivateKey).message)

        val secret = randomBytes(32)
        assertContentEquals(message, coneshell.decryptResponseMessage(coneshell.encryptResponseMessage(message, secret, true), secret))
    }
}

internal fun randomBytes(size: Int): ByteArray = ByteArray(size).also { secureRandom.nextBytes(it) }
