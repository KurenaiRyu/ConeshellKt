package moe.kurenai.coneshell

import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import kotlin.test.Test
import kotlin.test.assertContentEquals

class ConeshellV2Test {
    @Test
    fun gameServerParsesMessage() {
        val serverPrivateKey = X25519PrivateKeyParameters(hexToBytes("2021883C819DB7E84496E9B5AEC6956C1ED7E442C7B0A2503C001EC8886CE94B"), 0)
        val coneshell = ConeshellV2(ByteArray(16))
        val encryptedMessage =
            hexToBytes("c0de0002897be23fdd8c3860e4b483339133194c5b01e34258ab799ba3eef3940139c15c4b36d0c15946492913982e940ca7d16ccb782a92ae")
        assertContentEquals(byteArrayOf(0x80.toByte()), coneshell.decryptRequestMessage(encryptedMessage, serverPrivateKey).message)
    }

    @Test
    fun gameServerParsesCompressedMessage() {
        val serverPrivateKey = X25519PrivateKeyParameters(hexToBytes("2021883C819DB7E84496E9B5AEC6956C1ED7E442C7B0A2503C001EC8886CE94B"), 0)
        val coneshell = ConeshellV2(ByteArray(16))
        val encryptedMessage =
            hexToBytes("c0de0002ba7441a419bc010c745c79362278860fc90306e49787b27dbb56fa62b921df061c113691b7e733adc380afecd8e78b9212a1ff05c07cebdc771d2962bdd1f597b04b82033266954660f9b4f44224533169")
        assertContentEquals("aaaabbbbaaaaccccddddeeeeaaaa".encodeToByteArray(), coneshell.decryptRequestMessage(encryptedMessage, serverPrivateKey).message)
    }

    @Test
    fun gameClientEncryptsMessage() {
        val clientPrivateKey = X25519PrivateKeyParameters(hexToBytes("1026cee8b3d3ba76f9db37a5df2a167edd33b6fada74b040e654e55ff40ac846"), 0)
        val serverPublicKey = X25519PublicKeyParameters(hexToBytes("d733a12a53e53153b1ffd8908d28e0e1be2f03b17d9d47deca8285070094d849"), 0)
        val coneshell = ConeshellV2(md5("fd1d8aa8adfa3a5b".encodeToByteArray()), serverPublicKey)
        val expected =
            hexToBytes("c0de000201c5b2d982fc599326159d2fa4697c95202bc3c264db33870a54bf38312ad20b4f1a1a98779e3cbdc5085707fc49abf10ba8c7e84f")
        assertContentEquals(expected, coneshell.encryptRequestMessage(byteArrayOf(0x80.toByte()), clientPrivateKey).encrypted)
    }

    @Test
    fun clientServerRoundtrip() {
        val keypair = Coneshell.generateKeyPair()
        val serverPrivateKey = keypair.private as X25519PrivateKeyParameters
        val serverPublicKey = keypair.public as X25519PublicKeyParameters
        val message = "ConeshellTestMessage".encodeToByteArray()
        val deviceUdid = ByteArray(16).also { secureRandom.nextBytes(it) }
        val coneshell = ConeshellV2(deviceUdid, serverPublicKey)
        val encrypted = coneshell.encryptRequestMessage(message)
        val decrypted = coneshell.decryptRequestMessage(encrypted.encrypted, serverPrivateKey)
        assertContentEquals(encrypted.secret, decrypted.secret)
        assertContentEquals(message, decrypted.message)
    }

    @Test
    fun serverClientRoundtrip() {
        val secret = ByteArray(32).also { secureRandom.nextBytes(it) }
        val message = "ConeshellTestMessage".encodeToByteArray()
        val coneshell = ConeshellV2(ByteArray(16).also { secureRandom.nextBytes(it) })
        assertContentEquals(message, coneshell.decryptResponseMessage(coneshell.encryptResponseMessage(message, secret), secret))
    }

    @Test
    fun compressedRoundtrips() {
        val keypair = Coneshell.generateKeyPair()
        val serverPrivateKey = keypair.private as X25519PrivateKeyParameters
        val serverPublicKey = keypair.public as X25519PublicKeyParameters
        val message = "ConeshellTestMessage".encodeToByteArray()
        val coneshell = ConeshellV2(ByteArray(16).also { secureRandom.nextBytes(it) }, serverPublicKey)
        val encrypted = coneshell.encryptRequestMessage(message, shouldCompress = true)
        assertContentEquals(message, coneshell.decryptRequestMessage(encrypted.encrypted, serverPrivateKey).message)

        val secret = ByteArray(32).also { secureRandom.nextBytes(it) }
        assertContentEquals(message, coneshell.decryptResponseMessage(coneshell.encryptResponseMessage(message, secret, true), secret))
    }
}
