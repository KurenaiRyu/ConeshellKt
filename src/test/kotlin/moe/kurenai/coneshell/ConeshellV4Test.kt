package moe.kurenai.coneshell

import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import kotlin.test.Test
import kotlin.test.assertContentEquals

class ConeshellV4Test {
    @Test
    fun clientServerRoundtrip() {
        val (coneshell, serverPrivateKey) = randomConeshell()
        val message = "ConeshellTestMessage".encodeToByteArray()
        val clientInfo = coneshell.encryptRequest(message)
        val serverInfo = coneshell.decryptRequest(clientInfo.data, serverPrivateKey)
        assertContentEquals(clientInfo.sharedSecret, serverInfo.sharedSecret)
        assertContentEquals(message, serverInfo.data)
    }

    @Test
    fun clientServerRoundtripWithAuthData() {
        val (coneshell, serverPrivateKey) = randomConeshell(addAuthData = true)
        val message = "ConeshellTestMessage".encodeToByteArray()
        val clientInfo = coneshell.encryptRequest(message)
        val serverInfo = coneshell.decryptRequest(clientInfo.data, serverPrivateKey) { authenticationData ->
            check(authenticationData[0] == 0x13.toByte())
            check(authenticationData[1] == 0x37.toByte())
            val nonce = authenticationData.copyOfRange(2, 0x12)
            check(md5(nonce).contentEquals(authenticationData.copyOfRange(0x12, authenticationData.size)))
            nonce
        }
        assertContentEquals(clientInfo.sharedSecret, serverInfo.sharedSecret)
        assertContentEquals(clientInfo.nonce, serverInfo.nonce)
        assertContentEquals(message, serverInfo.data)
    }

    @Test
    fun serverClientRoundtrip() {
        val (coneshell, _) = randomConeshell()
        val requestInfo = ConeshellV4.ConeshellRequestData(ByteArray(0), randomBytes(32), randomBytes(16))
        val message = "ConeshellTestMessage".encodeToByteArray()
        assertContentEquals(message, coneshell.decryptResponse(coneshell.encryptResponse(message, requestInfo), requestInfo))
    }

    @Test
    fun compressedServerClientRoundtrip() {
        val (coneshell, _) = randomConeshell()
        val requestInfo = ConeshellV4.ConeshellRequestData(ByteArray(0), randomBytes(32), randomBytes(16))
        val message = "ConeshellTestMessage".encodeToByteArray()
        assertContentEquals(message, coneshell.decryptResponse(coneshell.encryptResponse(message, requestInfo, true), requestInfo))
    }

    @Test
    fun bothRoundtripMessageExchange() {
        val (coneshell, serverPrivateKey) = randomConeshell()
        val request = "ClientTestRequest".encodeToByteArray()
        val response = "ServerTestResponse".encodeToByteArray()
        val encryptedRequestInfo = coneshell.encryptRequest(request)
        val decryptedRequestInfo = coneshell.decryptRequest(encryptedRequestInfo.data, serverPrivateKey)
        val encryptedResponse = coneshell.encryptResponse(response, decryptedRequestInfo)
        val decryptedResponse = coneshell.decryptResponse(encryptedResponse, encryptedRequestInfo)
        assertContentEquals(encryptedRequestInfo.sharedSecret, decryptedRequestInfo.sharedSecret)
        assertContentEquals(request, decryptedRequestInfo.data)
        assertContentEquals(response, decryptedResponse)
    }

    private fun randomConeshell(addAuthData: Boolean = false): Pair<ConeshellV4, X25519PrivateKeyParameters> {
        val keypair = Coneshell.generateKeyPair()
        val serverPrivateKey = keypair.private as X25519PrivateKeyParameters
        val serverPublicKey = keypair.public as X25519PublicKeyParameters
        val authInfo = if (addAuthData) authenticationData() else null
        return ConeshellV4(serverPublicKey, randomBytes(20), randomBytes(16), randomBytes(16), authInfo) to serverPrivateKey
    }

    private fun authenticationData(): ByteArray {
        val authInfo = ByteArray(0x32)
        authInfo[0] = 0x13
        authInfo[1] = 0x37
        val nonce = randomBytes(0x10)
        nonce.copyInto(authInfo, 2)
        md5(nonce).copyInto(authInfo, 0x12)
        nonce.copyInto(authInfo, 0x22)
        return authInfo
    }
}
