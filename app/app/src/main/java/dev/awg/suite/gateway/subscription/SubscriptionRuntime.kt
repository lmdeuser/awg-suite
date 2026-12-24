package dev.awg.suite.gateway.subscription

import dev.awg.suite.AwgCoreBridge
import dev.awg.suite.gateway.GatewayConfig
import dev.awg.suite.gateway.GatewayConfigStore
import dev.awg.suite.gateway.GatewayTransport
import java.io.Closeable

class SubscriptionRuntime(
    val client: SubscriptionClient,
    private val transport: Closeable,
) : Closeable {
    override fun close() {
        try {
            transport.close()
        } finally {
            client.close()
        }
    }

    companion object {
        fun create(
            config: GatewayConfig,
            store: GatewayConfigStore,
            netHandle: Long,
            protector: Any,
            auth: SubscriptionAuth = SubscriptionAuth(),
        ): SubscriptionRuntime {
            val transport = GatewayTransport.create(config, netHandle, protector, store)
            val client = SubscriptionClient(
                post = transport::post,
                keyFactory = {
                    val privateKey = AwgCoreBridge.nativeX25519PrivateKey()
                        ?: throw IllegalStateException("X25519 generation failed")
                    val publicKey = AwgCoreBridge.nativeX25519PublicKey(privateKey)
                    if (publicKey == null) {
                        privateKey.fill(0)
                        throw IllegalStateException("X25519 public derivation failed")
                    }
                    X25519KeyPair(privateKey, publicKey)
                },
                auth = auth,
            )
            return SubscriptionRuntime(client, transport)
        }
    }
}
