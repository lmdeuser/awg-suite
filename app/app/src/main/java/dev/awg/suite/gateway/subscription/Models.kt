package dev.awg.suite.gateway.subscription

data class X25519KeyPair(val privateKey: ByteArray, val publicKey: String)
data class SubscriptionCountry(
    val code: String,
    val name: String,
    val protocols: List<String>,
    val codeL10n: String = "",
)

data class IssuedConfigSlot(
    val installationUuid: String,
    val osVersion: String = "",
    val serverCountryCode: String = "",
    val sourceType: String = "gateway_account",
    val lastDownloaded: String = "",
    val workerLastUpdated: String = "",
)

data class SupportInfo(
    val telegram: String = "",
    val email: String = "",
    val billingEmail: String = "",
    val website: String = "",
)

data class SubscriptionAccountInfo(
    val activeDevices: Int,
    val maxDevices: Int,
    val publicKeyExpiresAt: String,
    val subscriptionEndDate: String = "",
    val subscriptionExpiredByServer: Boolean = false,
    val isInAppPurchase: Boolean = false,
    val isRenewalAvailable: Boolean = false,
    val subscriptionDescription: String = "",
    val availableCountries: List<SubscriptionCountry> = emptyList(),
    val issuedConfigs: List<IssuedConfigSlot> = emptyList(),
    val supportInfo: SupportInfo = SupportInfo(),
    val hasCountriesField: Boolean = false,
)
data class SubscriptionAuth(
    val apiKey: String = "",
    val userCountryCode: String = "",
    val serviceType: String = "amnezia-premium",
    val isTestPurchase: Boolean = false,
)

data class SubscriptionKeyInfo(
    val name: String,
    val description: String,
    val serviceType: String,
    val serviceProtocol: String,
    val userCountryCode: String,
    val apiKey: String,
    val vpnKey: String,
)

data class SubscriptionGatewayInfo(
    val rawJson: String,
    val expiresAt: String = "",
    val subscriptionStatus: String = "",
)

data class CaptchaChallenge(val id: String, val image: String, val hint: String = "")
data class CaptchaSolution(val captchaId: String, val answer: String)

enum class ConfigErrorKind {
    TRANSPORT,
    RATE_LIMITED,
    SUBSCRIPTION_EXPIRED,
    UPDATE_REQUIRED,
    VALIDATION,
    PARSE,
    STALE_CAPTCHA,
}

sealed interface ConfigResult
data class ConfigSuccess(
    val rawConfig: String,
    val publicKeyExpiresAt: String = "",
    val uapiConfig: String = "",
    val dns1: String = "",
    val dns2: String = "",
    val hostName: String = "",
    val description: String = "",
    val serviceInfoJson: String = "",
) : ConfigResult
data class ConfigCaptchaRequired(val challenge: CaptchaChallenge) : ConfigResult
data class ConfigFailure(
    val kind: ConfigErrorKind,
    val retryAfterSec: Int = 0,
    val message: String = "",
) : ConfigResult
object ConfigNotNeeded : ConfigResult
