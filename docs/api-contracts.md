# API contracts

Every Android/NDK call used by the app is listed here with its SDK/NDK signature
before the code that uses it exists (SPEC 19.1 rule 2). A call absent from this
file is a review reject. Proprietary Google Play Services (`com.google.android.gms`),
Firebase, Crashlytics, and analytics SDKs are strictly prohibited. `verify` marks
entries still to be confirmed on the target unit (`<DEVICE_SERIAL>`) at M0-007.

## VpnService / Builder

| Call | API | verify |
|------|-----|--------|
| `Builder.addAddress(String, int)` | 14 | |
| `Builder.addAllowedApplication(String)` | 21 | |
| `Builder.addDisallowedApplication(String)` | 21 | |
| `Builder.addDnsServer(String)` | 14 | |
| `Builder.addRoute(String, int)` | 14 | |
| `Builder.establish()` | 14 | |
| `Builder.excludeRoute(IpPrefix)` | 33 | |
| `Builder.setBlocking(boolean)` | 21 | |
| `Builder.setMtu(int)` | 14 | |
| `Builder.setSession(String)` | 14 | |
| `IpPrefix(InetAddress, int)` (`android.net.IpPrefix`) | 33 | |
| `VpnService.isAlwaysOn()` | 29 | |
| `VpnService.isLockdownEnabled()` | 29 | |
| `VpnService.prepare(Context)` | 14 | |
| `VpnService.protect(Socket)` / `protect(int)` | 14 | |
| `VpnService.setUnderlyingNetworks(Network[])` | 22 | |

## Connectivity

| Call | API | verify |
|------|-----|--------|
| `ConnectivityManager.getActiveNetwork()` | 23 | |
| `ConnectivityManager.getConnectionOwnerUid(int, InetSocketAddress, InetSocketAddress)` (verified live TUN UDP + TCP on <DEVICE_SERIAL>: owner_uid_tun=10466 == self) | 29 | |
| `ConnectivityManager.getLinkProperties(Network)` | 21 | |
| `LinkAddress.getAddress()` / `getPrefixLength()` (`android.net.LinkAddress`) | 21 | Dynamic local IP/subnet discovery for horizon evaluation |
| `LinkProperties.getInterfaceName()` / `getLinkAddresses()` / `getRoutes()` (`android.net.LinkProperties`) | 21 | Dynamic uplink discovery for horizon evaluation |
| `RouteInfo.isDefaultRoute()` / `getGateway()` (`android.net.RouteInfo`) | 21 | Dynamic default gateway discovery for horizon evaluation |
| `ConnectivityManager.registerDefaultNetworkCallback(NetworkCallback)` | 24 | |
| `ConnectivityManager.registerNetworkCallback(NetworkRequest, NetworkCallback)` | 21 | |
| `ConnectivityManager.unregisterNetworkCallback(NetworkCallback)` | 21 | |
| `Network.bindSocket(Socket)` / `bindSocket(DatagramSocket)` | 23 | |
| `Network.getNetworkHandle()` (`android.net.Network`) | 23 | |
| `Network.openConnection(URL)` (`android.net.Network`) | 21 | HTTPS feed and RU CIDR fetch on active/physical network |
| `HttpsURLConnection` (`javax.net.ssl.HttpsURLConnection`) | 1 | System-verified TLS fetch for AdGuard feeds and ipdeny RU zone |
| `URL` (`java.net.URL`) | 1 | Feed URL parsing for HTTPS updates |
| `NetworkCapabilities.NET_CAPABILITY_INTERNET` / `NET_CAPABILITY_NOT_VPN` / `NET_CAPABILITY_VALIDATED` (`android.net.NetworkCapabilities`) | 21 | |
| `NetworkCapabilities.hasTransport(int)` / `TRANSPORT_WIFI` / `TRANSPORT_CELLULAR` / `TRANSPORT_ETHERNET` (`android.net.NetworkCapabilities`) | 21 | |
| `NetworkRequest` / `NetworkRequest.Builder` (`android.net.NetworkRequest`) | 21 | |
| `OsConstants.IPPROTO_TCP` (`android.system.OsConstants`) | 21 | |
| `OsConstants.IPPROTO_UDP` (`android.system.OsConstants`) | 21 | Live TUN UDP flow owner UID probe (M3-004) |

## Location (SPEC 12, pure AOSP only)

| Call | API | verify |
|------|-----|--------|
| `Location.isMock()` (read-only status check) | 31 | |
| `Location.setAccuracy(float)` / `setAltitude(double)` / `setSpeed(float)` / `setBearing(float)` | 1 | |
| `Location.setVerticalAccuracyMeters(float)` / `setSpeedAccuracyMetersPerSecond(float)` / `setBearingAccuracyDegrees(float)` | 26 | Realistic accuracy fields for mock GPS |
| `Location.setElapsedRealtimeNanos(long)` | 17 | |
| `Location.setExtras(Bundle)` | 1 | |
| `LocationManager.addTestProvider(String, ProviderProperties)` | 31 | |
| `LocationManager.addTestProvider(String, boolean, boolean, boolean, boolean, boolean, boolean, boolean, int, int)` | 1 | API 29-30 fallback before `ProviderProperties` |
| `LocationManager.removeTestProvider(String)` | 3 | |
| `LocationManager.setTestProviderEnabled(String, boolean)` | 3 | |
| `LocationManager.setTestProviderLocation(String, Location)` | 3 | |
| `ProviderProperties.Builder` | 31 | |
| `SystemClock.elapsedRealtimeNanos()` (`android.os.SystemClock`) | 17 | |
| `LocationManager.FUSED_PROVIDER` / `NETWORK_PROVIDER` / `GPS_PROVIDER` | 31 | Multi-provider Fake GPS sync |

## KeyStore & Crypto (replaces deprecated EncryptedFile)

| Call | API | verify |
|------|-----|--------|
| `Cipher.getInstance("AES/GCM/NoPadding")` | 23 | |
| `GCMParameterSpec(int, byte[])` (`javax.crypto.spec.GCMParameterSpec`) | 19 | |
| `KeyGenParameterSpec.Builder(String, int)` | 23 | |
| `KeyGenParameterSpec.Builder.setBlockModes(String...)` | 23 | |
| `KeyGenParameterSpec.Builder.setEncryptionPaddings(String...)` | 23 | |
| `KeyGenParameterSpec.Builder.setIsStrongBoxBacked(boolean)` (TEE fallback) | 28 | |
| `KeyGenParameterSpec.Builder.setKeySize(int)` | 23 | |
| `KeyGenParameterSpec.Builder.setUnlockedDeviceRequired(boolean)` | 28 | |
| `KeyGenerator.getInstance("AES", "AndroidKeyStore")` | 23 | |
| `KeyProperties` (`android.security.keystore.KeyProperties`) | 23 | |
| `KeyStore.getInstance("AndroidKeyStore")` | 18 | |
| `SecretKey` (`javax.crypto.SecretKey`) | 1 | |
| `StrongBoxUnavailableException` (`android.security.keystore.StrongBoxUnavailableException`) | 28 | |

## Storage / POSIX

| Call | API | verify |
|------|-----|--------|
| `Base64.getDecoder()` (`java.util.Base64`) | 26 | Gateway PEM validation and strict Captcha decode |
| `GZIPInputStream` (`java.util.zip.GZIPInputStream`) | 1 | Decompress bundled `adblock-sdns.gz` and gzipped HTTPS feeds |
| `URI(String)` (`java.net.URI`) | 1 | Gateway and S3 endpoint validation |
| `Instant.parse(CharSequence)` (`java.time.Instant`) | 26 | Subscription key expiry checks |
| `Os.chmod(String, int)` (`android.system.Os`) | 21 | |
| `Os.rename(String, String)` (`android.system.Os`) | 21 | |
| `OsConstants.S_IRUSR` / `S_IWUSR` / `S_IRWXU` (`android.system.OsConstants`) | 21 | |
| `ParcelFileDescriptor.detachFd()` (`android.os.ParcelFileDescriptor`) | 12 | |

## Foreground service & Quick Settings

| Call | API | verify |
|------|-----|--------|
| `Context.startForegroundService(Intent)` (`android.content.Context`) | 26 | |
| `Manifest.permission.BIND_QUICK_SETTINGS_TILE` | 24 | |
| `Manifest.permission.FOREGROUND_SERVICE_SPECIAL_USE` | 34 | |
| `ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE` | 34 | |
| `Tile` (`android.service.quicksettings.Tile`) | 24 | |
| `TileService` (`android.service.quicksettings.TileService`) | 24 | |
| `TileService.getQsTile()` / `Tile.updateTile()` | 24 | |
| `TileService.requestListeningState(Context, ComponentName)` | 24 | |
| `Manifest.permission.RECEIVE_BOOT_COMPLETED` | 1 | |
| `Manifest.permission.QUERY_ALL_PACKAGES` | 30 | Enumerate installed apps for split-tunnel routing (SPEC 8.2) |
| `manifest android:foregroundServiceType="specialUse"` with `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` | 34 | |
| `NotificationChannel` (`android.app.NotificationChannel`) | 26 | |
| `NotificationManager` (`android.app.NotificationManager`) | 1 | |
| `PendingIntent` (`android.app.PendingIntent`) | 1 | |
| `startForeground(int, Notification)` | 5 | API 29-33 fallback before `FOREGROUND_SERVICE_TYPE_SPECIAL_USE` |
| `startForeground(int, Notification, int foregroundServiceType)` | 29 | |

## App / Activity / Lifecycle

| Call | API | verify |
|------|-----|--------|
| `Activity` (`android.app.Activity`) | 1 | |
| `ActivityManager` / `isLowRamDevice()` / `getMemoryInfo(ActivityManager.MemoryInfo)` (`android.app.ActivityManager`) | 19 | Auto-select compact Unbound cache on <= 3 GiB RAM devices |
| `ApplicationInfo` (`android.content.pm.ApplicationInfo`) | 1 | |
| `BroadcastReceiver` (`android.content.BroadcastReceiver`) | 1 | |
| `BroadcastReceiver.setResultCode(int)` | 1 | Ordered debug self-test result |
| `BroadcastReceiver.isOrderedBroadcast()` | 1 | Debug self-test result channel |
| `Build` (`android.os.Build`) | 1 | |
| `Bundle` (`android.os.Bundle`) | 1 | |
| `ComponentName` (`android.content.ComponentName`) | 1 | |
| `Configuration` (`android.content.res.Configuration`) | 1 | |
| `Context` (`android.content.Context`) | 1 | |
| `Context.checkSelfPermission(String)` (`android.content.Context`) | 23 | Runtime CAMERA permission check for QR scanner |
| `Context.createConfigurationContext(Configuration)` (`android.content.Context`) | 17 | Per-app locale override |
| `Handler` (`android.os.Handler`) | 1 | |
| `HandlerThread` (`android.os.HandlerThread`) | 1 | Background Camera2/QR decode looper thread |
| `IBinder` (`android.os.IBinder`) | 1 | |
| `Intent` (`android.content.Intent`) | 1 | |
| `Intent.ACTION_BOOT_COMPLETED` (`android.content.Intent`) | 1 | |
| `Intent.ACTION_MY_PACKAGE_REPLACED` (`android.content.Intent`) | 12 | Restore VPN or Kill Switch after in-place app upgrade |
| `Settings.ACTION_WIRELESS_SETTINGS` (`android.provider.Settings`) | 1 | One-tap jump to Android Private DNS / network settings |
| `Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS` (`android.provider.Settings`) | 3 | Guided jump to Developer options for Fake GPS mock-location app selection |
| `Settings.ACTION_DEVICE_INFO_SETTINGS` (`android.provider.Settings`) | 8 | Guided jump to About phone when Developer options are disabled |
| `Settings.ACTION_SETTINGS` (`android.provider.Settings`) | 1 | Fallback when device OEM hides specific settings intent |
| `Settings.Global.getInt(ContentResolver, String, int)` (`android.provider.Settings`) | 17 | Read `DEVELOPMENT_SETTINGS_ENABLED` for Fake GPS guided setup |
| `AppOpsManager.unsafeCheckOpNoThrow(String, int, String)` (`android.app.AppOpsManager`) | 29 | Read-only live sync of `OPSTR_MOCK_LOCATION` state with Android |
| `Intent.getParcelableExtra(String)` (`android.content.Intent`) | 1 | API 29-32 fallback before typed `getParcelableExtra(String, Class)` |
| `Intent.getParcelableExtra(String, Class)` (`android.content.Intent`) | 33 | Typed parcelable extraction for `ResultReceiver` on API 33+ |
| `LocaleList` (`android.os.LocaleList`) | 24 | |
| `Log` (`android.util.Log`) | 1 | |
| `Looper` (`android.os.Looper`) | 1 | |
| `PackageInfo` / `PackageManager` (`android.content.pm.PackageManager`) | 1 | |
| `Process` (`android.os.Process`) | 1 | |
| `R.drawable.stat_sys_warning` (`android.R.drawable.stat_sys_warning`) | 1 | |
| `ResultReceiver` (`android.os.ResultReceiver`) | 1 | |
| `SystemClock` (`android.os.SystemClock`) | 1 | `uptimeMillis()` monotonic vsync animation clock |
| `TextView` (`android.widget.TextView`) | 1 | |

## Captcha UI

| Call | API | verify |
|------|-----|--------|
| `Activity.requestPermissions(String[], int)` | 23 | Request CAMERA permission for live QR scanner |
| `Activity.setResult(int, Intent)` / `finish()` | 1 | |
| `BitmapFactory.Options` / `inJustDecodeBounds` / bounded `decodeByteArray(byte[], int, int[, Options])` | 1 | PNG bounds before allocation |
| `Resources.getDisplayMetrics()` (`android.content.res.Resources`) | 1 | Captcha dimensions in dp |
| `Button` (`android.widget.Button`) | 1 | |
| `Color` (`android.graphics.Color`) | 1 | |
| `EditText` (`android.widget.EditText`) | 1 | |
| `FrameLayout` (`android.widget.FrameLayout`) | 1 | |
| `ImageView` (`android.widget.ImageView`) | 1 | |
| `InputType` (`android.text.InputType`) | 1 | |
| `Intent.getStringExtra(String)` / `putExtra(String, String)` | 1 | Captcha ID, image and answer |
| `LinearLayout` (`android.widget.LinearLayout`) | 1 | |
| `ScrollView` (`android.widget.ScrollView`) | 1 | |
| `TextView.setAllCaps(boolean)` | 14 | Preserve mixed-case button labels |
| `Typeface` (`android.graphics.Typeface`) | 1 | |
| `View` / `ViewGroup.LayoutParams` | 1 | |
| `View.setForceDarkAllowed(boolean)` (`android.view.View`) | 29 | Disable OEM Force Dark inversion on pure-AMOLED views |
| `View.setStateDescription(CharSequence)` (`android.view.View`) | 30 | Accessible power button state description on API 30+ |
| `WebSettings` JavaScript/content/file/network flags | 17 | Offline SVG; network and content access disabled |
| `WebView.loadDataWithBaseURL` / `destroy()` | 1 | Inline validated SVG only |
| `WebViewClient.shouldOverrideUrlLoading(WebView, String)` | 1 | Blocks all navigation |
| `Window.statusBarColor` / `navigationBarColor` | 21 | AMOLED Captcha background |

## AMOLED UI

| Call | API | verify |
|------|-----|--------|
| `ValueAnimator` (`android.animation.ValueAnimator`) | 11 | |
| `LinearInterpolator` (`android.view.animation.LinearInterpolator`) | 1 | |
| `Canvas` (`android.graphics.Canvas`) | 1 | |
| `DashPathEffect` (`android.graphics.DashPathEffect`) | 1 | |
| `LinearGradient` (`android.graphics.LinearGradient`) | 1 | |
| `Paint` (`android.graphics.Paint`) | 1 | |
| `Path` (`android.graphics.Path`) | 1 | |
| `RadialGradient` (`android.graphics.RadialGradient`) | 1 | |
| `RectF` (`android.graphics.RectF`) | 1 | |
| `Shader` (`android.graphics.Shader`) | 1 | |
| `Drawable` (`android.graphics.drawable.Drawable`) | 1 | |
| `ColorFilter` (`android.graphics.ColorFilter`) | 1 | Custom drawable alpha/color-filter contract |
| `PixelFormat` (`android.graphics.PixelFormat`) | 1 | Custom drawable translucency contract |
| `GradientDrawable` (`android.graphics.drawable.GradientDrawable`) | 1 | |
| `SharedPreferences` (`Context.getSharedPreferences(String, int)`) | 1 | |
| `Settings.Global.getFloat(ContentResolver, String, float)` (`android.provider.Settings`) | 17 | |
| `Settings.Global.getString(ContentResolver, String)` (`android.provider.Settings`) | 17 | Read `private_dns_mode` in network audit |
| `Settings.Secure.getString(ContentResolver, String)` (`android.provider.Settings`) | 1 | Read `always_on_vpn_app` for BootReceiver and kill-switch sync |
| `Settings.Secure.getInt(ContentResolver, String, int)` (`android.provider.Settings`) | 17 | Read `always_on_vpn_lockdown` for kill-switch sync |
| `Settings.Secure.putString(ContentResolver, String, String)` (`android.provider.Settings`) | 1 | Sync `always_on_vpn_app` (requires WRITE_SECURE_SETTINGS) |
| `Settings.Secure.putInt(ContentResolver, String, int)` (`android.provider.Settings`) | 1 | Sync `always_on_vpn_lockdown` (requires WRITE_SECURE_SETTINGS) |
| `Editable` (`android.text.Editable`) / `TextWatcher` (`android.text.TextWatcher`) | 1 | |
| `Display` (`android.view.Display`) | 1 | Read display rotation for Camera2 preview transform |
| `Context.getDisplay()` / `Activity.getDisplay()` (`android.content.Context`) | 30 | Display rotation lookup on API 30+ |
| `DisplayManager` (`android.hardware.display.DisplayManager`) | 17 | Listen for 180-degree display rotation in QR scanner |
| `Gravity` (`android.view.Gravity`) | 1 | |
| `MotionEvent` (`android.view.MotionEvent`) | 1 | |
| `WindowInsets` (`android.view.WindowInsets`) / `WindowInsetsController` (`android.view.WindowInsetsController`) | 30 | |
| `WindowInsets.getSystemWindowInsetLeft()` / `Top` / `Right` / `Bottom` (`android.view.WindowInsets`) | 20 | API 29 fallback before `WindowInsets.Type.systemBars()` |
| `WindowManager.getDefaultDisplay()` (`android.view.WindowManager`) | 1 | API 29 fallback before `Activity.getDisplay()` |
| `HorizontalScrollView` (`android.widget.HorizontalScrollView`) | 1 | |
| `PopupMenu` (`android.widget.PopupMenu`) | 11 | |
| `Space` (`android.widget.Space`) | 14 | |
| `Switch` (`android.widget.Switch`) | 14 | |
| `TypedValue` (`android.util.TypedValue`) | 1 | |
| `TextUtils` (`android.text.TextUtils`) | 1 | |
| `AlertDialog` (`android.app.AlertDialog`) | 1 | |
| `CheckBox` (`android.widget.CheckBox`) | 1 | |
| `ColorStateList` (`android.content.res.ColorStateList`) | 1 | |
| `android.R.attr.state_checked` | 1 | Checked/unchecked ColorStateList for AMOLED switches |
| `ProgressBar` (`android.widget.ProgressBar`) | 1 | |
| `RadioButton` / `RadioGroup` (`android.widget.RadioGroup`) | 1 | |
| `TextView.setTextIsSelectable(boolean)` (`android.widget.TextView`) | 11 | |
| `Toast` (`android.widget.Toast`) | 1 | |

## Intents / Media / Clipboard

| Call | API | verify |
|------|-----|--------|
| `BitmapFactory.decodeStream(...)` (`android.graphics.BitmapFactory`) | 1 | Bounded QR image decoding from picker stream |
| `CameraCaptureSession` (`android.hardware.camera2.CameraCaptureSession`) | 21 | Repeating YUV preview and QR analysis session |
| `CameraCharacteristics` (`android.hardware.camera2.CameraCharacteristics`) | 21 | Lens facing, sensor orientation, flash, stream map |
| `CameraDevice` (`android.hardware.camera2.CameraDevice`) | 21 | Camera2 device handle for live QR scanner |
| `CameraManager` (`android.hardware.camera2.CameraManager`) | 21 | Enumerate and open camera for live QR scanner |
| `CaptureRequest` (`android.hardware.camera2.CaptureRequest`) | 21 | Continuous AF and optional torch mode |
| `ClipData` (`android.content.ClipData`) | 1 | Copy/share `vpn://` URI and `.conf` text |
| `ClipboardManager` (`android.content.ClipboardManager`) | 1 | Import `vpn://` or `.conf` from clipboard |
| `ContentResolver.openInputStream(Uri)` (`android.content.ContentResolver`) | 1 | Bounded read of picked config/QR stream |
| `Image` (`android.media.Image`) | 19 | YUV_420_888 Y-plane luma buffer access |
| `ImageFormat` (`android.graphics.ImageFormat`) | 8 | `ImageFormat.YUV_420_888` for QR analysis |
| `ImageReader` (`android.media.ImageReader`) | 19 | 2-frame YUV_420_888 reader for C++ quirc decode |
| `Intent.ACTION_CREATE_DOCUMENT` / `Intent.ACTION_SEND` / `Intent.createChooser` (`android.content.Intent`) | 19 | Export `.conf` file and share key URI |
| `Intent.ACTION_VIEW` / `Intent.ACTION_OPEN_DOCUMENT` (`android.content.Intent`) | 1 | Deep links (`vpn://`) and `.vpn`/`.conf`/QR picker |
| `Manifest.permission.CAMERA` (`android.Manifest`) | 23 | Runtime permission for live QR code camera scanner |
| `Matrix` (`android.graphics.Matrix`) | 1 | Center-crop aspect transform on `TextureView` |
| `StreamConfigurationMap` (`android.hardware.camera2.params.StreamConfigurationMap`) | 21 | Select Camera2 preview and YUV sizes |
| `Size` (`android.util.Size`) | 21 | Camera2 preview and YUV frame dimensions |
| `Surface` (`android.view.Surface`) | 14 | `TextureView` preview target surface |
| `SurfaceTexture` (`android.graphics.SurfaceTexture`) | 11 | `TextureView.SurfaceTextureListener` backing texture |
| `TextureView` (`android.view.TextureView`) | 14 | Live camera viewfinder inside `QrScannerActivity` |
| `Uri` (`android.net.Uri`) | 1 | |

## JNI (`awgcore`)

| Call | API | verify |
|------|-----|--------|
| `nativeAbiVersion()` (`AWG_JNI(nativeAbiVersion)`) | 33 | |
| `nativeAdblockProbeJson(String, String, String, long)` (`AWG_JNI(nativeAdblockProbeJson)`) | 33 | Runs live blocked-vs-control DNS probe through `FilteredAsyncResolver` and evaluates verdict |
| `nativePolicyReplay()` (`AWG_JNI(nativePolicyReplay)`) | 33 | ASan only, returns T29 count and pinned digest |
| `BroadcastReceiver.setResultData(String)` | 33 | Ordered debug self-test result |
| `nativeAwgCreateSession(String, long)` (`AWG_JNI(nativeAwgCreateSession)`) | 33 | |
| `nativeAwgProbeSendPayload(String, long)` (`AWG_JNI(nativeAwgProbeSendPayload)`) | 33 | |
| `nativeAwgTeardown()` (`AWG_JNI(nativeAwgTeardown)`) | 33 | |
| `nativeAwgWatchdogSelfTest(String, String)` (`AWG_JNI(nativeAwgWatchdogSelfTest)`) | 33 | |
| `nativeAwgWatchdogStatusJson()` (`AWG_JNI(nativeAwgWatchdogStatusJson)`) | 33 | |
| `nativeBuildPremiumV2VpnKey(String, String, String, String, String, String)` (`AWG_JNI(nativeBuildPremiumV2VpnKey)`) | 33 | Encodes Premium v2 `vpn://` key via C++ `build_premium_v2_vpn_key` or null |
| `nativeCtrlAuditJson(boolean, boolean)` (`AWG_JNI(nativeCtrlAuditJson)`) | 33 | Runs C++ `core/ctrl` read-only audit against live policy and resolver state |
| `nativeCtrlExplainJson(String, int, int, int)` (`AWG_JNI(nativeCtrlExplainJson)`) | 33 | Runs C++ `core/ctrl` canonical 13-step explain and DNS path JSON |
| `nativePolicyApplyFiles(String, String, String, String, String, boolean, boolean, boolean, String)` (`AWG_JNI(nativePolicyApplyFiles)`) | 33 | Parses `policy.conf`, `direct-exceptions.conf`, `app-split.conf`, `split_routes` into live `PolicyEngine` |
| `nativeX25519PrivateKey()` (`AWG_JNI(nativeX25519PrivateKey)`) | 33 | Returns zeroizable private key bytes |
| `nativeX25519PublicKey(byte[])` (`AWG_JNI(nativeX25519PublicKey)`) | 33 | Derives public key and clears native copy |
| `nativeExtractGatewayConfig(String, String, String, String)` (`AWG_JNI(nativeExtractGatewayConfig)`) | 33 | Extracts `uapi`, `raw_conf`, `dns1`, `dns2`, `service_info` JSON from Gateway `v1/config` response |
| `nativeFeedValidate(String, long)` (`AWG_JNI(nativeFeedValidate)`) | 33 | Validates adblock list rules and shrink ratio via C++ FeedLoader |
| `nativeFilterClear()` (`AWG_JNI(nativeFilterClear)`) | 33 | Clears volatile native RAM DNS query log and block counters |
| `nativeFilterConfigure(boolean, boolean, String, String, String)` (`AWG_JNI(nativeFilterConfigure)`) | 33 | Loads DnsFilterEngine rules in native C++ RAM and sets filter toggles |
| `nativeFilterLogJson(int)` (`AWG_JNI(nativeFilterLogJson)`) | 33 | Returns volatile native RAM DNS query ring buffer entries JSON |
| `nativeFilterStatsJson()` (`AWG_JNI(nativeFilterStatsJson)`) | 33 | Returns volatile native RAM DNS filter counters and 24h block counts JSON |
| `nativeGatewayClose(long)` (`AWG_JNI(nativeGatewayClose)`) | 33 | Cancels active Gateway requests |
| `nativeGatewayCreate(String, long)` (`AWG_JNI(nativeGatewayCreate)`) | 33 | Requires a real VpnService protector |
| `nativeGatewayExportState(long)` (`AWG_JNI(nativeGatewayExportState)`) | 33 | Opaque proxy state for AndroidKeyStore |
| `nativeGatewayImportState(long, String)` (`AWG_JNI(nativeGatewayImportState)`) | 33 | |
| `nativeGatewayPost(long, String, String, String)` (`AWG_JNI(nativeGatewayPost)`) | 33 | Blocking call; use off the UI thread |
| `nativeGatewayTransportSelfTest(long)` (`AWG_JNI(nativeGatewayTransportSelfTest)`) | 33 | Loopback only; reports real protected fd count |
| `nativeHealthCheck()` (`AWG_JNI(nativeHealthCheck)`) | 33 | |
| `nativeHorizonEvaluateJson(String, String, long, boolean, int)` (`AWG_JNI(nativeHorizonEvaluateJson)`) | 33 | Evaluates `horizons.d` profiles against live uplinks via real CERT_NONE TLS SPKI probe and 60s DoT recheck |
| `nativeHorizonProbe(int, long, boolean)` (`AWG_JNI(nativeHorizonProbe)`) | 33 | Runs C++ HorizonMonitor trust probe and updates home bypass flag |
| `nativeHorizonStatusJson()` (`AWG_JNI(nativeHorizonStatusJson)`) | 33 | Returns latest horizon evaluation and home-gateway DoT fallback status JSON |
| `nativePauseResumeJson()` (`AWG_JNI(nativePauseResumeJson)`) | 33 | Cancels active pause TTL lease and clears direct passthrough override |
| `nativePauseStartJson(int)` (`AWG_JNI(nativePauseStartJson)`) | 33 | Starts bounded monotonic pause TTL lease and enables lockdown-safe direct passthrough |
| `nativePauseStatusJson()` (`AWG_JNI(nativePauseStatusJson)`) | 33 | Returns current pause lease status and remaining TTL seconds |
| `nativePolicySetFirewallJson(String, String)` (`AWG_JNI(nativePolicySetFirewallJson)`) | 33 | Loads L4 per-app Wi-Fi/cellular firewall rules and active transport into `MutablePolicyDecider` |
| `nativePolicySetTransport(String)` (`AWG_JNI(nativePolicySetTransport)`) | 33 | Updates active transport (`wifi`/`cellular`/`other`) for L4 per-app firewall enforcement |
| `nativeImportProfile(String, String)` (`AWG_JNI(nativeImportProfile)`) | 33 | Peer count or -1 on invalid input |
| `nativeDecodeQrLuma(byte[], int, int, int)` (`AWG_JNI(nativeDecodeQrLuma)`) | 33 | Strided 8-bit Y-plane luma QR decode via C++ quirc (normal + inverted polarity), UTF-8 bytes or null |
| `nativeDecodeQrRgba(byte[], int, int)` (`AWG_JNI(nativeDecodeQrRgba)`) | 33 | UTF-8 bytes or null |
| `nativeDecodeVpnUri(String)` (`AWG_JNI(nativeDecodeVpnUri)`) | 33 | Decodes `vpn://` or scheme-less base64url payload to UTF-8 or null |
| `nativeNetstackStatsJson()` (`AWG_JNI(nativeNetstackStatsJson)`) | 33 | |
| `nativeOnNetworkChanged(long)` (`AWG_JNI(nativeOnNetworkChanged)`) | 33 | |
| `nativePolicyAutoDomainsJson()` (`AWG_JNI(nativePolicyAutoDomainsJson)`) | 33 | Returns JSON list of auto-discovered non-.ru RU domains |
| `nativePolicyConfigure(String)` (`AWG_JNI(nativePolicyConfigure)`) | 33 | Updates live C++ PolicyEngine routing rules (apps, domains, CIDRs, kill switch) |
| `nativePolicyExplain(String, int, int, int)` (`AWG_JNI(nativePolicyExplain)`) | 33 | Evaluates C++ PolicyEngine + DnsFilterEngine decision JSON |
| `nativePolicyLoadRuCidrs(byte[])` (`AWG_JNI(nativePolicyLoadRuCidrs)`) | 33 | Loads packed big-endian RU IPv4 intervals into native policy RAM |
| `nativePolicySetBlockClientDoh(boolean)` (`AWG_JNI(nativePolicySetBlockClientDoh)`) | 33 | Enables/disables blocking client DoH/DoQ :443 endpoints via DohEndpointSet |
| `nativeProbeLatenciesJson(String, long)` (`AWG_JNI(nativeProbeLatenciesJson)`) | 33 | Parallel non-blocking ICMP/TCP RTT probe over protect+net_handle |
| `nativeProbeSetSockNetwork(long)` (`AWG_JNI(nativeProbeSetSockNetwork)`) | 33 | |
| `nativeProfileToUapi(String, String)` (`AWG_JNI(nativeProfileToUapi)`) | 33 | Converts .conf/.vpn/vpn:// profile to UAPI or null |
| `nativeResolverInit(String, String, String, boolean, boolean)` (`AWG_JNI(nativeResolverInit)`) | 33 | |
| `nativeResolverQueryForTest(String, int, long, String, String)` (`AWG_JNI(nativeResolverQueryForTest)`) | 33 | |
| `nativeResolverResolveWire(byte[])` (`AWG_JNI(nativeResolverResolveWire)`) | 33 | |
| `nativeResolverShutdown()` (`AWG_JNI(nativeResolverShutdown)`) | 33 | |
| `nativeResolverStatusJson()` (`AWG_JNI(nativeResolverStatusJson)`) | 33 | |
| `nativeRuFeedPublishJson(String, String, String)` (`AWG_JNI(nativeRuFeedPublishJson)`) | 33 | Validates RU feed against all 8 gates, enforces merged >= 1000, atomically publishes and reloads live policy |
| `nativeRuFeedRollbackJson(String, String, String)` (`AWG_JNI(nativeRuFeedRollbackJson)`) | 33 | Restores RU prefix table from backup when current SHA-256 matches `expectedSha256` and reapplies `direct-exceptions.conf` |
| `nativeSelfHostedOp(String, long)` (`AWG_JNI(nativeSelfHostedOp)`) | 33 | Runs C++ Self-Hosted deployer/peer op over protected Go SSH |
| `nativeSetProtectCallback(Object)` (`AWG_JNI(nativeSetProtectCallback)`) | 33 | |
| `nativeSshExec(String, long)` (`AWG_JNI(nativeSshExec)`) | 33 | Executes protected SSH command via Go `awgbridge_ssh_exec` |
| `nativeTetherDetectLeftoversJson(String, String, String, String, int, int)` (`AWG_JNI(nativeTetherDetectLeftoversJson)`) | 33 | Scans `ip rule` and `iptables` mangle/nat/filter output for `awg_tether_v1` leftovers |
| `nativeTetherEvaluateJson(String, String, String, boolean, boolean, boolean, boolean, boolean)` (`AWG_JNI(nativeTetherEvaluateJson)`) | 33 | Evaluates `tether_mode` (`off`/`dns`/`full`), BPF offload risk, and lockdown matrix |
| `nativeTetherRootPlanJson(String, String, String, int, int, int)` (`AWG_JNI(nativeTetherRootPlanJson)`) | 33 | Builds validated root `install` or `remove` commands for full-tier tethering |
| `nativeTunnelStart(int, String, long, String)` (`AWG_JNI(nativeTunnelStart)`) | 33 | |
| `nativeTunnelStartStandby(int, long)` (`AWG_JNI(nativeTunnelStartStandby)`) | 33 | Starts lockdown-safe in-process direct passthrough TUN bridge without AWG tunnel |
| `nativeTunnelStop()` (`AWG_JNI(nativeTunnelStop)`) | 33 | |
| `nativeParsePhase2ProfileJson(String)` (`AWG_JNI(nativeParsePhase2ProfileJson)`) | 33 | Parses `vless://`, `ss://`, `trojan://`, or Xray JSON outbound to canonical JSON |
| `nativeParseSubscriptionPayloadJson(String, String)` (`AWG_JNI(nativeParseSubscriptionPayloadJson)`) | 33 | Validates HTTPS subscription URL and decodes subscription entries |
| `nativeXraySelfTestJson(long)` (`AWG_JNI(nativeXraySelfTestJson)`) | 33 | Runs protected loopback VLESS/Reality, Shadowsocks AEAD, and Trojan TLS self-test |
| `nativeDoubleVpnPlanJson(String, String, int, String, String)` (`AWG_JNI(nativeDoubleVpnPlanJson)`) | 33 | Plans 2-hop Double VPN inner MTU/MSS and dual-key isolation |
| `nativeDoubleVpnSelfTestJson(long)` (`AWG_JNI(nativeDoubleVpnSelfTestJson)`) | 33 | Runs protected in-process 2-hop chained Double VPN self-test |
| `nativeHttpsCaEnsureJson(String)` (`AWG_JNI(nativeHttpsCaEnsureJson)`) | 33 | Ensures or loads unique per-device `0600` HTTPS CA in `filesDir/https-ca` (never exports key) |
| `nativeHttpsCaReset(String)` (`AWG_JNI(nativeHttpsCaReset)`) | 33 | Securely wipes and removes local device HTTPS CA key/cert and RAM leaf cache |
| `nativeHttpsPolicyEvaluateJson(boolean, String, String, String)` (`AWG_JNI(nativeHttpsPolicyEvaluateJson)`) | 33 | Evaluates opt-in per-app HTTPS policy and built-in banking/pinned bypasses |
| `nativeHttpsMitmSelfTestJson(String)` (`AWG_JNI(nativeHttpsMitmSelfTestJson)`) | 33 | Runs isolated loopback HTTPS MITM self-test (403 block, CSS inject, banking splice, bad-cert fail-closed) |

## NDK (C/C++)

| Call | API | verify |
|------|-----|--------|
| `android_setsocknetwork(net_handle_t, int)` (`<android/multinetwork.h>`) | 23 | |
| `android_getaddrinfofornetwork(net_handle_t, const char *, const char *, const struct addrinfo *, struct addrinfo **)` (`<android/multinetwork.h>`) | 23 | |
| `compressBound`, `compress2` (`<zlib.h>`, system libz) | 33 | qCompress encoder, Z_OK required |
| `inflateInit`, `inflate`, `inflateEnd` (`<zlib.h>`, system libz) | 33 | Exact BE length, Z_STREAM_END, no trailing bytes |
| `poll(struct pollfd *, nfds_t, int)` (`<poll.h>`) | 21 | Parallel non-blocking ICMP/TCP latency probe wait |
| `strnlen(const char *, size_t)` (`<string.h>`) | 23 | Bounded C ABI input length before GoStringN |
| `sodium_init()` (`<sodium.h>`, libsodium 1.0.22) | 33 | X25519 library initialization |
| `crypto_box_keypair(pk, sk)` (`<sodium.h>`, libsodium 1.0.22) | 33 | Local X25519 key generation |
| `crypto_scalarmult_base(pk, sk)` (`<sodium.h>`, libsodium 1.0.22) | 33 | Public key derivation |
| `sodium_bin2base64` (`<sodium.h>`, libsodium 1.0.22) | 33 | WireGuard original Base64 encoding |
| `sodium_base642bin` (`<sodium.h>`, libsodium 1.0.22) | 33 | Strict 32-byte key decoding |
| `sodium_memzero` (`<sodium.h>`, libsodium 1.0.22) | 33 | Private key and temporary zeroization |

## Settings and appops (harness, SPEC 16)

| Key / op | Namespace |
|----------|-----------|
| `always_on_vpn_app` | `Settings.Secure` |
| `always_on_vpn_lockdown` | `Settings.Secure` |
| `android:mock_location` | appops |
| `animator_duration_scale` (`Settings.Global.ANIMATOR_DURATION_SCALE` / `getFloat`) | `Settings.Global` |
| `tether_offload_disabled` (`Settings.Global.getInt`) | `Settings.Global` |
| `ble_scan_always_enabled` | `Settings.Global` |
| `private_dns_mode` | `Settings.Global` |
| `transition_animation_scale` (`Settings.Global.TRANSITION_ANIMATION_SCALE` / `getFloat`) | `Settings.Global` |
| `wifi_scan_always_enabled` | `Settings.Global` |
| `window_animation_scale` (`Settings.Global.WINDOW_ANIMATION_SCALE` / `getFloat`) | `Settings.Global` |

## Rules

1. Never use a hidden API without listing it here as such.
2. Never add `com.google.android.gms:*`, Firebase, Crashlytics, or analytics SDKs.
3. One row per call; group by area; keep tables sorted.
4. Remove the `verify` marker only after the call is confirmed on the unit and
   the result is pasted into the ticket.
