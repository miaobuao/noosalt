package spacekernel.host

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.OnNewIntentProvider
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import org.unifiedpush.android.connector.FailedReason
import org.unifiedpush.android.connector.MessagingReceiver
import org.unifiedpush.android.connector.UnifiedPush
import org.unifiedpush.android.connector.data.PushEndpoint
import org.unifiedpush.android.connector.data.PushMessage
import java.io.File
import java.lang.ref.WeakReference
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.LinkedHashSet

/**
 * BroadcastReceiver wired to the UnifiedPush Android connector (`org.unifiedpush.android:connector`).
 *
 * Handles incoming push deliveries completely headlessly without starting `MainActivity`,
 * loading WebView, or opening the local node database.
 */
@Suppress("DEPRECATION")
class UnifiedPushReceiver : MessagingReceiver() {
    override fun onNewEndpoint(context: Context, endpoint: PushEndpoint, instance: String) {
        UnifiedPushHelper.handleNewEndpoint(context, endpoint, instance)
    }

    override fun onMessage(context: Context, message: PushMessage, instance: String) {
        UnifiedPushHelper.handleMessage(context, message, instance)
    }

    override fun onUnregistered(context: Context, instance: String) {
        UnifiedPushHelper.handleUnregistered(context, instance)
    }

    override fun onRegistrationFailed(context: Context, reason: FailedReason, instance: String) {
        UnifiedPushHelper.handleRegistrationFailed(context, reason, instance)
    }

    override fun onTempUnavailable(context: Context, instance: String) {
        UnifiedPushHelper.handleTempUnavailable(context, instance)
    }
}

object UnifiedPushHelper {
    const val CHANNEL_ID_MESSAGES = "space_messages"
    const val EXTRA_ROUTE_REF = "spacekernel.host.EXTRA_ROUTE_REF"

    private const val PREFS_NAME = "spacekernel_push_state"
    private const val KEY_CONNECTION_TOKEN = "connection_token_v1"
    private const val KEY_ENDPOINT_URL = "endpoint_url"
    private const val KEY_P256DH = "endpoint_p256dh"
    private const val KEY_AUTH = "endpoint_auth"
    private const val KEY_USE_VAPID = "endpoint_use_vapid"
    private const val KEY_PENDING_ENDPOINT = "pending_endpoint_sync"
    private const val KEY_PENDING_UNREGISTERED = "pending_unregistered_sync"
    private const val KEY_SUBSCRIPTION_GEN = "subscription_gen_v1"
    private const val KEY_SEEN_PINS = "seen_pin_ids_v1"
    private const val KEY_PENDING_ROUTE = "pending_route_ref"

    private const val INSTANCE_PREFIX = "sk-up-"
    private const val CONNECTION_TOKEN_BYTES = 32
    private const val MAX_SEEN_PINS = 128
    private const val PREVIEW_RING_FILENAME = "push_preview_ring_v1.bin"

    private const val PUSH_FRAME_VERSION_V1: Byte = 0x01
    private const val PUSH_FRAME_KIND_TICKLE: Byte = 0x00
    private const val PUSH_FRAME_KIND_ENCRYPTED_HINT: Byte = 0x01
    private const val PUSH_BUCKET_TICKLE_BYTES = 256
    private const val PUSH_BUCKET_HINT_SMALL_BYTES = 512
    private const val PUSH_BUCKET_HINT_LARGE_BYTES = 1536
    private const val PUSH_TICKLE_HEADER_BYTES = 66
    private const val PUSH_HINT_HEADER_BYTES = 92
    private const val PUSH_AEAD_TAG_BYTES = 16
    private const val MAX_ROUTE_REF_BYTES = 128

    private const val DEFAULT_NOTIFICATION_TITLE = "Space"
    private const val DEFAULT_NOTIFICATION_BODY = "New message"
    private const val DISTRIBUTOR_LABEL = "Space notifications"
    private const val REQUEST_CODE_POST_NOTIFICATIONS = 41001

    private val lock = Any()
    private val secureRandom = SecureRandom()
    private val seenPinsCache = LinkedHashSet<String>()
    private var seenPinsLoaded = false

    @Volatile
    private var hostAttached = false

    @Volatile
    private var activeActivityRef: WeakReference<Activity>? = null

    @JvmStatic
    external fun nativeDecryptPushHint(appContext: Context, frameBytes: ByteArray): String?

    @JvmStatic
    external fun nativeOnUnifiedPushEndpoint(
        endpoint: String,
        p256dh: String,
        auth: String,
        useVapid: Boolean,
        generation: Long,
    ): Boolean

    @JvmStatic
    external fun nativeOnUnifiedPushUnregistered(reason: String, generation: Long): Boolean

    @JvmStatic
    external fun nativeOnNotificationRoute(routeRef: String): Boolean

    @JvmStatic
    fun onMainActivityCreated(activity: Activity, intent: Intent?) {
        val appContext = activity.applicationContext
        activeActivityRef = WeakReference(activity)
        hostAttached = true
        ensureNotificationChannels(appContext)

        if (activity is OnNewIntentProvider) {
            activity.addOnNewIntentListener { newIntent ->
                handleLaunchIntent(appContext, newIntent)
            }
        }
        handleLaunchIntent(appContext, intent)
        flushPendingToHost(appContext)
    }

    @JvmStatic
    fun onMainActivityNewIntent(activity: Activity, intent: Intent?) {
        activeActivityRef = WeakReference(activity)
        handleLaunchIntent(activity.applicationContext, intent)
    }

    @JvmStatic
    fun ensureNotificationChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return
        }
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            ?: return
        val messagesChannel = NotificationChannel(
            CHANNEL_ID_MESSAGES,
            "Messages",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "Incoming message alerts"
        }
        manager.createNotificationChannel(messagesChannel)
    }

    @JvmStatic
    fun getDistributors(context: Context): List<String> {
        return try {
            UnifiedPush.getDistributors(context.applicationContext)
        } catch (_: Throwable) {
            emptyList()
        }
    }

    @JvmStatic
    fun getDistributorsStatusJson(context: Context): String {
        val appContext = context.applicationContext
        val pm = appContext.packageManager
        val packages = getDistributors(appContext)
        val distArray = JSONArray()
        for (pkg in packages) {
            val label = resolveAppLabel(pm, pkg)
            distArray.put(
                JSONObject()
                    .put("packageName", pkg)
                    .put("displayName", label),
            )
        }
        val selected = try {
            UnifiedPush.getSavedDistributor(appContext)
        } catch (_: Throwable) {
            null
        }
        val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val hasCachedEndpoint = !prefs.getString(KEY_ENDPOINT_URL, null).isNullOrBlank()
            && !prefs.getString(KEY_P256DH, null).isNullOrBlank()
            && !prefs.getString(KEY_AUTH, null).isNullOrBlank()

        return JSONObject()
            .put("supported", true)
            .put("distributors", distArray)
            .put("selectedDistributor", selected ?: JSONObject.NULL)
            .put("hasNotificationPermission", hasNotificationPermission(appContext))
            .put("ignoringBatteryOptimizations", isIgnoringBatteryOptimizations(appContext))
            .put("hasCachedEndpoint", hasCachedEndpoint)
            .toString()
    }

    @JvmStatic
    fun registerWithDistributor(
        context: Context,
        distributorPackage: String,
        vapidPublicKey: String?,
    ): Boolean {
        val appContext = context.applicationContext
        val available = getDistributors(appContext)
        if (distributorPackage !in available) {
            return false
        }
        ensureNotificationChannels(appContext)
        val normalizedVapid = vapidPublicKey?.trim()?.takeIf { it.isNotEmpty() }
        val previousDistributor = try {
            UnifiedPush.getSavedDistributor(appContext)
        } catch (_: Throwable) {
            null
        }
        val (oldInstance, newInstance) = synchronized(lock) {
            val existingInstance = getActiveInstanceLocked(appContext)
            val shouldRotate = previousDistributor != null || existingInstance != null
            val token = if (shouldRotate) {
                rotateConnectionTokenLocked(appContext)
            } else {
                getOrCreateConnectionTokenLocked(appContext)
            }
            val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val editor = prefs.edit()
                .putBoolean(KEY_USE_VAPID, normalizedVapid != null)
                .putBoolean(KEY_PENDING_UNREGISTERED, false)
            if (shouldRotate) {
                val nextGen = prefs.getLong(KEY_SUBSCRIPTION_GEN, 0L) + 1L
                editor
                    .remove(KEY_ENDPOINT_URL)
                    .remove(KEY_P256DH)
                    .remove(KEY_AUTH)
                    .putBoolean(KEY_PENDING_ENDPOINT, false)
                    .putLong(KEY_SUBSCRIPTION_GEN, nextGen)
            }
            editor.apply()
            Pair(existingInstance, INSTANCE_PREFIX + token)
        }
        if (oldInstance != null && previousDistributor != null) {
            try {
                UnifiedPush.unregister(appContext, oldInstance)
            } catch (_: Throwable) {
                // Best-effort cleanup of the previous distributor before switching.
            }
        }
        return try {
            UnifiedPush.saveDistributor(appContext, distributorPackage)
            UnifiedPush.register(
                context = appContext,
                instance = newInstance,
                messageForDistributor = DISTRIBUTOR_LABEL,
                vapid = normalizedVapid,
            )
            true
        } catch (_: Throwable) {
            false
        }
    }

    @JvmStatic
    fun unregister(context: Context): Boolean {
        val appContext = context.applicationContext
        val (activeInstance, generation) = synchronized(lock) {
            val current = getActiveInstanceLocked(appContext)
            val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val nextGen = prefs.getLong(KEY_SUBSCRIPTION_GEN, 0L) + 1L
            // Immediately clear cached endpoint and rotate away the connection token so
            // subsequent stale or spoofed broadcasts cannot match.
            prefs.edit()
                .remove(KEY_CONNECTION_TOKEN)
                .remove(KEY_ENDPOINT_URL)
                .remove(KEY_P256DH)
                .remove(KEY_AUTH)
                .remove(KEY_USE_VAPID)
                .putLong(KEY_SUBSCRIPTION_GEN, nextGen)
                .putBoolean(KEY_PENDING_ENDPOINT, false)
                .putBoolean(KEY_PENDING_UNREGISTERED, true)
                .apply()
            Pair(current, nextGen)
        }
        try {
            if (activeInstance != null) {
                UnifiedPush.unregister(appContext, activeInstance)
            }
            UnifiedPush.removeDistributor(appContext)
        } catch (_: Throwable) {
            // Continue clearing local registration state even if the distributor was removed.
        }
        if (hostAttached && AndroidKeystoreHelper.isInitialized()) {
            try {
                nativeOnUnifiedPushUnregistered("user_unregistered", generation)
            } catch (_: Throwable) {
                // Pending unregistration flag remains persisted until Rust acks sync.
            }
        }
        return true
    }

    @JvmStatic
    fun hasNotificationPermission(context: Context): Boolean {
        val appContext = context.applicationContext
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                appContext,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            NotificationManagerCompat.from(appContext).areNotificationsEnabled()
        }
    }

    @JvmStatic
    fun requestNotificationPermission(context: Context): String {
        val appContext = context.applicationContext
        if (hasNotificationPermission(appContext)) {
            return "granted"
        }
        val activity = activeActivityRef?.get()
        if (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            activity != null &&
            !activity.isFinishing &&
            !activity.isDestroyed
        ) {
            activity.runOnUiThread {
                if (activity.isFinishing || activity.isDestroyed) {
                    return@runOnUiThread
                }
                try {
                    ActivityCompat.requestPermissions(
                        activity,
                        arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                        REQUEST_CODE_POST_NOTIFICATIONS,
                    )
                } catch (_: Throwable) {
                    // Ignored; status remains promptable on retry.
                }
            }
            return "requested"
        }
        val settingsIntent = Intent().apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                action = Settings.ACTION_APP_NOTIFICATION_SETTINGS
                putExtra(Settings.EXTRA_APP_PACKAGE, appContext.packageName)
            } else {
                action = Settings.ACTION_APPLICATION_DETAILS_SETTINGS
                data = Uri.fromParts("package", appContext.packageName, null)
            }
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return try {
            appContext.startActivity(settingsIntent)
            "settings_opened"
        } catch (_: Throwable) {
            "unavailable"
        }
    }

    @JvmStatic
    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return true
        }
        val appContext = context.applicationContext
        val pm = appContext.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
        return try {
            pm.isIgnoringBatteryOptimizations(appContext.packageName)
        } catch (_: Throwable) {
            false
        }
    }

    @JvmStatic
    fun openBatteryOptimizationSettings(context: Context): Boolean {
        val appContext = context.applicationContext
        val primary = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        } else {
            null
        }
        if (primary != null) {
            try {
                appContext.startActivity(primary)
                return true
            } catch (_: Throwable) {
                // Fall back to app details screen below.
            }
        }
        val fallback = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", appContext.packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return try {
            appContext.startActivity(fallback)
            true
        } catch (_: Throwable) {
            false
        }
    }

    @JvmStatic
    fun getSubscriptionStateJson(context: Context): String {
        val appContext = context.applicationContext
        synchronized(lock) {
            val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val generation = prefs.getLong(KEY_SUBSCRIPTION_GEN, 0L)
            if (prefs.getBoolean(KEY_PENDING_UNREGISTERED, false)) {
                return JSONObject()
                    .put("state", "unregistered")
                    .put("generation", generation)
                    .toString()
            }
            val endpoint = prefs.getString(KEY_ENDPOINT_URL, null)?.trim()
            val p256dh = prefs.getString(KEY_P256DH, null)?.trim()
            val auth = prefs.getString(KEY_AUTH, null)?.trim()
            if (!endpoint.isNullOrEmpty() && !p256dh.isNullOrEmpty() && !auth.isNullOrEmpty()) {
                val useVapid = prefs.getBoolean(KEY_USE_VAPID, false)
                return JSONObject()
                    .put("state", "endpoint")
                    .put("generation", generation)
                    .put("endpoint", endpoint)
                    .put("p256dh", p256dh)
                    .put("auth", auth)
                    .put("useVapid", useVapid)
                    .toString()
            }
            return JSONObject()
                .put("state", "none")
                .put("generation", generation)
                .toString()
        }
    }

    @JvmStatic
    fun ackSubscriptionSynced(context: Context, generation: Long): Boolean {
        val appContext = context.applicationContext
        synchronized(lock) {
            val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val currentGen = prefs.getLong(KEY_SUBSCRIPTION_GEN, 0L)
            if (currentGen != generation) {
                return false
            }
            prefs.edit()
                .putBoolean(KEY_PENDING_ENDPOINT, false)
                .putBoolean(KEY_PENDING_UNREGISTERED, false)
                .apply()
            return true
        }
    }

    internal fun handleNewEndpoint(context: Context, endpoint: PushEndpoint, instance: String) {
        val appContext = context.applicationContext
        if (!isActiveInstance(appContext, instance)) {
            return
        }
        val url = endpoint.url.trim()
        val pubKeySet = endpoint.pubKeySet
        val p256dh = pubKeySet?.pubKey?.trim()
        val auth = pubKeySet?.auth?.trim()
        if (url.isEmpty() || p256dh.isNullOrEmpty() || auth.isNullOrEmpty()) {
            clearCachedEndpointAndNotify(appContext, "missing_encryption_keys")
            return
        }
        val (useVapid, generation) = synchronized(lock) {
            val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val currentUseVapid = prefs.getBoolean(KEY_USE_VAPID, false)
            val nextGen = prefs.getLong(KEY_SUBSCRIPTION_GEN, 0L) + 1L
            prefs.edit()
                .putString(KEY_ENDPOINT_URL, url)
                .putString(KEY_P256DH, p256dh)
                .putString(KEY_AUTH, auth)
                .putLong(KEY_SUBSCRIPTION_GEN, nextGen)
                .putBoolean(KEY_PENDING_ENDPOINT, true)
                .putBoolean(KEY_PENDING_UNREGISTERED, false)
                .apply()
            Pair(currentUseVapid, nextGen)
        }
        if (hostAttached && AndroidKeystoreHelper.isInitialized()) {
            try {
                // Pending flag is only cleared by Rust via `ackSubscriptionSynced(context, generation)`
                // once `push_update_device_subscription` actually succeeds.
                nativeOnUnifiedPushEndpoint(url, p256dh, auth, useVapid, generation)
            } catch (_: Throwable) {
                // Pending endpoint remains persisted for pickup on next node open/unlock.
            }
        }
    }

    internal fun handleUnregistered(context: Context, instance: String) {
        val appContext = context.applicationContext
        if (!isActiveInstance(appContext, instance)) {
            return
        }
        clearCachedEndpointAndNotify(appContext, "unregistered")
    }

    internal fun handleRegistrationFailed(
        context: Context,
        reason: FailedReason,
        instance: String,
    ) {
        val appContext = context.applicationContext
        if (!isActiveInstance(appContext, instance)) {
            return
        }
        val code = when (reason) {
            FailedReason.NETWORK -> "network"
            FailedReason.ACTION_REQUIRED -> "action_required"
            FailedReason.VAPID_REQUIRED -> "vapid_required"
            FailedReason.INTERNAL_ERROR -> "internal_error"
        }
        clearCachedEndpointAndNotify(appContext, code)
    }

    internal fun handleTempUnavailable(context: Context, instance: String) {
        val appContext = context.applicationContext
        if (!isActiveInstance(appContext, instance)) {
            return
        }
        // Keep the cached endpoint intact during transient distributor outages.
    }

    internal fun handleMessage(context: Context, message: PushMessage, instance: String) {
        val appContext = context.applicationContext
        if (!isActiveInstance(appContext, instance)) {
            return
        }
        val bytes = message.content
        if (!message.decrypted) {
            // Never parse unauthenticated / undecrypted connector payloads as PushFrameV1 or
            // invoke JNI; deduplicate by payload digest and show a generic fallback alert.
            val dedupKey = if (bytes.isNotEmpty()) "raw:" + sha256Hex(bytes) else ""
            if (dedupKey.isNotEmpty() && !recordPinIfNew(appContext, dedupKey)) {
                return
            }
            postMessageNotification(
                context = appContext,
                title = DEFAULT_NOTIFICATION_TITLE,
                body = DEFAULT_NOTIFICATION_BODY,
                routeRef = null,
                pinIdHex = dedupKey,
            )
            return
        }
        if (bytes.size < 2 || bytes[0] != PUSH_FRAME_VERSION_V1) {
            return
        }

        // Fast path for Tickle frames: pure Kotlin handling with zero JNI, Rust, or WebView load.
        if (bytes[1] == PUSH_FRAME_KIND_TICKLE && bytes.size == PUSH_BUCKET_TICKLE_BYTES) {
            if (!hasAllZeroPadding(bytes, PUSH_TICKLE_HEADER_BYTES)) {
                return
            }
            val pinIdHex = bytesToHex(bytes, 34, 32)
            if (!recordPinIfNew(appContext, pinIdHex)) {
                return
            }
            postMessageNotification(
                context = appContext,
                title = DEFAULT_NOTIFICATION_TITLE,
                body = DEFAULT_NOTIFICATION_BODY,
                routeRef = null,
                pinIdHex = pinIdHex,
            )
            return
        }

        // Preview path for EncryptedHint frames: stateless headless JNI decryption without SQLite/LocalNode.
        if (
            bytes[1] == PUSH_FRAME_KIND_ENCRYPTED_HINT &&
            (bytes.size == PUSH_BUCKET_HINT_SMALL_BYTES || bytes.size == PUSH_BUCKET_HINT_LARGE_BYTES)
        ) {
            val ctLen = ((bytes[90].toInt() and 0xFF) shl 8) or (bytes[91].toInt() and 0xFF)
            val ctEnd = PUSH_HINT_HEADER_BYTES + ctLen
            if (ctLen < PUSH_AEAD_TAG_BYTES || ctEnd > bytes.size || !hasAllZeroPadding(bytes, ctEnd)) {
                return
            }
            val fallbackPinIdHex = bytesToHex(bytes, 34, 32)
            val ringFile = File(appContext.filesDir, PREVIEW_RING_FILENAME)
            if (!ringFile.isFile) {
                if (!recordPinIfNew(appContext, fallbackPinIdHex)) {
                    return
                }
                postMessageNotification(
                    context = appContext,
                    title = DEFAULT_NOTIFICATION_TITLE,
                    body = DEFAULT_NOTIFICATION_BODY,
                    routeRef = null,
                    pinIdHex = fallbackPinIdHex,
                )
                return
            }

            val decryptedJson = try {
                AndroidKeystoreHelper.ensureInitialized(appContext)
                nativeDecryptPushHint(appContext, bytes)
            } catch (_: Throwable) {
                null
            }

            if (decryptedJson != null) {
                try {
                    val obj = JSONObject(decryptedJson)
                    val kind = obj.optString("kind", "tickle")
                    val pinIdHex = obj.optString("pinIdHex", "").ifEmpty { fallbackPinIdHex }
                    if (kind == "hint") {
                        val hintIdHex = obj.optString("hintIdHex", "")
                        val dedupKey = if (hintIdHex.isNotEmpty()) "h:$hintIdHex" else pinIdHex
                        if (!recordPinIfNew(appContext, pinIdHex) || (dedupKey != pinIdHex && !recordPinIfNew(appContext, dedupKey))) {
                            return
                        }
                        val title = obj.optString("title", "").trim().ifEmpty { DEFAULT_NOTIFICATION_TITLE }
                        val body = obj.optString("body", "").trim().ifEmpty { DEFAULT_NOTIFICATION_BODY }
                        val routeRef = sanitizeRouteRef(obj.optString("routeRef", "").ifEmpty { null })
                        postMessageNotification(
                            context = appContext,
                            title = title,
                            body = body,
                            routeRef = routeRef,
                            pinIdHex = pinIdHex,
                        )
                        return
                    }
                    if (!recordPinIfNew(appContext, pinIdHex)) {
                        return
                    }
                    postMessageNotification(
                        context = appContext,
                        title = DEFAULT_NOTIFICATION_TITLE,
                        body = DEFAULT_NOTIFICATION_BODY,
                        routeRef = null,
                        pinIdHex = pinIdHex,
                    )
                    return
                } catch (_: Throwable) {
                    // Fall through to generic notification below.
                }
            }

            if (!recordPinIfNew(appContext, fallbackPinIdHex)) {
                return
            }
            postMessageNotification(
                context = appContext,
                title = DEFAULT_NOTIFICATION_TITLE,
                body = DEFAULT_NOTIFICATION_BODY,
                routeRef = null,
                pinIdHex = fallbackPinIdHex,
            )
        }
    }

    private fun clearCachedEndpointAndNotify(appContext: Context, reason: String) {
        val generation = synchronized(lock) {
            val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val nextGen = prefs.getLong(KEY_SUBSCRIPTION_GEN, 0L) + 1L
            prefs.edit()
                .remove(KEY_ENDPOINT_URL)
                .remove(KEY_P256DH)
                .remove(KEY_AUTH)
                .putLong(KEY_SUBSCRIPTION_GEN, nextGen)
                .putBoolean(KEY_PENDING_ENDPOINT, false)
                .putBoolean(KEY_PENDING_UNREGISTERED, true)
                .apply()
            nextGen
        }
        if (hostAttached && AndroidKeystoreHelper.isInitialized()) {
            try {
                // Pending flag is only cleared by Rust via `ackSubscriptionSynced(context, generation)`
                // once `push_update_device_subscription(node_id, None)` actually succeeds.
                nativeOnUnifiedPushUnregistered(reason, generation)
            } catch (_: Throwable) {
                // Pending unregistration flag remains persisted for pickup on next launch.
            }
        }
    }

    private fun handleLaunchIntent(appContext: Context, intent: Intent?) {
        val route = sanitizeRouteRef(intent?.getStringExtra(EXTRA_ROUTE_REF)) ?: return
        intent?.removeExtra(EXTRA_ROUTE_REF)
        synchronized(lock) {
            appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_PENDING_ROUTE, route)
                .apply()
        }
        if (AndroidKeystoreHelper.isInitialized()) {
            try {
                if (nativeOnNotificationRoute(route)) {
                    synchronized(lock) {
                        appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                            .edit()
                            .remove(KEY_PENDING_ROUTE)
                            .apply()
                    }
                }
            } catch (_: Throwable) {
                // Route remains persisted in SharedPreferences until consumed.
            }
        }
    }

    private fun flushPendingToHost(appContext: Context) {
        if (!AndroidKeystoreHelper.isInitialized()) {
            return
        }
        val pendingRoute = synchronized(lock) {
            appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_PENDING_ROUTE, null)
        }
        if (!pendingRoute.isNullOrEmpty()) {
            val validated = sanitizeRouteRef(pendingRoute)
            if (validated != null) {
                try {
                    if (nativeOnNotificationRoute(validated)) {
                        synchronized(lock) {
                            appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                                .edit()
                                .remove(KEY_PENDING_ROUTE)
                                .apply()
                        }
                    }
                } catch (_: Throwable) {
                    // Keep pending route for pull on WebView mount.
                }
            }
        }
        val snapshot = synchronized(lock) {
            val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val generation = prefs.getLong(KEY_SUBSCRIPTION_GEN, 0L)
            if (prefs.getBoolean(KEY_PENDING_UNREGISTERED, false)) {
                PendingSubscriptionSnapshot(
                    isUnregistered = true,
                    generation = generation,
                    endpoint = null,
                )
            } else if (prefs.getBoolean(KEY_PENDING_ENDPOINT, false)) {
                val url = prefs.getString(KEY_ENDPOINT_URL, null)?.trim()
                val p256dh = prefs.getString(KEY_P256DH, null)?.trim()
                val auth = prefs.getString(KEY_AUTH, null)?.trim()
                val useVapid = prefs.getBoolean(KEY_USE_VAPID, false)
                if (!url.isNullOrEmpty() && !p256dh.isNullOrEmpty() && !auth.isNullOrEmpty()) {
                    PendingSubscriptionSnapshot(
                        isUnregistered = false,
                        generation = generation,
                        endpoint = EndpointRecord(url, p256dh, auth, useVapid, generation),
                    )
                } else {
                    null
                }
            } else {
                null
            }
        }
        if (snapshot == null) {
            return
        }
        if (snapshot.isUnregistered) {
            try {
                nativeOnUnifiedPushUnregistered("unregistered", snapshot.generation)
            } catch (_: Throwable) {
                // Will be polled when the active node opens/unlocks.
            }
            return
        }
        val pendingEndpoint = snapshot.endpoint
        if (pendingEndpoint != null) {
            try {
                // Pending flag stays persisted until Rust confirms `push_update_device_subscription`
                // via `ackSubscriptionSynced(context, generation)`.
                nativeOnUnifiedPushEndpoint(
                    pendingEndpoint.url,
                    pendingEndpoint.p256dh,
                    pendingEndpoint.auth,
                    pendingEndpoint.useVapid,
                    pendingEndpoint.generation,
                )
            } catch (_: Throwable) {
                // Will be polled when the active node opens/unlocks.
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun postMessageNotification(
        context: Context,
        title: String,
        body: String,
        routeRef: String?,
        pinIdHex: String,
    ) {
        if (!hasNotificationPermission(context)) {
            return
        }
        ensureNotificationChannels(context)

        val launchIntent = context.packageManager.getLaunchIntentForPackage(context.packageName)?.apply {
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP,
            )
            if (routeRef != null) {
                putExtra(EXTRA_ROUTE_REF, routeRef)
            }
        }
        val notificationId = notificationIdForPin(pinIdHex)
        val pendingIntent = launchIntent?.let {
            PendingIntent.getActivity(
                context,
                notificationId,
                it,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        }
        val iconRes = context.applicationInfo.icon.takeIf { it != 0 }
            ?: android.R.drawable.ic_dialog_info

        val builder = NotificationCompat.Builder(context, CHANNEL_ID_MESSAGES)
            .setSmallIcon(iconRes)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setAutoCancel(true)
        if (pendingIntent != null) {
            builder.setContentIntent(pendingIntent)
        }

        val tag = if (pinIdHex.isNotEmpty()) "msg:$pinIdHex" else "msg:default"
        try {
            NotificationManagerCompat.from(context).notify(tag, notificationId, builder.build())
        } catch (_: SecurityException) {
            // Permission revoked concurrently; fail closed without crashing receiver.
        }
    }

    private fun getOrCreateConnectionTokenLocked(appContext: Context): String {
        val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val existing = prefs.getString(KEY_CONNECTION_TOKEN, null)
        if (existing != null && existing.length == CONNECTION_TOKEN_BYTES * 2) {
            return existing
        }
        return rotateConnectionTokenLocked(appContext)
    }

    private fun rotateConnectionTokenLocked(appContext: Context): String {
        val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val raw = ByteArray(CONNECTION_TOKEN_BYTES)
        secureRandom.nextBytes(raw)
        val hex = bytesToHex(raw, 0, raw.size)
        prefs.edit().putString(KEY_CONNECTION_TOKEN, hex).apply()
        return hex
    }

    private fun getActiveInstanceLocked(appContext: Context): String? {
        val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val token = prefs.getString(KEY_CONNECTION_TOKEN, null) ?: return null
        if (token.length != CONNECTION_TOKEN_BYTES * 2) {
            return null
        }
        return INSTANCE_PREFIX + token
    }

    private fun isActiveInstance(appContext: Context, instance: String): Boolean {
        val expected = synchronized(lock) { getActiveInstanceLocked(appContext) } ?: return false
        return MessageDigest.isEqual(
            expected.toByteArray(Charsets.UTF_8),
            instance.toByteArray(Charsets.UTF_8),
        )
    }

    private fun recordPinIfNew(appContext: Context, key: String): Boolean {
        if (key.isEmpty()) {
            return true
        }
        synchronized(lock) {
            val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            if (!seenPinsLoaded) {
                val stored = prefs.getString(KEY_SEEN_PINS, "") ?: ""
                if (stored.isNotEmpty()) {
                    for (item in stored.split(',')) {
                        if (item.isNotEmpty()) {
                            seenPinsCache.add(item)
                        }
                    }
                }
                seenPinsLoaded = true
            }
            if (seenPinsCache.contains(key)) {
                return false
            }
            seenPinsCache.add(key)
            while (seenPinsCache.size > MAX_SEEN_PINS) {
                val first = seenPinsCache.firstOrNull() ?: break
                seenPinsCache.remove(first)
            }
            prefs.edit().putString(KEY_SEEN_PINS, seenPinsCache.joinToString(",")).apply()
            return true
        }
    }

    private fun notificationIdForPin(pinIdHex: String): Int {
        val normalized = pinIdHex.removePrefix("raw:")
        if (normalized.length < 8) {
            return 1001
        }
        val parsed = normalized.substring(0, 8).toLongOrNull(16) ?: return 1001
        return ((parsed and 0x7FFF_FFFFL).toInt()).coerceAtLeast(1001)
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return bytesToHex(digest, 0, digest.size)
    }

    private fun resolveAppLabel(pm: PackageManager, packageName: String): String {
        return try {
            val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(packageName, 0)
            }
            pm.getApplicationLabel(appInfo).toString().ifBlank { packageName }
        } catch (_: Throwable) {
            packageName
        }
    }

    private fun hasAllZeroPadding(bytes: ByteArray, fromIndex: Int): Boolean {
        for (i in fromIndex until bytes.size) {
            if (bytes[i] != 0.toByte()) {
                return false
            }
        }
        return true
    }

    private fun bytesToHex(bytes: ByteArray, offset: Int, len: Int): String {
        val chars = CharArray(len * 2)
        val digits = "0123456789abcdef"
        for (i in 0 until len) {
            val v = bytes[offset + i].toInt() and 0xFF
            chars[i * 2] = digits[v ushr 4]
            chars[i * 2 + 1] = digits[v and 0x0F]
        }
        return String(chars)
    }

    internal fun sanitizeRouteRef(raw: String?): String? {
        if (raw.isNullOrEmpty() || !raw.startsWith("/") || raw.length > MAX_ROUTE_REF_BYTES) {
            return null
        }
        if (raw.startsWith("//") || raw.contains("//") || raw.contains("..")) {
            return null
        }
        var queryMarks = 0
        for (ch in raw) {
            val code = ch.code
            if (code > 0x7E || code <= 0x20) {
                return null
            }
            if (ch == '?') {
                queryMarks += 1
                if (queryMarks > 1) {
                    return null
                }
            }
            val allowed = (ch in 'a'..'z') ||
                (ch in 'A'..'Z') ||
                (ch in '0'..'9') ||
                ch == '/' || ch == '-' || ch == '_' || ch == '.' ||
                ch == '?' || ch == '=' || ch == '&'
            if (!allowed) {
                return null
            }
        }
        val qIdx = raw.indexOf('?')
        val pathPart = if (qIdx >= 0) raw.substring(0, qIdx) else raw
        val queryPart = if (qIdx >= 0) raw.substring(qIdx + 1) else null
        if (queryPart != null && queryPart.isEmpty()) {
            return null
        }
        if (pathPart.isEmpty() || pathPart == "/") {
            return null
        }
        val segments = pathPart.substring(1).split('/')
        if (segments.isEmpty()) {
            return null
        }
        for (seg in segments) {
            if (seg.isEmpty() || seg == "." || seg == "..") {
                return null
            }
        }
        return raw
    }

    private data class PendingSubscriptionSnapshot(
        val isUnregistered: Boolean,
        val generation: Long,
        val endpoint: EndpointRecord?,
    )

    private data class EndpointRecord(
        val url: String,
        val p256dh: String,
        val auth: String,
        val useVapid: Boolean,
        val generation: Long,
    )
}
