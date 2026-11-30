package spacekernel.host

import android.app.Activity
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.net.Uri
import android.os.Message
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.GeolocationPermissions
import android.webkit.PermissionRequest
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import kotlin.math.max
import kotlin.math.roundToInt

private data class InterceptedKeyRule(
    val id: String,
    val keyLower: String,
    val meta: Boolean,
    val ctrl: Boolean,
    val alt: Boolean,
    val shift: Boolean,
)

class SpaceWebViewPlugin(
    private val activity: Activity,
    messenger: BinaryMessenger,
) : MethodChannel.MethodCallHandler {
    private val channel = MethodChannel(messenger, "spacekernel_webview")
    private val views = mutableMapOf<String, WebView>()
    private val stagePorts = mutableMapOf<String, Int>()
    private val childPorts = mutableMapOf<String, Set<Int>>()
    private val interceptedKeys = mutableMapOf<String, List<InterceptedKeyRule>>()
    private var overlayContainer: FrameLayout? = null

    init {
        channel.setMethodCallHandler(this)
    }

    private fun parseStrictLocalhostPort(uri: Uri?, allowWs: Boolean = false): Int? {
        if (uri == null) return null
        val scheme = uri.scheme?.lowercase() ?: return null
        if (scheme != "http" && !(allowWs && scheme == "ws")) return null
        val host = uri.host?.lowercase() ?: return null
        if (host != "localhost") return null
        val port = uri.port
        return if (port in 1..65535) port else null
    }

    private fun isAllowedNavigation(viewId: String, uri: Uri?, isMainFrame: Boolean): Boolean {
        if (uri == null) return false
        if (uri.toString() == "about:blank") return true
        val port = parseStrictLocalhostPort(uri) ?: return false
        val sPort = stagePorts[viewId] ?: 0
        val cPorts = childPorts[viewId].orEmpty()
        if (sPort == 0 && cPorts.isEmpty()) return false
        return if (isMainFrame) port == sPort else cPorts.contains(port)
    }

    private fun isAllowedSubresource(viewId: String, uri: Uri?, isMainFrame: Boolean): Boolean {
        if (uri == null) return false
        val raw = uri.toString()
        if (raw == "about:blank") return true
        val scheme = uri.scheme?.lowercase() ?: return false
        if (scheme == "data") return true
        if (scheme == "blob") {
            val inner = raw.removePrefix("blob:")
            val innerPort = parseStrictLocalhostPort(Uri.parse(inner)) ?: return false
            val sPort = stagePorts[viewId] ?: 0
            val cPorts = childPorts[viewId].orEmpty()
            return (sPort > 0 && innerPort == sPort) || cPorts.contains(innerPort)
        }
        val port = parseStrictLocalhostPort(uri, allowWs = true) ?: return false
        val sPort = stagePorts[viewId] ?: 0
        val cPorts = childPorts[viewId].orEmpty()
        if (sPort == 0 && cPorts.isEmpty()) return false
        if (isMainFrame) {
            return sPort > 0 && port == sPort
        }
        return (sPort > 0 && port == sPort) || cPorts.contains(port)
    }

    private fun keyEventToCanonicalLower(event: KeyEvent): String {
        return when (event.keyCode) {
            KeyEvent.KEYCODE_ESCAPE -> "escape"
            KeyEvent.KEYCODE_TAB -> "tab"
            KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_NUMPAD_ENTER -> "enter"
            KeyEvent.KEYCODE_DEL -> "backspace"
            KeyEvent.KEYCODE_FORWARD_DEL -> "delete"
            KeyEvent.KEYCODE_SPACE -> " "
            KeyEvent.KEYCODE_DPAD_UP -> "arrowup"
            KeyEvent.KEYCODE_DPAD_DOWN -> "arrowdown"
            KeyEvent.KEYCODE_DPAD_LEFT -> "arrowleft"
            KeyEvent.KEYCODE_DPAD_RIGHT -> "arrowright"
            else -> {
                val ch = event.getUnicodeChar(0)
                if (ch in 0x20..0x7e) ch.toChar().lowercaseChar().toString() else ""
            }
        }
    }

    fun handleKeyEvent(event: KeyEvent): Boolean {
        if (event.action != KeyEvent.ACTION_DOWN) return false
        val keyName = keyEventToCanonicalLower(event)
        if (keyName.isEmpty()) return false
        val ctrl = event.isCtrlPressed
        val meta = event.isMetaPressed
        val alt = event.isAltPressed
        val shift = event.isShiftPressed
        for ((viewId, rules) in interceptedKeys) {
            val wv = views[viewId] ?: continue
            if (wv.visibility != View.VISIBLE) continue
            for (rule in rules) {
                if (rule.keyLower == keyName &&
                    rule.ctrl == ctrl &&
                    rule.meta == meta &&
                    rule.alt == alt &&
                    rule.shift == shift
                ) {
                    channel.invokeMethod(
                        "onNativeKeyIntercepted",
                        mapOf(
                            "viewId" to viewId,
                            "shortcutId" to rule.id,
                            "key" to keyName,
                            "ctrl" to ctrl,
                            "meta" to meta,
                            "alt" to alt,
                            "shift" to shift,
                        ),
                    )
                    return true
                }
            }
        }
        return false
    }

    private fun ensureContainer(): FrameLayout? {
        overlayContainer?.let { return it }
        val root = activity.findViewById<ViewGroup>(android.R.id.content) ?: return null
        val container = FrameLayout(activity).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
            setBackgroundColor(Color.TRANSPARENT)
        }
        root.addView(container)
        overlayContainer = container
        return container
    }

    private fun toLayoutParams(call: MethodCall): FrameLayout.LayoutParams {
        val density = activity.resources.displayMetrics.density
        val x = ((call.argument<Number>("x")?.toDouble() ?: 0.0) * density).roundToInt()
        val y = ((call.argument<Number>("y")?.toDouble() ?: 0.0) * density).roundToInt()
        val w = max(1, ((call.argument<Number>("width")?.toDouble() ?: 1.0) * density).roundToInt())
        val h = max(1, ((call.argument<Number>("height")?.toDouble() ?: 1.0) * density).roundToInt())
        return FrameLayout.LayoutParams(w, h).apply {
            leftMargin = x
            topMargin = y
        }
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        val viewId = call.argument<String>("viewId")
        if (viewId.isNullOrEmpty()) {
            result.error("INVALID_ARGS", "viewId is required", null)
            return
        }

        activity.runOnUiThread {
            when (call.method) {
                "create" -> {
                    val container = ensureContainer()
                    if (container == null) {
                        result.success(false)
                        return@runOnUiThread
                    }
                    views.remove(viewId)?.let { old ->
                        container.removeView(old)
                        old.destroy()
                    }
                    val webView = WebView(activity).apply {
                        setBackgroundColor(Color.TRANSPARENT)
                        settings.javaScriptEnabled = true
                        settings.domStorageEnabled = true
                        settings.allowFileAccess = false
                        settings.allowContentAccess = false
                        settings.javaScriptCanOpenWindowsAutomatically = false
                        settings.setSupportMultipleWindows(true)
                        settings.cacheMode = WebSettings.LOAD_NO_CACHE
                        settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                        webChromeClient = object : WebChromeClient() {
                            override fun onCreateWindow(
                                view: WebView?,
                                isDialog: Boolean,
                                isUserGesture: Boolean,
                                resultMsg: Message?,
                            ): Boolean = false

                            override fun onGeolocationPermissionsShowPrompt(
                                origin: String?,
                                callback: GeolocationPermissions.Callback?,
                            ) {
                                callback?.invoke(origin, false, false)
                            }

                            override fun onPermissionRequest(request: PermissionRequest?) {
                                if (request == null) return
                                val reqPort = parseStrictLocalhostPort(request.origin)
                                val sPort = stagePorts[viewId] ?: 0
                                val audioOnly = request.resources.size == 1 &&
                                    request.resources[0] == PermissionRequest.RESOURCE_AUDIO_CAPTURE
                                if (audioOnly && sPort > 0 && reqPort == sPort) {
                                    request.grant(arrayOf(PermissionRequest.RESOURCE_AUDIO_CAPTURE))
                                } else {
                                    request.deny()
                                }
                            }
                        }
                        webViewClient = object : WebViewClient() {
                            override fun shouldOverrideUrlLoading(
                                view: WebView?,
                                request: WebResourceRequest?,
                            ): Boolean {
                                val isMain = request?.isForMainFrame ?: true
                                return !isAllowedNavigation(viewId, request?.url, isMain)
                            }

                            override fun shouldInterceptRequest(
                                view: WebView?,
                                request: WebResourceRequest?,
                            ): WebResourceResponse? {
                                val isMain = request?.isForMainFrame ?: true
                                if (!isAllowedSubresource(viewId, request?.url, isMain)) {
                                    return WebResourceResponse(
                                        "text/plain",
                                        "utf-8",
                                        403,
                                        "Forbidden",
                                        emptyMap(),
                                        ByteArrayInputStream(ByteArray(0)),
                                    )
                                }
                                return null
                            }
                        }
                        layoutParams = toLayoutParams(call)
                        visibility = if (call.argument<Boolean>("visible") != false) {
                            View.VISIBLE
                        } else {
                            View.GONE
                        }
                    }
                    container.addView(webView)
                    views[viewId] = webView
                    val initialUrl = call.argument<String>("initialUrl")
                    if (!initialUrl.isNullOrEmpty() && isAllowedNavigation(viewId, Uri.parse(initialUrl), true)) {
                        webView.loadUrl(initialUrl)
                    }
                    result.success(true)
                }

                "setAllowedLoopbackPorts" -> {
                    stagePorts[viewId] = call.argument<Number>("stagePort")?.toInt() ?: 0
                    val rawList = call.argument<List<*>>("childPorts").orEmpty()
                    childPorts[viewId] = rawList.mapNotNull { (it as? Number)?.toInt() }.toSet()
                    result.success(null)
                }

                "setInterceptedKeys" -> {
                    val rawKeys = call.argument<List<*>>("keys").orEmpty()
                    interceptedKeys[viewId] = rawKeys.mapNotNull { entry ->
                        val map = entry as? Map<*, *> ?: return@mapNotNull null
                        val key = (map["key"] as? String)?.trim()?.lowercase()
                        if (key.isNullOrEmpty()) return@mapNotNull null
                        InterceptedKeyRule(
                            id = (map["id"] as? String) ?: "",
                            keyLower = key,
                            meta = (map["meta"] as? Boolean) == true,
                            ctrl = (map["ctrl"] as? Boolean) == true,
                            alt = (map["alt"] as? Boolean) == true,
                            shift = (map["shift"] as? Boolean) == true,
                        )
                    }
                    result.success(null)
                }

                "clearOriginData" -> {
                    val origin = call.argument<String>("origin")
                    val allowHostWide = call.argument<Boolean>("allowHostWideWipe") == true
                    if (!origin.isNullOrEmpty()) {
                        WebStorage.getInstance().deleteOrigin(origin)
                    }
                    if (allowHostWide) {
                        val cookies = CookieManager.getInstance()
                        cookies.removeAllCookies(null)
                        cookies.flush()
                        views[viewId]?.let { wv ->
                            wv.clearCache(true)
                            wv.clearHistory()
                        }
                    }
                    result.success(null)
                }

                "setBounds" -> {
                    views[viewId]?.let { webView ->
                        webView.layoutParams = toLayoutParams(call)
                        webView.requestLayout()
                    }
                    result.success(null)
                }

                "setVisible" -> {
                    views[viewId]?.let { webView ->
                        val visible = call.argument<Boolean>("visible") != false
                        webView.visibility = if (visible) View.VISIBLE else View.GONE
                    }
                    result.success(null)
                }

                "loadUrl" -> {
                    val webView = views[viewId]
                    val url = call.argument<String>("url")
                    if (webView == null || url.isNullOrEmpty() || !isAllowedNavigation(viewId, Uri.parse(url), true)) {
                        result.error("FORBIDDEN_URL", "only registered stage localhost http URLs are allowed", null)
                        return@runOnUiThread
                    }
                    webView.loadUrl(url)
                    result.success(null)
                }

                "snapshot" -> {
                    val webView = views[viewId]
                    if (webView == null || webView.visibility != View.VISIBLE || webView.width <= 0 || webView.height <= 0) {
                        result.success(null)
                        return@runOnUiThread
                    }
                    val bitmap = Bitmap.createBitmap(webView.width, webView.height, Bitmap.Config.ARGB_8888)
                    val canvas = Canvas(bitmap)
                    webView.draw(canvas)
                    val out = ByteArrayOutputStream()
                    bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
                    bitmap.recycle()
                    result.success(out.toByteArray())
                }

                "dispose" -> {
                    stagePorts.remove(viewId)
                    childPorts.remove(viewId)
                    interceptedKeys.remove(viewId)
                    views.remove(viewId)?.let { webView ->
                        (webView.parent as? ViewGroup)?.removeView(webView)
                        webView.stopLoading()
                        webView.destroy()
                    }
                    result.success(null)
                }

                else -> result.notImplemented()
            }
        }
    }

    fun disposeAll() {
        channel.setMethodCallHandler(null)
        interceptedKeys.clear()
        stagePorts.clear()
        childPorts.clear()
        for (webView in views.values) {
            (webView.parent as? ViewGroup)?.removeView(webView)
            webView.stopLoading()
            webView.destroy()
        }
        views.clear()
        overlayContainer?.let { container ->
            (container.parent as? ViewGroup)?.removeView(container)
        }
        overlayContainer = null
    }
}
