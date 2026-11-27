package spacekernel.host

import android.app.Activity
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.net.Uri
import android.view.View
import android.view.ViewGroup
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

class SpaceWebViewPlugin(
    private val activity: Activity,
    messenger: BinaryMessenger,
) : MethodChannel.MethodCallHandler {
    private val channel = MethodChannel(messenger, "spacekernel_webview")
    private val views = mutableMapOf<String, WebView>()
    private val stagePorts = mutableMapOf<String, Int>()
    private val childPorts = mutableMapOf<String, Set<Int>>()
    private var overlayContainer: FrameLayout? = null

    init {
        channel.setMethodCallHandler(this)
    }

    private fun parseStrictLocalhostPort(uri: Uri?): Int? {
        if (uri == null) return null
        val scheme = uri.scheme?.lowercase() ?: return null
        if (scheme != "http") return null
        val host = uri.host?.lowercase() ?: return null
        if (host != "localhost") return null
        val port = uri.port
        return if (port in 1..65535) port else null
    }

    private fun isAllowedForView(viewId: String, uri: Uri?, isMainFrame: Boolean): Boolean {
        if (uri == null) return false
        if (uri.toString() == "about:blank") return true
        val port = parseStrictLocalhostPort(uri) ?: return false
        val sPort = stagePorts[viewId] ?: 0
        val cPorts = childPorts[viewId].orEmpty()
        if (sPort == 0 && cPorts.isEmpty()) return false
        return if (isMainFrame) port == sPort else cPorts.contains(port)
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
                        settings.cacheMode = WebSettings.LOAD_NO_CACHE
                        settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                        webViewClient = object : WebViewClient() {
                            override fun shouldOverrideUrlLoading(
                                view: WebView?,
                                request: WebResourceRequest?,
                            ): Boolean {
                                val isMain = request?.isForMainFrame ?: true
                                return !isAllowedForView(viewId, request?.url, isMain)
                            }

                            override fun shouldInterceptRequest(
                                view: WebView?,
                                request: WebResourceRequest?,
                            ): WebResourceResponse? {
                                val isMain = request?.isForMainFrame ?: true
                                if (!isAllowedForView(viewId, request?.url, isMain)) {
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
                    if (!initialUrl.isNullOrEmpty() && isAllowedForView(viewId, Uri.parse(initialUrl), true)) {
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
                    result.success(null)
                }

                "clearOriginData" -> {
                    val origin = call.argument<String>("origin")
                    if (!origin.isNullOrEmpty()) {
                        WebStorage.getInstance().deleteOrigin(origin)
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
                    if (webView == null || url.isNullOrEmpty() || !isAllowedForView(viewId, Uri.parse(url), true)) {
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
