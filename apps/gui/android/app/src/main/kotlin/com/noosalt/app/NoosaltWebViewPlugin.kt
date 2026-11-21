package com.noosalt.app

import android.app.Activity
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.net.Uri
import android.view.View
import android.view.ViewGroup
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import kotlin.math.max
import kotlin.math.roundToInt

class NoosaltWebViewPlugin(
    private val activity: Activity,
    messenger: BinaryMessenger,
) : MethodChannel.MethodCallHandler {
    private val channel = MethodChannel(messenger, "noosalt_webview")
    private val views = mutableMapOf<String, WebView>()
    private var overlayContainer: FrameLayout? = null

    init {
        channel.setMethodCallHandler(this)
    }

    private fun isLoopbackHttpUrl(uri: Uri?): Boolean {
        if (uri == null) return false
        if (uri.toString() == "about:blank") return true
        val scheme = uri.scheme?.lowercase() ?: return false
        if (scheme != "http") return false
        val host = uri.host?.lowercase() ?: return false
        return host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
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
                        settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                        webViewClient = object : WebViewClient() {
                            override fun shouldOverrideUrlLoading(
                                view: WebView?,
                                request: WebResourceRequest?,
                            ): Boolean {
                                return !isLoopbackHttpUrl(request?.url)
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
                    if (!initialUrl.isNullOrEmpty() && isLoopbackHttpUrl(Uri.parse(initialUrl))) {
                        webView.loadUrl(initialUrl)
                    }
                    result.success(true)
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
                    if (webView == null || url.isNullOrEmpty() || !isLoopbackHttpUrl(Uri.parse(url))) {
                        result.error("FORBIDDEN_URL", "only loopback http URLs are allowed", null)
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
