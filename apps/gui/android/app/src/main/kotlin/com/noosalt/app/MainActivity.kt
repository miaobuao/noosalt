package com.noosalt.app

import android.os.Bundle
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine

class MainActivity : FlutterActivity() {
    private var webViewPlugin: NoosaltWebViewPlugin? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AndroidKeystoreHelper.ensureInitialized(applicationContext)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        webViewPlugin?.disposeAll()
        webViewPlugin = NoosaltWebViewPlugin(
            this,
            flutterEngine.dartExecutor.binaryMessenger,
        )
    }

    override fun onDestroy() {
        webViewPlugin?.disposeAll()
        webViewPlugin = null
        super.onDestroy()
    }
}
