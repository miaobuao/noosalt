package spacekernel.host

import android.os.Bundle
import android.view.KeyEvent
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine

class MainActivity : FlutterActivity() {
    private var webViewPlugin: SpaceWebViewPlugin? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AndroidKeystoreHelper.ensureInitialized(applicationContext)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        webViewPlugin?.disposeAll()
        webViewPlugin = SpaceWebViewPlugin(
            this,
            flutterEngine.dartExecutor.binaryMessenger,
        )
    }

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        if (webViewPlugin?.handleKeyEvent(event) == true) {
            return true
        }
        return super.dispatchKeyEvent(event)
    }

    override fun onDestroy() {
        webViewPlugin?.disposeAll()
        webViewPlugin = null
        super.onDestroy()
    }
}
