import Flutter
import UIKit
import WebKit

private func isLoopbackHttpUrl(_ url: URL) -> Bool {
  guard let scheme = url.scheme?.lowercased(), scheme == "http" else {
    return false
  }
  guard let host = url.host?.lowercased() else {
    return false
  }
  return host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
}

final class NoosaltWebViewPlugin: NSObject, WKNavigationDelegate {
  private let channel: FlutterMethodChannel
  private var views: [String: WKWebView] = [:]

  init(messenger: FlutterBinaryMessenger) {
    self.channel = FlutterMethodChannel(name: "noosalt_webview", binaryMessenger: messenger)
    super.init()
    self.channel.setMethodCallHandler { [weak self] call, result in
      self?.handle(call, result: result)
    }
  }

  private func rootHostView() -> UIView? {
    for scene in UIApplication.shared.connectedScenes {
      guard let windowScene = scene as? UIWindowScene else { continue }
      if let keyWindow = windowScene.windows.first(where: { $0.isKeyWindow }) {
        return keyWindow.rootViewController?.view ?? keyWindow
      }
      if let firstWindow = windowScene.windows.first {
        return firstWindow.rootViewController?.view ?? firstWindow
      }
    }
    return nil
  }

  private func rectFromArgs(_ args: [String: Any]) -> CGRect {
    let x = (args["x"] as? NSNumber)?.doubleValue ?? 0
    let y = (args["y"] as? NSNumber)?.doubleValue ?? 0
    let w = max(1, (args["width"] as? NSNumber)?.doubleValue ?? 1)
    let h = max(1, (args["height"] as? NSNumber)?.doubleValue ?? 1)
    return CGRect(x: x, y: y, width: w, height: h)
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = (call.arguments as? [String: Any]) ?? [:]
    guard let viewId = args["viewId"] as? String, !viewId.isEmpty else {
      result(FlutterError(code: "INVALID_ARGS", message: "viewId is required", details: nil))
      return
    }

    DispatchQueue.main.async { [weak self] in
      guard let self = self else {
        result(nil)
        return
      }
      switch call.method {
      case "create":
        guard let host = self.rootHostView() else {
          result(false)
          return
        }
        if let existing = self.views.removeValue(forKey: viewId) {
          existing.navigationDelegate = nil
          existing.removeFromSuperview()
        }
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.allowsInlineMediaPlayback = true
        let webView = WKWebView(frame: self.rectFromArgs(args), configuration: config)
        webView.navigationDelegate = self
        webView.isOpaque = false
        webView.backgroundColor = .clear
        webView.scrollView.backgroundColor = .clear
        webView.isHidden = !((args["visible"] as? Bool) ?? true)
        host.addSubview(webView)
        self.views[viewId] = webView
        if let rawUrl = args["initialUrl"] as? String,
           let url = URL(string: rawUrl),
           isLoopbackHttpUrl(url) {
          webView.load(URLRequest(url: url))
        }
        result(true)

      case "setBounds":
        if let webView = self.views[viewId] {
          webView.frame = self.rectFromArgs(args)
        }
        result(nil)

      case "setVisible":
        if let webView = self.views[viewId] {
          let visible = (args["visible"] as? Bool) ?? true
          webView.isHidden = !visible
        }
        result(nil)

      case "loadUrl":
        guard let webView = self.views[viewId],
              let rawUrl = args["url"] as? String,
              let url = URL(string: rawUrl),
              isLoopbackHttpUrl(url) else {
          result(FlutterError(code: "FORBIDDEN_URL", message: "only loopback http URLs are allowed", details: nil))
          return
        }
        webView.load(URLRequest(url: url))
        result(nil)

      case "snapshot":
        guard let webView = self.views[viewId], !webView.isHidden else {
          result(nil)
          return
        }
        let snapConfig = WKSnapshotConfiguration()
        webView.takeSnapshot(with: snapConfig) { image, _ in
          guard let pngData = image?.pngData() else {
            result(nil)
            return
          }
          result(FlutterStandardTypedData(bytes: pngData))
        }

      case "dispose":
        if let webView = self.views.removeValue(forKey: viewId) {
          webView.stopLoading()
          webView.navigationDelegate = nil
          webView.removeFromSuperview()
        }
        result(nil)

      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  func webView(
    _ webView: WKWebView,
    decidePolicyFor navigationAction: WKNavigationAction,
    decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
  ) {
    guard let url = navigationAction.request.url else {
      decisionHandler(.cancel)
      return
    }
    if url.absoluteString == "about:blank" || isLoopbackHttpUrl(url) {
      decisionHandler(.allow)
    } else {
      decisionHandler(.cancel)
    }
  }
}

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var webViewPlugin: NoosaltWebViewPlugin?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "NoosaltWebViewPlugin") {
      self.webViewPlugin = NoosaltWebViewPlugin(messenger: registrar.messenger())
    }
  }
}
