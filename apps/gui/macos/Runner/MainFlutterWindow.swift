import Cocoa
import FlutterMacOS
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
  private weak var hostView: NSView?
  private var views: [String: WKWebView] = [:]

  init(messenger: FlutterBinaryMessenger, hostView: NSView) {
    self.channel = FlutterMethodChannel(name: "noosalt_webview", binaryMessenger: messenger)
    self.hostView = hostView
    super.init()
    self.channel.setMethodCallHandler { [weak self] call, result in
      self?.handle(call, result: result)
    }
  }

  private func frameForHost(_ host: NSView, args: [String: Any]) -> NSRect {
    let x = (args["x"] as? NSNumber)?.doubleValue ?? 0
    let y = (args["y"] as? NSNumber)?.doubleValue ?? 0
    let w = max(1, (args["width"] as? NSNumber)?.doubleValue ?? 1)
    let h = max(1, (args["height"] as? NSNumber)?.doubleValue ?? 1)
    let flippedY = max(0, Double(host.bounds.height) - y - h)
    return NSRect(x: x, y: flippedY, width: w, height: h)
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
        guard let host = self.hostView else {
          result(false)
          return
        }
        if let existing = self.views.removeValue(forKey: viewId) {
          existing.navigationDelegate = nil
          existing.removeFromSuperview()
        }
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        let webView = WKWebView(frame: self.frameForHost(host, args: args), configuration: config)
        webView.navigationDelegate = self
        webView.setValue(false, forKey: "drawsBackground")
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
        if let host = self.hostView, let webView = self.views[viewId] {
          webView.frame = self.frameForHost(host, args: args)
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
          guard let tiff = image?.tiffRepresentation,
                let bitmap = NSBitmapImageRep(data: tiff),
                let png = bitmap.representation(using: .png, properties: [:]) else {
            result(nil)
            return
          }
          result(FlutterStandardTypedData(bytes: png))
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

class MainFlutterWindow: NSWindow {
  private var webViewPlugin: NoosaltWebViewPlugin?

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    self.webViewPlugin = NoosaltWebViewPlugin(
      messenger: flutterViewController.engine.binaryMessenger,
      hostView: flutterViewController.view
    )

    super.awakeFromNib()
  }
}
