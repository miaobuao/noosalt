import Flutter
import UIKit
import WebKit

private func parseStrictLocalhostPort(_ url: URL) -> Int? {
  guard let scheme = url.scheme?.lowercased(), scheme == "http" else {
    return nil
  }
  guard let host = url.host?.lowercased(), host == "localhost" else {
    return nil
  }
  guard let port = url.port, port > 0 && port <= 65535 else {
    return nil
  }
  return port
}

final class NoosaltWebViewPlugin: NSObject, WKNavigationDelegate {
  private let channel: FlutterMethodChannel
  private var views: [String: WKWebView] = [:]
  private var stagePorts: [String: Int] = [:]
  private var childPorts: [String: Set<Int>] = [:]

  init(messenger: FlutterBinaryMessenger) {
    self.channel = FlutterMethodChannel(name: "noosalt_webview", binaryMessenger: messenger)
    super.init()
    self.channel.setMethodCallHandler { [weak self] call, result in
      self?.handle(call, result: result)
    }
  }

  private func isAllowedUrl(_ url: URL, for viewId: String, isMainFrame: Bool) -> Bool {
    if url.absoluteString == "about:blank" { return true }
    guard let port = parseStrictLocalhostPort(url) else { return false }
    let sPort = stagePorts[viewId] ?? 0
    let cPorts = childPorts[viewId] ?? []
    if sPort == 0 && cPorts.isEmpty { return false }
    return isMainFrame ? (port == sPort) : cPorts.contains(port)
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
           self.isAllowedUrl(url, for: viewId, isMainFrame: true) {
          webView.load(URLRequest(url: url))
        }
        result(true)

      case "setAllowedLoopbackPorts":
        self.stagePorts[viewId] = (args["stagePort"] as? NSNumber)?.intValue ?? 0
        let rawList = (args["childPorts"] as? [NSNumber]) ?? []
        self.childPorts[viewId] = Set(rawList.map { $0.intValue })
        result(nil)

      case "setInterceptedKeys":
        result(nil)

      case "clearOriginData":
        if let webView = self.views[viewId],
           let rawOrigin = args["origin"] as? String,
           let originHost = URL(string: rawOrigin)?.host?.lowercased() {
          let store = webView.configuration.websiteDataStore
          let allTypes = WKWebsiteDataStore.allWebsiteDataTypes()
          store.fetchDataRecords(ofTypes: allTypes) { records in
            let matching = records.filter { $0.displayName.lowercased() == originHost }
            if matching.isEmpty {
              result(nil)
            } else {
              store.removeData(ofTypes: allTypes, for: matching) {
                result(nil)
              }
            }
          }
        } else {
          result(nil)
        }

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
              self.isAllowedUrl(url, for: viewId, isMainFrame: true) else {
          result(FlutterError(code: "FORBIDDEN_URL", message: "only registered stage localhost http URLs are allowed", details: nil))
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
        self.stagePorts.removeValue(forKey: viewId)
        self.childPorts.removeValue(forKey: viewId)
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
    guard let url = navigationAction.request.url,
          let targetFrame = navigationAction.targetFrame,
          let viewId = views.first(where: { $0.value === webView })?.key else {
      decisionHandler(.cancel)
      return
    }
    if isAllowedUrl(url, for: viewId, isMainFrame: targetFrame.isMainFrame) {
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
