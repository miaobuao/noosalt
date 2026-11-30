import Cocoa
import FlutterMacOS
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

private struct InterceptedKeyRule {
  let id: String
  let keyLower: String
  let meta: Bool
  let ctrl: Bool
  let alt: Bool
  let shift: Bool
}

private let kLoopbackOnlyContentRulesJson = """
[
  {"trigger": {"url-filter": ".*"}, "action": {"type": "block"}},
  {"trigger": {"url-filter": "^http://localhost:[0-9]+/"}, "action": {"type": "ignore-previous-rules"}},
  {"trigger": {"url-filter": "^http://localhost:[0-9]+$"}, "action": {"type": "ignore-previous-rules"}},
  {"trigger": {"url-filter": "^ws://localhost:[0-9]+/"}, "action": {"type": "ignore-previous-rules"}},
  {"trigger": {"url-filter": "^ws://localhost:[0-9]+$"}, "action": {"type": "ignore-previous-rules"}},
  {"trigger": {"url-filter": "^about:blank$"}, "action": {"type": "ignore-previous-rules"}},
  {"trigger": {"url-filter": "^data:"}, "action": {"type": "ignore-previous-rules"}},
  {"trigger": {"url-filter": "^blob:http://localhost:[0-9]+/"}, "action": {"type": "ignore-previous-rules"}}
]
"""

final class SpaceWebViewPlugin: NSObject, WKNavigationDelegate, WKUIDelegate {
  private let channel: FlutterMethodChannel
  private weak var hostView: NSView?
  private var views: [String: WKWebView] = [:]
  private var stagePorts: [String: Int] = [:]
  private var childPorts: [String: Set<Int>] = [:]
  private var interceptedKeys: [String: [InterceptedKeyRule]] = [:]
  private var rulesReadyViews: Set<String> = []
  private var pendingUrls: [String: URL] = [:]
  private var cachedRuleList: WKContentRuleList?
  private var keyMonitor: Any?

  init(messenger: FlutterBinaryMessenger, hostView: NSView) {
    self.channel = FlutterMethodChannel(name: "spacekernel_webview", binaryMessenger: messenger)
    self.hostView = hostView
    super.init()
    self.channel.setMethodCallHandler { [weak self] call, result in
      self?.handle(call, result: result)
    }
    self.keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
      guard let self = self else { return event }
      return self.interceptKeyEvent(event) ? nil : event
    }
  }

  deinit {
    if let monitor = keyMonitor {
      NSEvent.removeMonitor(monitor)
    }
  }

  private func interceptKeyEvent(_ event: NSEvent) -> Bool {
    let keyName: String
    if event.keyCode == 53 {
      keyName = "escape"
    } else if let chars = event.charactersIgnoringModifiers?.lowercased(), !chars.isEmpty {
      keyName = chars
    } else {
      return false
    }
    let flags = event.modifierFlags
    let meta = flags.contains(.command)
    let ctrl = flags.contains(.control)
    let alt = flags.contains(.option)
    let shift = flags.contains(.shift)
    for (viewId, rules) in interceptedKeys {
      guard let wv = views[viewId], !wv.isHidden else { continue }
      for rule in rules where rule.keyLower == keyName && rule.meta == meta && rule.ctrl == ctrl && rule.alt == alt && rule.shift == shift {
        channel.invokeMethod("onNativeKeyIntercepted", arguments: [
          "viewId": viewId,
          "shortcutId": rule.id,
          "key": keyName,
          "meta": meta,
          "ctrl": ctrl,
          "alt": alt,
          "shift": shift,
        ])
        return true
      }
    }
    return false
  }

  private func isAllowedUrl(_ url: URL, for viewId: String, isMainFrame: Bool) -> Bool {
    if url.absoluteString == "about:blank" { return true }
    guard let port = parseStrictLocalhostPort(url) else { return false }
    let sPort = stagePorts[viewId] ?? 0
    let cPorts = childPorts[viewId] ?? []
    if sPort == 0 && cPorts.isEmpty { return false }
    return isMainFrame ? (port == sPort) : cPorts.contains(port)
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
          existing.uiDelegate = nil
          existing.removeFromSuperview()
        }
        self.rulesReadyViews.remove(viewId)
        self.pendingUrls.removeValue(forKey: viewId)
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        let webView = WKWebView(frame: self.frameForHost(host, args: args), configuration: config)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.setValue(false, forKey: "drawsBackground")
        webView.isHidden = !((args["visible"] as? Bool) ?? true)
        host.addSubview(webView)
        self.views[viewId] = webView
        if let rawUrl = args["initialUrl"] as? String,
           let url = URL(string: rawUrl),
           self.isAllowedUrl(url, for: viewId, isMainFrame: true) {
          self.pendingUrls[viewId] = url
        }
        self.installContentRulesAndLoad(viewId: viewId, webView: webView)
        result(true)

      case "setAllowedLoopbackPorts":
        self.stagePorts[viewId] = (args["stagePort"] as? NSNumber)?.intValue ?? 0
        let rawList = (args["childPorts"] as? [NSNumber]) ?? []
        self.childPorts[viewId] = Set(rawList.map { $0.intValue })
        result(nil)

      case "setInterceptedKeys":
        let rawKeys = (args["keys"] as? [[String: Any]]) ?? []
        self.interceptedKeys[viewId] = rawKeys.compactMap { entry in
          guard let key = entry["key"] as? String, !key.isEmpty else { return nil }
          return InterceptedKeyRule(
            id: (entry["id"] as? String) ?? "",
            keyLower: key.lowercased(),
            meta: (entry["meta"] as? Bool) ?? false,
            ctrl: (entry["ctrl"] as? Bool) ?? false,
            alt: (entry["alt"] as? Bool) ?? false,
            shift: (entry["shift"] as? Bool) ?? false
          )
        }
        result(nil)

      case "clearOriginData":
        let allowHostWide = (args["allowHostWideWipe"] as? Bool) ?? false
        // WKWebsiteDataRecord groups records by host without port granularity.
        // Only perform a host-wide wipe when no sibling loopback apps remain live.
        if allowHostWide,
           let webView = self.views[viewId],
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
              self.isAllowedUrl(url, for: viewId, isMainFrame: true) else {
          result(FlutterError(code: "FORBIDDEN_URL", message: "only registered stage localhost http URLs are allowed", details: nil))
          return
        }
        if self.rulesReadyViews.contains(viewId) {
          webView.load(URLRequest(url: url))
        } else {
          self.pendingUrls[viewId] = url
        }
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
        self.stagePorts.removeValue(forKey: viewId)
        self.childPorts.removeValue(forKey: viewId)
        self.interceptedKeys.removeValue(forKey: viewId)
        self.rulesReadyViews.remove(viewId)
        self.pendingUrls.removeValue(forKey: viewId)
        if let webView = self.views.removeValue(forKey: viewId) {
          webView.stopLoading()
          webView.navigationDelegate = nil
          webView.uiDelegate = nil
          webView.removeFromSuperview()
        }
        result(nil)

      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  private func installContentRulesAndLoad(viewId: String, webView: WKWebView) {
    let finish: (WKContentRuleList?) -> Void = { [weak self] ruleList in
      guard let self = self, self.views[viewId] === webView else { return }
      if let list = ruleList {
        webView.configuration.userContentController.add(list)
      }
      self.rulesReadyViews.insert(viewId)
      if let url = self.pendingUrls.removeValue(forKey: viewId),
         self.isAllowedUrl(url, for: viewId, isMainFrame: true) {
        webView.load(URLRequest(url: url))
      }
    }
    if let cached = self.cachedRuleList {
      finish(cached)
      return
    }
    guard let store = WKContentRuleListStore.default() else {
      finish(nil)
      return
    }
    store.compileContentRuleList(
      forIdentifier: "spacekernel_loopback_egress_v1",
      encodedContentRuleList: kLoopbackOnlyContentRulesJson
    ) { [weak self] ruleList, _ in
      DispatchQueue.main.async {
        if let list = ruleList {
          self?.cachedRuleList = list
        }
        finish(ruleList)
      }
    }
  }

  func webView(
    _ webView: WKWebView,
    createWebViewWith configuration: WKWebViewConfiguration,
    for navigationAction: WKNavigationAction,
    windowFeatures: WKWindowFeatures
  ) -> WKWebView? {
    return nil
  }

  @available(macOS 12.0, *)
  func webView(
    _ webView: WKWebView,
    requestMediaCapturePermissionFor origin: WKSecurityOrigin,
    initiatedByFrame frame: WKFrameInfo,
    type: WKMediaCaptureType,
    decisionHandler: @escaping (WKPermissionDecision) -> Void
  ) {
    guard type == .microphone,
          frame.isMainFrame,
          let viewId = views.first(where: { $0.value === webView })?.key,
          let stagePort = stagePorts[viewId],
          stagePort > 0,
          origin.`protocol`.lowercased() == "http",
          origin.host.lowercased() == "localhost",
          origin.port == stagePort else {
      decisionHandler(.deny)
      return
    }
    decisionHandler(.grant)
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

class MainFlutterWindow: NSWindow {
  private var webViewPlugin: SpaceWebViewPlugin?

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    self.webViewPlugin = SpaceWebViewPlugin(
      messenger: flutterViewController.engine.binaryMessenger,
      hostView: flutterViewController.view
    )

    super.awakeFromNib()
  }
}
