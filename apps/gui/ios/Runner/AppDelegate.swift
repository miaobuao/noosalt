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

private struct InterceptedKeyRule {
  let id: String
  let keyLower: String
  let meta: Bool
  let ctrl: Bool
  let alt: Bool
  let shift: Bool

  func uiKeyInput() -> String? {
    switch keyLower {
    case "escape": return UIKeyCommand.inputEscape
    case "tab": return "\t"
    case "enter": return "\r"
    case "arrowup": return UIKeyCommand.inputUpArrow
    case "arrowdown": return UIKeyCommand.inputDownArrow
    case "arrowleft": return UIKeyCommand.inputLeftArrow
    case "arrowright": return UIKeyCommand.inputRightArrow
    default:
      return keyLower.count == 1 ? keyLower : nil
    }
  }

  func modifierFlags() -> UIKeyModifierFlags {
    var flags: UIKeyModifierFlags = []
    if meta { flags.insert(.command) }
    if ctrl { flags.insert(.control) }
    if alt { flags.insert(.alternate) }
    if shift { flags.insert(.shift) }
    return flags
  }
}

private final class SpaceStageWebView: WKWebView {
  var interceptedKeyRules: [InterceptedKeyRule] = []
  var onKeyIntercepted: ((InterceptedKeyRule) -> Void)?

  override var keyCommands: [UIKeyCommand]? {
    var cmds = super.keyCommands ?? []
    for (idx, rule) in interceptedKeyRules.enumerated() {
      guard let input = rule.uiKeyInput() else { continue }
      let cmd = UIKeyCommand(
        input: input,
        modifierFlags: rule.modifierFlags(),
        action: #selector(handleInterceptedKeyCommand(_:))
      )
      cmd.accessibilityLabel = String(idx)
      if #available(iOS 15.0, *) {
        cmd.wantsPriorityOverSystemBehavior = true
      }
      cmds.append(cmd)
    }
    return cmds
  }

  @objc private func handleInterceptedKeyCommand(_ sender: UIKeyCommand) {
    if let rawIdx = sender.accessibilityLabel,
       let idx = Int(rawIdx),
       idx >= 0 && idx < interceptedKeyRules.count {
      onKeyIntercepted?(interceptedKeyRules[idx])
      return
    }
    let flags = sender.modifierFlags
    for rule in interceptedKeyRules {
      if rule.uiKeyInput() == sender.input && rule.modifierFlags() == flags {
        onKeyIntercepted?(rule)
        return
      }
    }
  }
}

final class SpaceWebViewPlugin: NSObject, WKNavigationDelegate, WKUIDelegate {
  private let channel: FlutterMethodChannel
  private var views: [String: SpaceStageWebView] = [:]
  private var stagePorts: [String: Int] = [:]
  private var childPorts: [String: Set<Int>] = [:]
  private var interceptedKeys: [String: [InterceptedKeyRule]] = [:]
  private var rulesReadyViews: Set<String> = []
  private var pendingUrls: [String: URL] = [:]
  private var cachedRuleList: WKContentRuleList?

  init(messenger: FlutterBinaryMessenger) {
    self.channel = FlutterMethodChannel(name: "spacekernel_webview", binaryMessenger: messenger)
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
          existing.uiDelegate = nil
          existing.removeFromSuperview()
        }
        self.rulesReadyViews.remove(viewId)
        self.pendingUrls.removeValue(forKey: viewId)
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.allowsInlineMediaPlayback = true
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        let webView = SpaceStageWebView(frame: self.rectFromArgs(args), configuration: config)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.isOpaque = false
        webView.backgroundColor = .clear
        webView.scrollView.backgroundColor = .clear
        webView.isHidden = !((args["visible"] as? Bool) ?? true)
        webView.interceptedKeyRules = self.interceptedKeys[viewId] ?? []
        webView.onKeyIntercepted = { [weak self] rule in
          self?.channel.invokeMethod("onNativeKeyIntercepted", arguments: [
            "viewId": viewId,
            "shortcutId": rule.id,
            "key": rule.keyLower,
            "meta": rule.meta,
            "ctrl": rule.ctrl,
            "alt": rule.alt,
            "shift": rule.shift,
          ])
        }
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
        let parsed: [InterceptedKeyRule] = rawKeys.compactMap { entry in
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
        self.interceptedKeys[viewId] = parsed
        self.views[viewId]?.interceptedKeyRules = parsed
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
          guard let pngData = image?.pngData() else {
            result(nil)
            return
          }
          result(FlutterStandardTypedData(bytes: pngData))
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

  private func installContentRulesAndLoad(viewId: String, webView: SpaceStageWebView) {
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

  @available(iOS 15.0, *)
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

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var webViewPlugin: SpaceWebViewPlugin?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "SpaceWebViewPlugin") {
      self.webViewPlugin = SpaceWebViewPlugin(messenger: registrar.messenger())
    }
  }
}
