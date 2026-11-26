#include "noosalt_webview_plugin.h"

#include <objbase.h>
#include <unknwn.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <unordered_set>

namespace {

// Minimal WebView2 COM ABI declarations so the runner builds with zero NuGet
// or external SDK dependencies while respecting _HAS_EXCEPTIONS=0.
struct ICoreWebView2;
struct ICoreWebView2Controller;
struct ICoreWebView2Environment;
struct ICoreWebView2NavigationStartingEventArgs;
struct ICoreWebView2NavigationStartingEventHandler;
struct ICoreWebView2NewWindowRequestedEventArgs;
struct ICoreWebView2NewWindowRequestedEventHandler;
struct ICoreWebView2CreateCoreWebView2ControllerCompletedHandler;
struct ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler;

MIDL_INTERFACE("5b495469-e119-438a-9b18-7604f25f2e49")
ICoreWebView2NavigationStartingEventArgs : public IUnknown {
 public:
  virtual HRESULT STDMETHODCALLTYPE get_Uri(LPWSTR* uri) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_IsUserInitiated(BOOL* is_user_initiated) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_IsRedirected(BOOL* is_redirected) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_RequestHeaders(IUnknown** request_headers) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_Cancel(BOOL* cancel) = 0;
  virtual HRESULT STDMETHODCALLTYPE put_Cancel(BOOL cancel) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_NavigationId(UINT64* navigation_id) = 0;
};

MIDL_INTERFACE("9adbe429-f36d-432b-9ddc-f8881fbd76e3")
ICoreWebView2NavigationStartingEventHandler : public IUnknown {
 public:
  virtual HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2* sender,
      ICoreWebView2NavigationStartingEventArgs* args) = 0;
};

MIDL_INTERFACE("34acb11c-fc37-4418-9132-f9c21d1eafb9")
ICoreWebView2NewWindowRequestedEventArgs : public IUnknown {
 public:
  virtual HRESULT STDMETHODCALLTYPE get_Uri(LPWSTR* uri) = 0;
  virtual HRESULT STDMETHODCALLTYPE put_NewWindow(ICoreWebView2* new_window) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_NewWindow(ICoreWebView2** new_window) = 0;
  virtual HRESULT STDMETHODCALLTYPE put_Handled(BOOL handled) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_Handled(BOOL* handled) = 0;
};

MIDL_INTERFACE("d4c185fe-c81c-4989-97af-2d3fa7ab5651")
ICoreWebView2NewWindowRequestedEventHandler : public IUnknown {
 public:
  virtual HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2* sender,
      ICoreWebView2NewWindowRequestedEventArgs* args) = 0;
};

MIDL_INTERFACE("76eceacb-0462-4d94-ac83-423a6793775e")
ICoreWebView2 : public IUnknown {
 public:
  virtual HRESULT STDMETHODCALLTYPE get_Settings(IUnknown** settings) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_Source(LPWSTR* uri) = 0;
  virtual HRESULT STDMETHODCALLTYPE Navigate(LPCWSTR uri) = 0;
  virtual HRESULT STDMETHODCALLTYPE NavigateToString(LPCWSTR html_content) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_NavigationStarting(
      ICoreWebView2NavigationStartingEventHandler* event_handler,
      int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_NavigationStarting(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_ContentLoading(
      IUnknown* event_handler, int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_ContentLoading(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_SourceChanged(
      IUnknown* event_handler, int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_SourceChanged(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_HistoryChanged(
      IUnknown* event_handler, int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_HistoryChanged(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_NavigationCompleted(
      IUnknown* event_handler, int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_NavigationCompleted(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_FrameNavigationStarting(
      ICoreWebView2NavigationStartingEventHandler* event_handler,
      int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_FrameNavigationStarting(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_FrameNavigationCompleted(
      IUnknown* event_handler, int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_FrameNavigationCompleted(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_ScriptDialogOpening(
      IUnknown* event_handler, int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_ScriptDialogOpening(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_PermissionRequested(
      IUnknown* event_handler, int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_PermissionRequested(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_ProcessFailed(
      IUnknown* event_handler, int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_ProcessFailed(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE AddScriptToExecuteOnDocumentCreated(
      LPCWSTR java_script, IUnknown* handler) = 0;
  virtual HRESULT STDMETHODCALLTYPE RemoveScriptToExecuteOnDocumentCreated(
      LPCWSTR id) = 0;
  virtual HRESULT STDMETHODCALLTYPE ExecuteScript(
      LPCWSTR java_script, IUnknown* handler) = 0;
  virtual HRESULT STDMETHODCALLTYPE CapturePreview(
      int image_format, IUnknown* image_stream, IUnknown* handler) = 0;
  virtual HRESULT STDMETHODCALLTYPE Reload() = 0;
  virtual HRESULT STDMETHODCALLTYPE PostWebMessageAsJson(LPCWSTR json) = 0;
  virtual HRESULT STDMETHODCALLTYPE PostWebMessageAsString(LPCWSTR msg) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_WebMessageReceived(
      IUnknown* event_handler, int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_WebMessageReceived(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE CallDevToolsProtocolMethod(
      LPCWSTR method_name, LPCWSTR parameters_as_json, IUnknown* handler) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_BrowserProcessId(UINT32* value) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_CanGoBack(BOOL* can_go_back) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_CanGoForward(BOOL* can_go_forward) = 0;
  virtual HRESULT STDMETHODCALLTYPE GoBack() = 0;
  virtual HRESULT STDMETHODCALLTYPE GoForward() = 0;
  virtual HRESULT STDMETHODCALLTYPE GetDevToolsProtocolEventReceiver(
      LPCWSTR event_name, IUnknown** receiver) = 0;
  virtual HRESULT STDMETHODCALLTYPE Stop() = 0;
  virtual HRESULT STDMETHODCALLTYPE add_NewWindowRequested(
      ICoreWebView2NewWindowRequestedEventHandler* event_handler,
      int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_NewWindowRequested(int64_t token) = 0;
};

MIDL_INTERFACE("4d00c0d1-9434-4eb6-80cb-8df148016863")
ICoreWebView2Controller : public IUnknown {
 public:
  virtual HRESULT STDMETHODCALLTYPE get_IsVisible(BOOL* is_visible) = 0;
  virtual HRESULT STDMETHODCALLTYPE put_IsVisible(BOOL is_visible) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_Bounds(RECT* bounds) = 0;
  virtual HRESULT STDMETHODCALLTYPE put_Bounds(RECT bounds) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_ZoomFactor(double* zoom_factor) = 0;
  virtual HRESULT STDMETHODCALLTYPE put_ZoomFactor(double zoom_factor) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_ZoomFactorChanged(
      IUnknown* event_handler, int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_ZoomFactorChanged(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE SetBoundsAndZoomFactor(
      RECT bounds, double zoom_factor) = 0;
  virtual HRESULT STDMETHODCALLTYPE MoveFocus(int reason) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_MoveFocusRequested(
      IUnknown* event_handler, int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_MoveFocusRequested(
      int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_GotFocus(IUnknown* event_handler,
                                                 int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_GotFocus(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_LostFocus(IUnknown* event_handler,
                                                  int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_LostFocus(int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE add_AcceleratorKeyPressed(
      IUnknown* event_handler, int64_t* token) = 0;
  virtual HRESULT STDMETHODCALLTYPE remove_AcceleratorKeyPressed(
      int64_t token) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_ParentWindow(HWND* parent_window) = 0;
  virtual HRESULT STDMETHODCALLTYPE put_ParentWindow(HWND parent_window) = 0;
  virtual HRESULT STDMETHODCALLTYPE NotifyParentWindowPositionChanged() = 0;
  virtual HRESULT STDMETHODCALLTYPE Close() = 0;
  virtual HRESULT STDMETHODCALLTYPE get_CoreWebView2(
      ICoreWebView2** core_webview2) = 0;
};

MIDL_INTERFACE("b96d755e-0319-4e92-a296-23436f46a1fc")
ICoreWebView2Environment : public IUnknown {
 public:
  virtual HRESULT STDMETHODCALLTYPE CreateCoreWebView2Controller(
      HWND parent_window,
      ICoreWebView2CreateCoreWebView2ControllerCompletedHandler* handler) = 0;
};

MIDL_INTERFACE("6c4819f3-c9b7-4260-8127-c9f5bde7f68c")
ICoreWebView2CreateCoreWebView2ControllerCompletedHandler : public IUnknown {
 public:
  virtual HRESULT STDMETHODCALLTYPE Invoke(
      HRESULT error_code,
      ICoreWebView2Controller* created_controller) = 0;
};

MIDL_INTERFACE("4e8a3389-c9d8-4bd2-b6b5-124fee6cc14d")
ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler : public IUnknown {
 public:
  virtual HRESULT STDMETHODCALLTYPE Invoke(
      HRESULT error_code,
      ICoreWebView2Environment* created_environment) = 0;
};

using CreateCoreWebView2EnvironmentWithOptionsFn = HRESULT(STDAPICALLTYPE*)(
    PCWSTR browser_executable_folder,
    PCWSTR user_data_folder,
    IUnknown* environment_options,
    ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler* handler);

double LookupDouble(const flutter::EncodableMap& map,
                    const char* key,
                    double fallback) {
  auto it = map.find(flutter::EncodableValue(key));
  if (it == map.end()) return fallback;
  if (const auto* d = std::get_if<double>(&it->second)) return *d;
  if (const auto* i = std::get_if<int32_t>(&it->second)) {
    return static_cast<double>(*i);
  }
  if (const auto* i64 = std::get_if<int64_t>(&it->second)) {
    return static_cast<double>(*i64);
  }
  return fallback;
}

bool LookupBool(const flutter::EncodableMap& map,
                const char* key,
                bool fallback) {
  auto it = map.find(flutter::EncodableValue(key));
  if (it == map.end()) return fallback;
  if (const auto* b = std::get_if<bool>(&it->second)) return *b;
  return fallback;
}

std::string LookupString(const flutter::EncodableMap& map, const char* key) {
  auto it = map.find(flutter::EncodableValue(key));
  if (it == map.end()) return std::string();
  if (const auto* s = std::get_if<std::string>(&it->second)) return *s;
  return std::string();
}

}  // namespace

struct NoosaltWebViewPlugin::ViewEntry {
  HWND host_hwnd = nullptr;
  ICoreWebView2Controller* controller = nullptr;
  ICoreWebView2* webview = nullptr;
  RECT bounds = {0, 0, 1, 1};
  bool visible = true;
  bool disposed = false;
  int stage_port = 0;
  std::unordered_set<int> child_ports;
  int64_t nav_token = 0;
  int64_t frame_nav_token = 0;
  int64_t new_win_token = 0;
  std::wstring pending_url;

  ~ViewEntry() {
    disposed = true;
    if (webview != nullptr) {
      if (nav_token != 0) webview->remove_NavigationStarting(nav_token);
      if (frame_nav_token != 0) webview->remove_FrameNavigationStarting(frame_nav_token);
      if (new_win_token != 0) webview->remove_NewWindowRequested(new_win_token);
      webview->Release();
      webview = nullptr;
    }
    if (controller != nullptr) {
      controller->Close();
      controller->Release();
      controller = nullptr;
    }
    if (host_hwnd != nullptr && IsWindow(host_hwnd)) {
      DestroyWindow(host_hwnd);
      host_hwnd = nullptr;
    }
  }
};

namespace {

bool ParseStrictLocalhostPortWide(const std::wstring& uri, int* out_port) {
  static const wchar_t kPrefix[] = L"http://localhost:";
  const size_t prefix_len = wcslen(kPrefix);
  if (uri.size() <= prefix_len || uri.compare(0, prefix_len, kPrefix) != 0) {
    return false;
  }
  size_t i = prefix_len;
  int port = 0;
  size_t digits = 0;
  while (i < uri.size() && uri[i] >= L'0' && uri[i] <= L'9') {
    port = port * 10 + static_cast<int>(uri[i] - L'0');
    digits += 1;
    i += 1;
    if (port > 65535) return false;
  }
  if (digits == 0 || port <= 0) return false;
  if (i < uri.size() && uri[i] != L'/' && uri[i] != L'?' && uri[i] != L'#') {
    return false;
  }
  *out_port = port;
  return true;
}

bool IsAllowedNavigationForEntry(const NoosaltWebViewPlugin::ViewEntry* entry,
                                 const std::wstring& uri,
                                 bool is_main_frame) {
  if (entry == nullptr || entry->disposed) return false;
  if (uri == L"about:blank") return true;
  int port = 0;
  if (!ParseStrictLocalhostPortWide(uri, &port)) return false;
  if (entry->stage_port == 0 && entry->child_ports.empty()) {
    return false;
  }
  if (is_main_frame) {
    return entry->stage_port > 0 && port == entry->stage_port;
  }
  return entry->child_ports.find(port) != entry->child_ports.end();
}

class NavigationGuardHandler final
    : public ICoreWebView2NavigationStartingEventHandler {
 public:
  NavigationGuardHandler(NoosaltWebViewPlugin::ViewEntry* entry,
                         bool is_main_frame)
      : entry_(entry), is_main_frame_(is_main_frame) {}

  ULONG STDMETHODCALLTYPE AddRef() override {
    return static_cast<ULONG>(InterlockedIncrement(&ref_count_));
  }
  ULONG STDMETHODCALLTYPE Release() override {
    ULONG count = static_cast<ULONG>(InterlockedDecrement(&ref_count_));
    if (count == 0) delete this;
    return count;
  }
  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
    if (ppv == nullptr) return E_POINTER;
    if (riid == IID_IUnknown ||
        riid == __uuidof(ICoreWebView2NavigationStartingEventHandler)) {
      *ppv = static_cast<ICoreWebView2NavigationStartingEventHandler*>(this);
      AddRef();
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }

  HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2*,
      ICoreWebView2NavigationStartingEventArgs* args) override {
    if (args == nullptr) return S_OK;
    LPWSTR raw_uri = nullptr;
    if (SUCCEEDED(args->get_Uri(&raw_uri)) && raw_uri != nullptr) {
      std::wstring uri(raw_uri);
      CoTaskMemFree(raw_uri);
      if (!IsAllowedNavigationForEntry(entry_, uri, is_main_frame_)) {
        args->put_Cancel(TRUE);
      }
    } else {
      args->put_Cancel(TRUE);
    }
    return S_OK;
  }

 private:
  volatile LONG ref_count_ = 1;
  NoosaltWebViewPlugin::ViewEntry* entry_;
  bool is_main_frame_;
};

class BlockNewWindowHandler final
    : public ICoreWebView2NewWindowRequestedEventHandler {
 public:
  ULONG STDMETHODCALLTYPE AddRef() override {
    return static_cast<ULONG>(InterlockedIncrement(&ref_count_));
  }
  ULONG STDMETHODCALLTYPE Release() override {
    ULONG count = static_cast<ULONG>(InterlockedDecrement(&ref_count_));
    if (count == 0) delete this;
    return count;
  }
  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
    if (ppv == nullptr) return E_POINTER;
    if (riid == IID_IUnknown ||
        riid == __uuidof(ICoreWebView2NewWindowRequestedEventHandler)) {
      *ppv = static_cast<ICoreWebView2NewWindowRequestedEventHandler*>(this);
      AddRef();
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }

  HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2*,
      ICoreWebView2NewWindowRequestedEventArgs* args) override {
    if (args != nullptr) {
      args->put_Handled(TRUE);
    }
    return S_OK;
  }

 private:
  volatile LONG ref_count_ = 1;
};

class ControllerCompletedHandler final
    : public ICoreWebView2CreateCoreWebView2ControllerCompletedHandler {
 public:
  explicit ControllerCompletedHandler(NoosaltWebViewPlugin::ViewEntry* entry)
      : entry_(entry) {}

  ULONG STDMETHODCALLTYPE AddRef() override {
    return static_cast<ULONG>(InterlockedIncrement(&ref_count_));
  }
  ULONG STDMETHODCALLTYPE Release() override {
    ULONG count = static_cast<ULONG>(InterlockedDecrement(&ref_count_));
    if (count == 0) delete this;
    return count;
  }
  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
    if (ppv == nullptr) return E_POINTER;
    if (riid == IID_IUnknown ||
        riid == __uuidof(
                    ICoreWebView2CreateCoreWebView2ControllerCompletedHandler)) {
      *ppv = static_cast<
          ICoreWebView2CreateCoreWebView2ControllerCompletedHandler*>(this);
      AddRef();
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }

  HRESULT STDMETHODCALLTYPE Invoke(
      HRESULT error_code,
      ICoreWebView2Controller* created_controller) override {
    if (FAILED(error_code) || created_controller == nullptr ||
        entry_ == nullptr || entry_->disposed) {
      return S_OK;
    }
    created_controller->AddRef();
    entry_->controller = created_controller;
    ICoreWebView2* webview = nullptr;
    if (SUCCEEDED(created_controller->get_CoreWebView2(&webview)) &&
        webview != nullptr) {
      entry_->webview = webview;
      auto* main_guard = new NavigationGuardHandler(entry_, true);
      webview->add_NavigationStarting(main_guard, &entry_->nav_token);
      main_guard->Release();
      auto* frame_guard = new NavigationGuardHandler(entry_, false);
      webview->add_FrameNavigationStarting(frame_guard, &entry_->frame_nav_token);
      frame_guard->Release();
      auto* popup_guard = new BlockNewWindowHandler();
      webview->add_NewWindowRequested(popup_guard, &entry_->new_win_token);
      popup_guard->Release();
    }
    RECT client_rect = {0, 0, entry_->bounds.right - entry_->bounds.left,
                        entry_->bounds.bottom - entry_->bounds.top};
    entry_->controller->put_Bounds(client_rect);
    entry_->controller->put_IsVisible(entry_->visible ? TRUE : FALSE);
    if (entry_->webview != nullptr && !entry_->pending_url.empty() &&
        IsAllowedNavigationForEntry(entry_, entry_->pending_url, true)) {
      entry_->webview->Navigate(entry_->pending_url.c_str());
    }
    return S_OK;
  }

 private:
  volatile LONG ref_count_ = 1;
  NoosaltWebViewPlugin::ViewEntry* entry_;
};

class EnvironmentCompletedHandler final
    : public ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler {
 public:
  explicit EnvironmentCompletedHandler(NoosaltWebViewPlugin::ViewEntry* entry)
      : entry_(entry) {}

  ULONG STDMETHODCALLTYPE AddRef() override {
    return static_cast<ULONG>(InterlockedIncrement(&ref_count_));
  }
  ULONG STDMETHODCALLTYPE Release() override {
    ULONG count = static_cast<ULONG>(InterlockedDecrement(&ref_count_));
    if (count == 0) delete this;
    return count;
  }
  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
    if (ppv == nullptr) return E_POINTER;
    if (riid == IID_IUnknown ||
        riid ==
            __uuidof(
                ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler)) {
      *ppv = static_cast<
          ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler*>(this);
      AddRef();
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }

  HRESULT STDMETHODCALLTYPE Invoke(
      HRESULT error_code,
      ICoreWebView2Environment* created_environment) override {
    if (FAILED(error_code) || created_environment == nullptr ||
        entry_ == nullptr || entry_->disposed || entry_->host_hwnd == nullptr) {
      return S_OK;
    }
    auto* ctrl_handler = new ControllerCompletedHandler(entry_);
    created_environment->CreateCoreWebView2Controller(entry_->host_hwnd,
                                                      ctrl_handler);
    ctrl_handler->Release();
    return S_OK;
  }

 private:
  volatile LONG ref_count_ = 1;
  NoosaltWebViewPlugin::ViewEntry* entry_;
};

}  // namespace

NoosaltWebViewPlugin::NoosaltWebViewPlugin(flutter::BinaryMessenger* messenger,
                                           HWND parent_hwnd)
    : parent_hwnd_(parent_hwnd) {
  webview2_loader_ = LoadLibraryW(L"WebView2Loader.dll");
  channel_ = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
      messenger, "noosalt_webview",
      &flutter::StandardMethodCodec::GetInstance());
  channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>
                 result) { HandleMethodCall(call, std::move(result)); });
}

NoosaltWebViewPlugin::~NoosaltWebViewPlugin() { DisposeAll(); }

void NoosaltWebViewPlugin::DisposeAll() {
  views_.clear();
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
    channel_.reset();
  }
  if (webview2_loader_ != nullptr) {
    FreeLibrary(webview2_loader_);
    webview2_loader_ = nullptr;
  }
}

bool NoosaltWebViewPlugin::IsLoopbackHttpUrl(const std::string& url) {
  if (url == "about:blank") return true;
  static constexpr const char* kPrefix = "http://localhost:";
  const size_t prefix_len = std::strlen(kPrefix);
  if (url.rfind(kPrefix, 0) != 0) return false;
  size_t pos = prefix_len;
  if (pos >= url.size() || url[pos] < '1' || url[pos] > '9') return false;
  int port = 0;
  while (pos < url.size() && url[pos] >= '0' && url[pos] <= '9') {
    port = port * 10 + (url[pos] - '0');
    if (port > 65535) return false;
    ++pos;
  }
  return pos == url.size() || url[pos] == '/' || url[pos] == '?' ||
         url[pos] == '#';
}

std::wstring NoosaltWebViewPlugin::Utf8ToWide(const std::string& utf8) {
  if (utf8.empty()) return std::wstring();
  int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(),
                                static_cast<int>(utf8.size()), nullptr, 0);
  if (len <= 0) return std::wstring();
  std::wstring out(static_cast<size_t>(len), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()),
                      out.data(), len);
  return out;
}

RECT NoosaltWebViewPlugin::ComputeScaledRect(double x,
                                             double y,
                                             double width,
                                             double height) const {
  UINT dpi = (parent_hwnd_ != nullptr) ? GetDpiForWindow(parent_hwnd_) : 96;
  const double scale = static_cast<double>(dpi) / 96.0;
  const LONG left = static_cast<LONG>(std::lround(x * scale));
  const LONG top = static_cast<LONG>(std::lround(y * scale));
  const LONG w = std::max<LONG>(1, static_cast<LONG>(std::lround(width * scale)));
  const LONG h = std::max<LONG>(1, static_cast<LONG>(std::lround(height * scale)));
  RECT rect = {left, top, left + w, top + h};
  return rect;
}

void NoosaltWebViewPlugin::HandleMethodCall(
    const flutter::MethodCall<flutter::EncodableValue>& method_call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const auto* args =
      std::get_if<flutter::EncodableMap>(method_call.arguments());
  if (args == nullptr) {
    result->Error("INVALID_ARGS", "map arguments required");
    return;
  }
  const std::string view_id = LookupString(*args, "viewId");
  if (view_id.empty()) {
    result->Error("INVALID_ARGS", "viewId is required");
    return;
  }

  const std::string& method = method_call.method_name();
  if (method == "create") {
    if (parent_hwnd_ == nullptr || webview2_loader_ == nullptr) {
      result->Success(flutter::EncodableValue(false));
      return;
    }
    auto create_env = reinterpret_cast<CreateCoreWebView2EnvironmentWithOptionsFn>(
        GetProcAddress(webview2_loader_,
                       "CreateCoreWebView2EnvironmentWithOptions"));
    if (create_env == nullptr) {
      result->Success(flutter::EncodableValue(false));
      return;
    }

    views_.erase(view_id);
    auto entry = std::make_unique<ViewEntry>();
    entry->bounds = ComputeScaledRect(LookupDouble(*args, "x", 0.0),
                                      LookupDouble(*args, "y", 0.0),
                                      LookupDouble(*args, "width", 1.0),
                                      LookupDouble(*args, "height", 1.0));
    entry->visible = LookupBool(*args, "visible", true);
    const std::string initial_url = LookupString(*args, "initialUrl");
    if (!initial_url.empty() && IsLoopbackHttpUrl(initial_url)) {
      entry->pending_url = Utf8ToWide(initial_url);
    }

    entry->host_hwnd = CreateWindowExW(
        0, L"STATIC", L"",
        WS_CHILD | WS_CLIPCHILDREN | (entry->visible ? WS_VISIBLE : 0),
        entry->bounds.left, entry->bounds.top,
        entry->bounds.right - entry->bounds.left,
        entry->bounds.bottom - entry->bounds.top, parent_hwnd_, nullptr,
        GetModuleHandleW(nullptr), nullptr);
    if (entry->host_hwnd == nullptr) {
      result->Success(flutter::EncodableValue(false));
      return;
    }

    ViewEntry* raw_entry = entry.get();
    views_[view_id] = std::move(entry);

    auto* env_handler = new EnvironmentCompletedHandler(raw_entry);
    create_env(nullptr, nullptr, nullptr, env_handler);
    env_handler->Release();

    result->Success(flutter::EncodableValue(true));
    return;
  }

  if (method == "setBounds") {
    auto it = views_.find(view_id);
    if (it != views_.end()) {
      ViewEntry* entry = it->second.get();
      entry->bounds = ComputeScaledRect(LookupDouble(*args, "x", 0.0),
                                        LookupDouble(*args, "y", 0.0),
                                        LookupDouble(*args, "width", 1.0),
                                        LookupDouble(*args, "height", 1.0));
      const int w = entry->bounds.right - entry->bounds.left;
      const int h = entry->bounds.bottom - entry->bounds.top;
      if (entry->host_hwnd != nullptr) {
        MoveWindow(entry->host_hwnd, entry->bounds.left, entry->bounds.top, w,
                   h, TRUE);
      }
      if (entry->controller != nullptr) {
        RECT client_rect = {0, 0, w, h};
        entry->controller->put_Bounds(client_rect);
      }
    }
    result->Success();
    return;
  }

  if (method == "setVisible") {
    auto it = views_.find(view_id);
    if (it != views_.end()) {
      ViewEntry* entry = it->second.get();
      entry->visible = LookupBool(*args, "visible", true);
      if (entry->host_hwnd != nullptr) {
        ShowWindow(entry->host_hwnd, entry->visible ? SW_SHOW : SW_HIDE);
      }
      if (entry->controller != nullptr) {
        entry->controller->put_IsVisible(entry->visible ? TRUE : FALSE);
      }
    }
    result->Success();
    return;
  }

  if (method == "loadUrl") {
    auto it = views_.find(view_id);
    const std::string url = LookupString(*args, "url");
    if (it == views_.end() || url.empty() || !IsLoopbackHttpUrl(url)) {
      result->Error("FORBIDDEN_URL", "only loopback http URLs are allowed");
      return;
    }
    ViewEntry* entry = it->second.get();
    std::wstring wide_url = Utf8ToWide(url);
    if (!IsAllowedNavigationForEntry(entry, wide_url, true)) {
      result->Error("FORBIDDEN_URL", "URL port is not registered in stage allowlist");
      return;
    }
    entry->pending_url = std::move(wide_url);
    if (entry->webview != nullptr) {
      entry->webview->Navigate(entry->pending_url.c_str());
    }
    result->Success();
    return;
  }

  if (method == "setAllowedLoopbackPorts") {
    auto it = views_.find(view_id);
    if (it != views_.end()) {
      ViewEntry* entry = it->second.get();
      entry->stage_port = static_cast<int>(LookupDouble(*args, "stagePort", 0));
      entry->child_ports.clear();
      auto cp_it = args->find(flutter::EncodableValue("childPorts"));
      if (cp_it != args->end()) {
        if (const auto* list =
                std::get_if<flutter::EncodableList>(&cp_it->second)) {
          for (const auto& item : *list) {
            if (const auto* i32 = std::get_if<int32_t>(&item)) {
              if (*i32 > 0) entry->child_ports.insert(*i32);
            } else if (const auto* i64 = std::get_if<int64_t>(&item)) {
              if (*i64 > 0) entry->child_ports.insert(static_cast<int>(*i64));
            }
          }
        }
      }
    }
    result->Success();
    return;
  }

  if (method == "clearOriginData") {
    auto it = views_.find(view_id);
    const std::string origin = LookupString(*args, "origin");
    if (it != views_.end() && it->second->webview != nullptr && !origin.empty()) {
      std::string params = "{\"origin\":\"" + origin + "\",\"storageTypes\":\"all\"}";
      std::wstring wparams = Utf8ToWide(params);
      it->second->webview->CallDevToolsProtocolMethod(
          L"Storage.clearDataForOrigin", wparams.c_str(), nullptr);
    }
    result->Success();
    return;
  }

  if (method == "setInterceptedKeys") {
    result->Success();
    return;
  }

  if (method == "snapshot") {
    // Graceful null fallback: Dart displays a clean themed backdrop while
    // the native WebView2 HWND is hidden beneath a Flutter modal or menu.
    result->Success();
    return;
  }

  if (method == "dispose") {
    views_.erase(view_id);
    result->Success();
    return;
  }

  result->NotImplemented();
}
