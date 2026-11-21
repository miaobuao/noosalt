#include "noosalt_webview_plugin.h"

#include <objbase.h>
#include <unknwn.h>

#include <algorithm>
#include <cmath>
#include <cstring>

namespace {

// Minimal WebView2 COM ABI declarations so the runner builds with zero NuGet
// or external SDK dependencies while respecting _HAS_EXCEPTIONS=0.
struct ICoreWebView2;
struct ICoreWebView2Controller;
struct ICoreWebView2Environment;
struct ICoreWebView2CreateCoreWebView2ControllerCompletedHandler;
struct ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler;

MIDL_INTERFACE("76eceacb-0462-4d94-ac83-423a6793775e")
ICoreWebView2 : public IUnknown {
 public:
  virtual HRESULT STDMETHODCALLTYPE get_Settings(IUnknown** settings) = 0;
  virtual HRESULT STDMETHODCALLTYPE get_Source(LPWSTR* uri) = 0;
  virtual HRESULT STDMETHODCALLTYPE Navigate(LPCWSTR uri) = 0;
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
  std::wstring pending_url;

  ~ViewEntry() {
    disposed = true;
    if (webview != nullptr) {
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
    }
    RECT client_rect = {0, 0, entry_->bounds.right - entry_->bounds.left,
                        entry_->bounds.bottom - entry_->bounds.top};
    entry_->controller->put_Bounds(client_rect);
    entry_->controller->put_IsVisible(entry_->visible ? TRUE : FALSE);
    if (entry_->webview != nullptr && !entry_->pending_url.empty()) {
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
  return url.rfind("http://localhost:", 0) == 0 ||
         url.rfind("http://localhost/", 0) == 0 || url == "http://localhost" ||
         url.rfind("http://127.0.0.1:", 0) == 0 ||
         url.rfind("http://127.0.0.1/", 0) == 0 || url == "http://127.0.0.1" ||
         url.rfind("http://[::1]:", 0) == 0 ||
         url.rfind("http://[::1]/", 0) == 0 || url == "http://[::1]";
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
    entry->pending_url = Utf8ToWide(url);
    if (entry->webview != nullptr) {
      entry->webview->Navigate(entry->pending_url.c_str());
    }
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
