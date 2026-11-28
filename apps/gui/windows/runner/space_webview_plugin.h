#ifndef RUNNER_SPACE_WEBVIEW_PLUGIN_H_
#define RUNNER_SPACE_WEBVIEW_PLUGIN_H_

#include <flutter/binary_messenger.h>
#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>
#include <windows.h>

#include <memory>
#include <string>
#include <unordered_map>

class SpaceWebViewPlugin {
 public:
  SpaceWebViewPlugin(flutter::BinaryMessenger* messenger, HWND parent_hwnd);
  ~SpaceWebViewPlugin();

  void DisposeAll();
  void NotifyNativeKeyIntercepted(const std::string& view_id,
                                  const std::string& shortcut_id,
                                  const std::string& key,
                                  bool ctrl,
                                  bool meta,
                                  bool alt,
                                  bool shift);

 private:
  struct ViewEntry;

  void HandleMethodCall(
      const flutter::MethodCall<flutter::EncodableValue>& method_call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

  static bool IsLoopbackHttpUrl(const std::string& url);
  static std::wstring Utf8ToWide(const std::string& utf8);
  static std::wstring CreateUniqueTempUserDataFolder();
  static void DeleteDirectoryBestEffort(const std::wstring& dir);
  RECT ComputeScaledRect(double x, double y, double width, double height) const;

  HWND parent_hwnd_ = nullptr;
  HMODULE webview2_loader_ = nullptr;
  std::wstring user_data_folder_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
  std::unordered_map<std::string, std::unique_ptr<ViewEntry>> views_;
};

#endif  // RUNNER_SPACE_WEBVIEW_PLUGIN_H_
