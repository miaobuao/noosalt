#include "space_webview_plugin.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if defined(SPACEKERNEL_HAS_WEBKIT2GTK) && SPACEKERNEL_HAS_WEBKIT2GTK
#include <cairo.h>
#include <gdk/gdkkeysyms.h>
#include <webkit2/webkit2.h>
#endif

namespace {

struct InterceptedKeySpec {
  std::string id;
  std::string key_lower;
  bool meta = false;
  bool ctrl = false;
  bool alt = false;
  bool shift = false;
};

struct ViewRecord {
  std::string view_id;
#if defined(SPACEKERNEL_HAS_WEBKIT2GTK) && SPACEKERNEL_HAS_WEBKIT2GTK
  GtkWidget* widget = nullptr;
#endif
  int stage_port = 0;
  std::unordered_set<int> child_ports;
  std::vector<InterceptedKeySpec> intercepted_keys;
};

struct SpaceWebViewPluginState {
  FlMethodChannel* channel = nullptr;
  GtkWidget* overlay_fixed = nullptr;
  std::unordered_map<std::string, ViewRecord> views;
};

#if defined(SPACEKERNEL_HAS_WEBKIT2GTK) && SPACEKERNEL_HAS_WEBKIT2GTK

std::string ToLowerAscii(const std::string& input) {
  std::string out = input;
  for (char& ch : out) {
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  }
  return out;
}

// Parses `http://localhost:<port>/...` strictly; rejects 127.0.0.1, [::1],
// userinfo, non-http schemes, and out-of-range ports.
bool ParseStrictLocalhostPort(const gchar* uri, int* out_port) {
  if (uri == nullptr) return false;
  static constexpr const char* kPrefix = "http://localhost:";
  const size_t prefix_len = std::strlen(kPrefix);
  if (std::strncmp(uri, kPrefix, prefix_len) != 0) return false;
  const char* p = uri + prefix_len;
  if (*p < '1' || *p > '9') return false;
  int port = 0;
  while (*p >= '0' && *p <= '9') {
    port = port * 10 + (*p - '0');
    if (port > 65535) return false;
    ++p;
  }
  if (*p != '\0' && *p != '/' && *p != '?' && *p != '#') {
    return false;
  }
  if (out_port != nullptr) *out_port = port;
  return true;
}

bool IsAllowedNavigationForView(const ViewRecord* view,
                                const gchar* uri,
                                bool is_main_frame) {
  if (uri == nullptr) return false;
  if (std::strcmp(uri, "about:blank") == 0) return true;
  int port = 0;
  if (!ParseStrictLocalhostPort(uri, &port)) {
    return false;
  }
  if (view == nullptr) return false;
  if (view->stage_port == 0 && view->child_ports.empty()) {
    return false;
  }
  if (is_main_frame) {
    return view->stage_port > 0 && port == view->stage_port;
  }
  return view->child_ports.find(port) != view->child_ports.end();
}

struct PolicyCallbackContext {
  SpaceWebViewPluginState* state;
  std::string view_id;
};

gboolean OnDecidePolicy(WebKitWebView* web_view,
                        WebKitPolicyDecision* decision,
                        WebKitPolicyDecisionType decision_type,
                        gpointer user_data) {
  auto* ctx = static_cast<PolicyCallbackContext*>(user_data);
  if (decision_type == WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION ||
      decision_type == WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION) {
    WebKitNavigationPolicyDecision* nav_decision =
        WEBKIT_NAVIGATION_POLICY_DECISION(decision);
    WebKitNavigationAction* action =
        webkit_navigation_policy_decision_get_navigation_action(nav_decision);
    WebKitURIRequest* request = webkit_navigation_action_get_request(action);
    const gchar* uri = webkit_uri_request_get_uri(request);

    const bool is_new_window =
        (decision_type == WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION);
    if (is_new_window) {
      webkit_policy_decision_ignore(decision);
      return TRUE;
    }

    const gchar* main_uri = webkit_web_view_get_uri(web_view);
#if WEBKIT_CHECK_VERSION(2, 40, 0)
    const gchar* frame_name = webkit_navigation_action_get_frame_name(action);
#else
    const gchar* frame_name =
        webkit_navigation_policy_decision_get_frame_name(nav_decision);
#endif
    const bool is_main_frame =
        (main_uri == nullptr || main_uri[0] == '\0' || frame_name == nullptr);

    const ViewRecord* record = nullptr;
    if (ctx != nullptr && ctx->state != nullptr) {
      auto it = ctx->state->views.find(ctx->view_id);
      if (it != ctx->state->views.end()) {
        record = &it->second;
      }
    }

    // Permit main-frame load on stagePort and subframe load strictly on childPorts.
    bool allowed = IsAllowedNavigationForView(record, uri, is_main_frame);
    if (!allowed && is_main_frame && record != nullptr) {
      // WebKit2GTK sometimes reports unnamed subframes with NULL frame_name.
      // Only allow child_ports when main frame is already loaded on stage_port.
      int main_port = 0;
      if (main_uri != nullptr && ParseStrictLocalhostPort(main_uri, &main_port) &&
          main_port == record->stage_port) {
        allowed = IsAllowedNavigationForView(record, uri, false);
      }
    }
    if (!allowed) {
      webkit_policy_decision_ignore(decision);
      return TRUE;
    }
  }
  return FALSE;
}

std::string KeyvalToLogicalName(guint keyval) {
  if (keyval == GDK_KEY_Escape) return "escape";
  gunichar ch = gdk_keyval_to_unicode(keyval);
  if (ch >= 0x20 && ch < 0x7f) {
    return std::string(1, static_cast<char>(std::tolower(static_cast<int>(ch))));
  }
  const gchar* name = gdk_keyval_name(keyval);
  return name != nullptr ? ToLowerAscii(std::string(name)) : std::string();
}

gboolean OnKeyPressEvent(GtkWidget* /*widget*/,
                         GdkEventKey* event,
                         gpointer user_data) {
  auto* ctx = static_cast<PolicyCallbackContext*>(user_data);
  if (ctx == nullptr || ctx->state == nullptr || ctx->state->channel == nullptr ||
      event == nullptr) {
    return FALSE;
  }
  auto it = ctx->state->views.find(ctx->view_id);
  if (it == ctx->state->views.end()) return FALSE;

  const std::string key = KeyvalToLogicalName(event->keyval);
  if (key.empty()) return FALSE;

  const bool ctrl = (event->state & GDK_CONTROL_MASK) != 0;
  const bool alt = (event->state & GDK_MOD1_MASK) != 0;
  const bool shift = (event->state & GDK_SHIFT_MASK) != 0;
  const bool meta =
      (event->state & (GDK_SUPER_MASK | GDK_META_MASK)) != 0;

  for (const auto& spec : it->second.intercepted_keys) {
    if (spec.key_lower == key && spec.ctrl == ctrl && spec.alt == alt &&
        spec.shift == shift && spec.meta == meta) {
      g_autoptr(FlValue) payload = fl_value_new_map();
      fl_value_set_string_take(payload, "viewId",
                               fl_value_new_string(ctx->view_id.c_str()));
      fl_value_set_string_take(payload, "shortcutId",
                               fl_value_new_string(spec.id.c_str()));
      fl_value_set_string_take(payload, "key",
                               fl_value_new_string(key.c_str()));
      fl_value_set_string_take(payload, "ctrl", fl_value_new_bool(ctrl));
      fl_value_set_string_take(payload, "meta", fl_value_new_bool(meta));
      fl_value_set_string_take(payload, "alt", fl_value_new_bool(alt));
      fl_value_set_string_take(payload, "shift", fl_value_new_bool(shift));
      fl_method_channel_invoke_method(ctx->state->channel,
                                      "onNativeKeyIntercepted", payload,
                                      nullptr, nullptr, nullptr);
      return TRUE;
    }
  }
  return FALSE;
}

gboolean OnPermissionRequest(WebKitWebView* /*web_view*/,
                             WebKitPermissionRequest* request,
                             gpointer /*user_data*/) {
  if (request != nullptr) {
    webkit_permission_request_deny(request);
  }
  return TRUE;
}

void DestroyPolicyContext(gpointer data, GClosure* /*closure*/) {
  delete static_cast<PolicyCallbackContext*>(data);
}

double GetDoubleArg(FlValue* args, const char* key, double fallback) {
  FlValue* val = fl_value_lookup_string(args, key);
  if (val == nullptr) return fallback;
  if (fl_value_get_type(val) == FL_VALUE_TYPE_FLOAT) {
    return fl_value_get_float(val);
  }
  if (fl_value_get_type(val) == FL_VALUE_TYPE_INT) {
    return static_cast<double>(fl_value_get_int(val));
  }
  return fallback;
}

int GetIntArg(FlValue* args, const char* key, int fallback) {
  FlValue* val = fl_value_lookup_string(args, key);
  if (val != nullptr && fl_value_get_type(val) == FL_VALUE_TYPE_INT) {
    return static_cast<int>(fl_value_get_int(val));
  }
  return fallback;
}

bool GetBoolArg(FlValue* args, const char* key, bool fallback) {
  FlValue* val = fl_value_lookup_string(args, key);
  if (val != nullptr && fl_value_get_type(val) == FL_VALUE_TYPE_BOOL) {
    return fl_value_get_bool(val);
  }
  return fallback;
}

const gchar* GetStringArg(FlValue* args, const char* key) {
  FlValue* val = fl_value_lookup_string(args, key);
  if (val != nullptr && fl_value_get_type(val) == FL_VALUE_TYPE_STRING) {
    return fl_value_get_string(val);
  }
  return nullptr;
}

cairo_status_t WritePngToVector(void* closure,
                                const unsigned char* data,
                                unsigned int length) {
  auto* out = static_cast<std::vector<uint8_t>*>(closure);
  out->insert(out->end(), data, data + length);
  return CAIRO_STATUS_SUCCESS;
}

void OnSnapshotReady(GObject* source_object,
                     GAsyncResult* res,
                     gpointer user_data) {
  FlMethodCall* method_call = FL_METHOD_CALL(user_data);
  g_autoptr(GError) error = nullptr;
  cairo_surface_t* surface = webkit_web_view_get_snapshot_finish(
      WEBKIT_WEB_VIEW(source_object), res, &error);
  g_autoptr(FlMethodResponse) response = nullptr;
  if (surface != nullptr && error == nullptr) {
    std::vector<uint8_t> png_bytes;
    if (cairo_surface_write_to_png_stream(surface, WritePngToVector,
                                          &png_bytes) == CAIRO_STATUS_SUCCESS &&
        !png_bytes.empty()) {
      g_autoptr(FlValue) bytes_val =
          fl_value_new_uint8_list(png_bytes.data(), png_bytes.size());
      response = FL_METHOD_RESPONSE(fl_method_success_response_new(bytes_val));
    } else {
      g_autoptr(FlValue) null_val = fl_value_new_null();
      response = FL_METHOD_RESPONSE(fl_method_success_response_new(null_val));
    }
    cairo_surface_destroy(surface);
  } else {
    g_autoptr(FlValue) null_val = fl_value_new_null();
    response = FL_METHOD_RESPONSE(fl_method_success_response_new(null_val));
  }
  fl_method_call_respond(method_call, response, nullptr);
  g_object_unref(method_call);
}

#endif  // SPACEKERNEL_HAS_WEBKIT2GTK

void HandleMethodCall(FlMethodChannel* /*channel*/,
                      FlMethodCall* method_call,
                      gpointer user_data) {
  auto* state = static_cast<SpaceWebViewPluginState*>(user_data);
  const gchar* method = fl_method_call_get_name(method_call);
  FlValue* args = fl_method_call_get_args(method_call);

#if defined(SPACEKERNEL_HAS_WEBKIT2GTK) && SPACEKERNEL_HAS_WEBKIT2GTK
  if (args == nullptr || fl_value_get_type(args) != FL_VALUE_TYPE_MAP) {
    g_autoptr(FlMethodResponse) resp = FL_METHOD_RESPONSE(
        fl_method_error_response_new("INVALID_ARGS", "map args required",
                                     nullptr));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }

  const gchar* raw_view_id = GetStringArg(args, "viewId");
  if (raw_view_id == nullptr || raw_view_id[0] == '\0') {
    g_autoptr(FlMethodResponse) resp = FL_METHOD_RESPONSE(
        fl_method_error_response_new("INVALID_ARGS", "viewId is required",
                                     nullptr));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }
  const std::string view_id(raw_view_id);

  if (std::strcmp(method, "create") == 0) {
    if (state->overlay_fixed == nullptr) {
      g_autoptr(FlValue) res = fl_value_new_bool(FALSE);
      g_autoptr(FlMethodResponse) resp =
          FL_METHOD_RESPONSE(fl_method_success_response_new(res));
      fl_method_call_respond(method_call, resp, nullptr);
      return;
    }
    auto it = state->views.find(view_id);
    if (it != state->views.end()) {
      if (it->second.widget != nullptr) {
        gtk_widget_destroy(it->second.widget);
      }
      state->views.erase(it);
    }

    WebKitWebContext* context = webkit_web_context_new_ephemeral();
    GtkWidget* web_view = webkit_web_view_new_with_context(context);
    g_object_unref(context);

    // Disable WebRTC, media streams, hyperlink auditing, auto-popups, and DNS prefetching.
    WebKitSettings* settings =
        webkit_web_view_get_settings(WEBKIT_WEB_VIEW(web_view));
    if (settings != nullptr) {
#if !WEBKIT_CHECK_VERSION(2, 32, 0)
      webkit_settings_set_enable_dns_prefetching(settings, FALSE);
#endif
#if !WEBKIT_CHECK_VERSION(2, 50, 0)
      webkit_settings_set_enable_hyperlink_auditing(settings, FALSE);
#endif
      webkit_settings_set_javascript_can_open_windows_automatically(settings,
                                                                  FALSE);
      webkit_settings_set_enable_media_stream(settings, FALSE);
#if WEBKIT_CHECK_VERSION(2, 38, 0)
      webkit_settings_set_enable_webrtc(settings, FALSE);
#endif
    }

    GdkRGBA transparent = {0.0, 0.0, 0.0, 0.0};
    webkit_web_view_set_background_color(WEBKIT_WEB_VIEW(web_view),
                                         &transparent);
    auto* policy_ctx = new PolicyCallbackContext{state, view_id};
    g_signal_connect_data(web_view, "decide-policy", G_CALLBACK(OnDecidePolicy),
                          policy_ctx, DestroyPolicyContext,
                          static_cast<GConnectFlags>(0));
    g_signal_connect(web_view, "permission-request",
                     G_CALLBACK(OnPermissionRequest), nullptr);
    auto* key_ctx = new PolicyCallbackContext{state, view_id};
    g_signal_connect_data(web_view, "key-press-event",
                          G_CALLBACK(OnKeyPressEvent), key_ctx,
                          DestroyPolicyContext, static_cast<GConnectFlags>(0));

    const gint x = static_cast<gint>(std::lround(GetDoubleArg(args, "x", 0.0)));
    const gint y = static_cast<gint>(std::lround(GetDoubleArg(args, "y", 0.0)));
    const gint w = std::max<gint>(
        1, static_cast<gint>(std::lround(GetDoubleArg(args, "width", 1.0))));
    const gint h = std::max<gint>(
        1, static_cast<gint>(std::lround(GetDoubleArg(args, "height", 1.0))));
    const bool visible = GetBoolArg(args, "visible", true);

    gtk_widget_set_size_request(web_view, w, h);
    gtk_fixed_put(GTK_FIXED(state->overlay_fixed), web_view, x, y);
    if (visible) {
      gtk_widget_show(web_view);
    } else {
      gtk_widget_hide(web_view);
    }
    ViewRecord rec;
    rec.view_id = view_id;
    rec.widget = web_view;
    state->views[view_id] = std::move(rec);

    const gchar* initial_url = GetStringArg(args, "initialUrl");
    if (initial_url != nullptr && ParseStrictLocalhostPort(initial_url, nullptr)) {
      webkit_web_view_load_uri(WEBKIT_WEB_VIEW(web_view), initial_url);
    }

    g_autoptr(FlValue) res = fl_value_new_bool(TRUE);
    g_autoptr(FlMethodResponse) resp =
        FL_METHOD_RESPONSE(fl_method_success_response_new(res));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }

  if (std::strcmp(method, "setBounds") == 0) {
    auto it = state->views.find(view_id);
    if (it != state->views.end() && it->second.widget != nullptr &&
        state->overlay_fixed != nullptr) {
      const gint x = static_cast<gint>(std::lround(GetDoubleArg(args, "x", 0.0)));
      const gint y = static_cast<gint>(std::lround(GetDoubleArg(args, "y", 0.0)));
      const gint w = std::max<gint>(
          1, static_cast<gint>(std::lround(GetDoubleArg(args, "width", 1.0))));
      const gint h = std::max<gint>(
          1, static_cast<gint>(std::lround(GetDoubleArg(args, "height", 1.0))));
      gtk_widget_set_size_request(it->second.widget, w, h);
      gtk_fixed_move(GTK_FIXED(state->overlay_fixed), it->second.widget, x, y);
    }
    g_autoptr(FlValue) res = fl_value_new_null();
    g_autoptr(FlMethodResponse) resp =
        FL_METHOD_RESPONSE(fl_method_success_response_new(res));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }

  if (std::strcmp(method, "setVisible") == 0) {
    auto it = state->views.find(view_id);
    if (it != state->views.end() && it->second.widget != nullptr) {
      const bool visible = GetBoolArg(args, "visible", true);
      gtk_widget_set_visible(it->second.widget, visible ? TRUE : FALSE);
    }
    g_autoptr(FlValue) res = fl_value_new_null();
    g_autoptr(FlMethodResponse) resp =
        FL_METHOD_RESPONSE(fl_method_success_response_new(res));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }

  if (std::strcmp(method, "setAllowedLoopbackPorts") == 0) {
    auto it = state->views.find(view_id);
    if (it != state->views.end()) {
      it->second.stage_port = GetIntArg(args, "stagePort", 0);
      it->second.child_ports.clear();
      FlValue* ports_val = fl_value_lookup_string(args, "childPorts");
      if (ports_val != nullptr &&
          fl_value_get_type(ports_val) == FL_VALUE_TYPE_LIST) {
        const size_t len = fl_value_get_length(ports_val);
        for (size_t i = 0; i < len; ++i) {
          FlValue* item = fl_value_get_list_value(ports_val, i);
          if (item != nullptr && fl_value_get_type(item) == FL_VALUE_TYPE_INT) {
            it->second.child_ports.insert(
                static_cast<int>(fl_value_get_int(item)));
          }
        }
      }
    }
    g_autoptr(FlValue) res = fl_value_new_null();
    g_autoptr(FlMethodResponse) resp =
        FL_METHOD_RESPONSE(fl_method_success_response_new(res));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }

  if (std::strcmp(method, "setInterceptedKeys") == 0) {
    auto it = state->views.find(view_id);
    if (it != state->views.end()) {
      it->second.intercepted_keys.clear();
      FlValue* keys_val = fl_value_lookup_string(args, "keys");
      if (keys_val != nullptr &&
          fl_value_get_type(keys_val) == FL_VALUE_TYPE_LIST) {
        const size_t len = fl_value_get_length(keys_val);
        for (size_t i = 0; i < len; ++i) {
          FlValue* entry = fl_value_get_list_value(keys_val, i);
          if (entry == nullptr ||
              fl_value_get_type(entry) != FL_VALUE_TYPE_MAP) {
            continue;
          }
          const gchar* id = GetStringArg(entry, "id");
          const gchar* key = GetStringArg(entry, "key");
          if (key == nullptr || key[0] == '\0') continue;
          InterceptedKeySpec spec;
          spec.id = id != nullptr ? std::string(id) : std::string();
          spec.key_lower = ToLowerAscii(std::string(key));
          spec.meta = GetBoolArg(entry, "meta", false);
          spec.ctrl = GetBoolArg(entry, "ctrl", false);
          spec.alt = GetBoolArg(entry, "alt", false);
          spec.shift = GetBoolArg(entry, "shift", false);
          it->second.intercepted_keys.push_back(std::move(spec));
        }
      }
    }
    g_autoptr(FlValue) res = fl_value_new_null();
    g_autoptr(FlMethodResponse) resp =
        FL_METHOD_RESPONSE(fl_method_success_response_new(res));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }

  if (std::strcmp(method, "clearOriginData") == 0) {
    auto it = state->views.find(view_id);
    const gchar* raw_origin = GetStringArg(args, "origin");
    const bool allow_host_wide = GetBoolArg(args, "allowHostWideWipe", false);
    // WebKitWebsiteData groups records by hostname without port granularity.
    // Only perform a host-wide wipe when explicitly allowed (no sibling apps live),
    // and defer method completion until WebKit finishes deleting matching records.
    if (allow_host_wide && it != state->views.end() &&
        it->second.widget != nullptr && raw_origin != nullptr &&
        *raw_origin != '\0') {
      WebKitWebContext* ctx =
          webkit_web_view_get_context(WEBKIT_WEB_VIEW(it->second.widget));
      WebKitWebsiteDataManager* mgr =
          ctx != nullptr ? webkit_web_context_get_website_data_manager(ctx)
                         : nullptr;
      if (mgr != nullptr) {
        struct ClearOriginCtx {
          WebKitWebsiteDataManager* mgr;
          FlMethodCall* method_call;
          std::string target_domain;
        };
        std::string target_domain = raw_origin;
        auto scheme_pos = target_domain.find("://");
        if (scheme_pos != std::string::npos) {
          target_domain = target_domain.substr(scheme_pos + 3);
        }
        auto slash_pos = target_domain.find('/');
        if (slash_pos != std::string::npos) {
          target_domain = target_domain.substr(0, slash_pos);
        }
        auto colon_pos = target_domain.find(':');
        std::string target_host =
            colon_pos != std::string::npos ? target_domain.substr(0, colon_pos)
                                           : target_domain;
        g_object_ref(method_call);
        auto* clear_ctx = new ClearOriginCtx{
            WEBKIT_WEBSITE_DATA_MANAGER(g_object_ref(mgr)),
            method_call,
            std::move(target_host),
        };
        webkit_website_data_manager_fetch(
            mgr, WEBKIT_WEBSITE_DATA_ALL, nullptr,
            +[](GObject*, GAsyncResult* async_res, gpointer user_data) {
              auto* c = static_cast<ClearOriginCtx*>(user_data);
              GList* all_items = webkit_website_data_manager_fetch_finish(
                  c->mgr, async_res, nullptr);
              GList* matching = nullptr;
              for (GList* l = all_items; l != nullptr; l = l->next) {
                auto* item = static_cast<WebKitWebsiteData*>(l->data);
                const gchar* dom = webkit_website_data_get_name(item);
                if (dom != nullptr && c->target_domain == dom) {
                  matching = g_list_prepend(
                      matching, webkit_website_data_ref(item));
                }
              }
              if (all_items != nullptr) {
                g_list_free_full(
                    all_items,
                    reinterpret_cast<GDestroyNotify>(webkit_website_data_unref));
              }
              if (matching != nullptr) {
                webkit_website_data_manager_remove(
                    c->mgr, WEBKIT_WEBSITE_DATA_ALL, matching, nullptr,
                    +[](GObject*, GAsyncResult* remove_res, gpointer done_data) {
                      std::unique_ptr<ClearOriginCtx> done(
                          static_cast<ClearOriginCtx*>(done_data));
                      webkit_website_data_manager_remove_finish(
                          done->mgr, remove_res, nullptr);
                      g_autoptr(FlValue) res = fl_value_new_null();
                      g_autoptr(FlMethodResponse) resp = FL_METHOD_RESPONSE(
                          fl_method_success_response_new(res));
                      fl_method_call_respond(done->method_call, resp, nullptr);
                      g_object_unref(done->method_call);
                      g_object_unref(done->mgr);
                    },
                    c);
                g_list_free_full(
                    matching,
                    reinterpret_cast<GDestroyNotify>(webkit_website_data_unref));
                return;
              }
              g_autoptr(FlValue) res = fl_value_new_null();
              g_autoptr(FlMethodResponse) resp =
                  FL_METHOD_RESPONSE(fl_method_success_response_new(res));
              fl_method_call_respond(c->method_call, resp, nullptr);
              g_object_unref(c->method_call);
              g_object_unref(c->mgr);
              delete c;
            },
            clear_ctx);
        return;
      }
    }
    g_autoptr(FlValue) res = fl_value_new_null();
    g_autoptr(FlMethodResponse) resp =
        FL_METHOD_RESPONSE(fl_method_success_response_new(res));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }

  if (std::strcmp(method, "loadUrl") == 0) {
    auto it = state->views.find(view_id);
    const gchar* url = GetStringArg(args, "url");
    if (it == state->views.end() || it->second.widget == nullptr ||
        url == nullptr ||
        !IsAllowedNavigationForView(&it->second, url, true)) {
      g_autoptr(FlMethodResponse) resp = FL_METHOD_RESPONSE(
          fl_method_error_response_new(
              "FORBIDDEN_URL",
              "only registered stage localhost http URLs are allowed",
              nullptr));
      fl_method_call_respond(method_call, resp, nullptr);
      return;
    }
    webkit_web_view_load_uri(WEBKIT_WEB_VIEW(it->second.widget), url);
    g_autoptr(FlValue) res = fl_value_new_null();
    g_autoptr(FlMethodResponse) resp =
        FL_METHOD_RESPONSE(fl_method_success_response_new(res));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }

  if (std::strcmp(method, "snapshot") == 0) {
    auto it = state->views.find(view_id);
    if (it == state->views.end() || it->second.widget == nullptr ||
        !gtk_widget_get_visible(it->second.widget)) {
      g_autoptr(FlValue) res = fl_value_new_null();
      g_autoptr(FlMethodResponse) resp =
          FL_METHOD_RESPONSE(fl_method_success_response_new(res));
      fl_method_call_respond(method_call, resp, nullptr);
      return;
    }
    g_object_ref(method_call);
    webkit_web_view_get_snapshot(WEBKIT_WEB_VIEW(it->second.widget),
                                 WEBKIT_SNAPSHOT_REGION_VISIBLE,
                                 WEBKIT_SNAPSHOT_OPTIONS_NONE, nullptr,
                                 OnSnapshotReady, method_call);
    return;
  }

  if (std::strcmp(method, "dispose") == 0) {
    auto it = state->views.find(view_id);
    if (it != state->views.end()) {
      if (it->second.widget != nullptr) {
        gtk_widget_destroy(it->second.widget);
      }
      state->views.erase(it);
    }
    g_autoptr(FlValue) res = fl_value_new_null();
    g_autoptr(FlMethodResponse) resp =
        FL_METHOD_RESPONSE(fl_method_success_response_new(res));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }

  g_autoptr(FlMethodResponse) resp =
      FL_METHOD_RESPONSE(fl_method_not_implemented_response_new());
  fl_method_call_respond(method_call, resp, nullptr);
#else
  (void)state;
  (void)args;
  if (std::strcmp(method, "create") == 0) {
    g_autoptr(FlValue) res = fl_value_new_bool(FALSE);
    g_autoptr(FlMethodResponse) resp =
        FL_METHOD_RESPONSE(fl_method_success_response_new(res));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }
  if (std::strcmp(method, "setBounds") == 0 ||
      std::strcmp(method, "setVisible") == 0 ||
      std::strcmp(method, "setAllowedLoopbackPorts") == 0 ||
      std::strcmp(method, "setInterceptedKeys") == 0 ||
      std::strcmp(method, "clearOriginData") == 0 ||
      std::strcmp(method, "loadUrl") == 0 ||
      std::strcmp(method, "snapshot") == 0 ||
      std::strcmp(method, "dispose") == 0) {
    g_autoptr(FlValue) res = fl_value_new_null();
    g_autoptr(FlMethodResponse) resp =
        FL_METHOD_RESPONSE(fl_method_success_response_new(res));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }
  g_autoptr(FlMethodResponse) resp =
      FL_METHOD_RESPONSE(fl_method_not_implemented_response_new());
  fl_method_call_respond(method_call, resp, nullptr);
#endif
}

void DestroyPluginState(gpointer data) {
  auto* state = static_cast<SpaceWebViewPluginState*>(data);
#if defined(SPACEKERNEL_HAS_WEBKIT2GTK) && SPACEKERNEL_HAS_WEBKIT2GTK
  for (auto& entry : state->views) {
    if (entry.second.widget != nullptr) {
      gtk_widget_destroy(entry.second.widget);
    }
  }
  state->views.clear();
#endif
  g_clear_object(&state->channel);
  delete state;
}

}  // namespace

void spacekernel_webview_plugin_register(FlPluginRegistry* registry,
                                     GtkWidget* overlay_fixed) {
  g_autoptr(FlPluginRegistrar) registrar =
      fl_plugin_registry_get_registrar_for_plugin(registry,
                                                  "SpaceWebViewPlugin");
  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  auto* state = new SpaceWebViewPluginState();
  state->overlay_fixed = overlay_fixed;
  state->channel = fl_method_channel_new(
      fl_plugin_registrar_get_messenger(registrar), "spacekernel_webview",
      FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(
      state->channel, HandleMethodCall, state, DestroyPluginState);
}
