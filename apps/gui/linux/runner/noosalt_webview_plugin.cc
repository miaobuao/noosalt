#include "noosalt_webview_plugin.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

#if defined(NOOSALT_HAS_WEBKIT2GTK) && NOOSALT_HAS_WEBKIT2GTK
#include <cairo.h>
#include <webkit2/webkit2.h>
#endif

namespace {

struct NoosaltWebViewPluginState {
  FlMethodChannel* channel = nullptr;
  GtkWidget* overlay_fixed = nullptr;
#if defined(NOOSALT_HAS_WEBKIT2GTK) && NOOSALT_HAS_WEBKIT2GTK
  std::unordered_map<std::string, GtkWidget*> views;
#endif
};

#if defined(NOOSALT_HAS_WEBKIT2GTK) && NOOSALT_HAS_WEBKIT2GTK

bool IsLoopbackHttpUri(const gchar* uri) {
  if (uri == nullptr) return false;
  if (std::strcmp(uri, "about:blank") == 0) return true;
  if (g_str_has_prefix(uri, "http://localhost:") ||
      g_str_has_prefix(uri, "http://localhost/") ||
      std::strcmp(uri, "http://localhost") == 0 ||
      g_str_has_prefix(uri, "http://127.0.0.1:") ||
      g_str_has_prefix(uri, "http://127.0.0.1/") ||
      std::strcmp(uri, "http://127.0.0.1") == 0 ||
      g_str_has_prefix(uri, "http://[::1]:") ||
      g_str_has_prefix(uri, "http://[::1]/") ||
      std::strcmp(uri, "http://[::1]") == 0) {
    return true;
  }
  return false;
}

gboolean OnDecidePolicy(WebKitWebView* web_view,
                        WebKitPolicyDecision* decision,
                        WebKitPolicyDecisionType decision_type,
                        gpointer user_data) {
  if (decision_type == WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION ||
      decision_type == WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION) {
    WebKitNavigationPolicyDecision* nav_decision =
        WEBKIT_NAVIGATION_POLICY_DECISION(decision);
    WebKitNavigationAction* action =
        webkit_navigation_policy_decision_get_navigation_action(nav_decision);
    WebKitURIRequest* request = webkit_navigation_action_get_request(action);
    const gchar* uri = webkit_uri_request_get_uri(request);
    if (!IsLoopbackHttpUri(uri)) {
      webkit_policy_decision_ignore(decision);
      return TRUE;
    }
  }
  return FALSE;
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

#endif  // NOOSALT_HAS_WEBKIT2GTK

void HandleMethodCall(FlMethodChannel* channel,
                      FlMethodCall* method_call,
                      gpointer user_data) {
  auto* state = static_cast<NoosaltWebViewPluginState*>(user_data);
  const gchar* method = fl_method_call_get_name(method_call);
  FlValue* args = fl_method_call_get_args(method_call);

#if defined(NOOSALT_HAS_WEBKIT2GTK) && NOOSALT_HAS_WEBKIT2GTK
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
      gtk_widget_destroy(it->second);
      state->views.erase(it);
    }

    WebKitWebContext* context = webkit_web_context_new_ephemeral();
    GtkWidget* web_view = webkit_web_view_new_with_context(context);
    g_object_unref(context);

    GdkRGBA transparent = {0.0, 0.0, 0.0, 0.0};
    webkit_web_view_set_background_color(WEBKIT_WEB_VIEW(web_view),
                                         &transparent);
    g_signal_connect(web_view, "decide-policy", G_CALLBACK(OnDecidePolicy),
                     nullptr);

    const gint x = static_cast<gint>(std::lround(GetDoubleArg(args, "x", 0.0)));
    const gint y = static_cast<gint>(std::lround(GetDoubleArg(args, "y", 0.0)));
    const gint w =
        std::max<gint>(1, static_cast<gint>(std::lround(GetDoubleArg(args, "width", 1.0))));
    const gint h =
        std::max<gint>(1, static_cast<gint>(std::lround(GetDoubleArg(args, "height", 1.0))));
    const bool visible = GetBoolArg(args, "visible", true);

    gtk_widget_set_size_request(web_view, w, h);
    gtk_fixed_put(GTK_FIXED(state->overlay_fixed), web_view, x, y);
    if (visible) {
      gtk_widget_show(web_view);
    } else {
      gtk_widget_hide(web_view);
    }
    state->views[view_id] = web_view;

    const gchar* initial_url = GetStringArg(args, "initialUrl");
    if (initial_url != nullptr && IsLoopbackHttpUri(initial_url)) {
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
    if (it != state->views.end() && state->overlay_fixed != nullptr) {
      const gint x = static_cast<gint>(std::lround(GetDoubleArg(args, "x", 0.0)));
      const gint y = static_cast<gint>(std::lround(GetDoubleArg(args, "y", 0.0)));
      const gint w = std::max<gint>(
          1, static_cast<gint>(std::lround(GetDoubleArg(args, "width", 1.0))));
      const gint h = std::max<gint>(
          1, static_cast<gint>(std::lround(GetDoubleArg(args, "height", 1.0))));
      gtk_widget_set_size_request(it->second, w, h);
      gtk_fixed_move(GTK_FIXED(state->overlay_fixed), it->second, x, y);
    }
    g_autoptr(FlValue) res = fl_value_new_null();
    g_autoptr(FlMethodResponse) resp =
        FL_METHOD_RESPONSE(fl_method_success_response_new(res));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }

  if (std::strcmp(method, "setVisible") == 0) {
    auto it = state->views.find(view_id);
    if (it != state->views.end()) {
      const bool visible = GetBoolArg(args, "visible", true);
      gtk_widget_set_visible(it->second, visible ? TRUE : FALSE);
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
    if (it == state->views.end() || url == nullptr || !IsLoopbackHttpUri(url)) {
      g_autoptr(FlMethodResponse) resp = FL_METHOD_RESPONSE(
          fl_method_error_response_new(
              "FORBIDDEN_URL", "only loopback http URLs are allowed", nullptr));
      fl_method_call_respond(method_call, resp, nullptr);
      return;
    }
    webkit_web_view_load_uri(WEBKIT_WEB_VIEW(it->second), url);
    g_autoptr(FlValue) res = fl_value_new_null();
    g_autoptr(FlMethodResponse) resp =
        FL_METHOD_RESPONSE(fl_method_success_response_new(res));
    fl_method_call_respond(method_call, resp, nullptr);
    return;
  }

  if (std::strcmp(method, "snapshot") == 0) {
    auto it = state->views.find(view_id);
    if (it == state->views.end() || !gtk_widget_get_visible(it->second)) {
      g_autoptr(FlValue) res = fl_value_new_null();
      g_autoptr(FlMethodResponse) resp =
          FL_METHOD_RESPONSE(fl_method_success_response_new(res));
      fl_method_call_respond(method_call, resp, nullptr);
      return;
    }
    g_object_ref(method_call);
    webkit_web_view_get_snapshot(WEBKIT_WEB_VIEW(it->second),
                                 WEBKIT_SNAPSHOT_REGION_VISIBLE,
                                 WEBKIT_SNAPSHOT_OPTIONS_NONE, nullptr,
                                 OnSnapshotReady, method_call);
    return;
  }

  if (std::strcmp(method, "dispose") == 0) {
    auto it = state->views.find(view_id);
    if (it != state->views.end()) {
      gtk_widget_destroy(it->second);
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
  auto* state = static_cast<NoosaltWebViewPluginState*>(data);
#if defined(NOOSALT_HAS_WEBKIT2GTK) && NOOSALT_HAS_WEBKIT2GTK
  for (auto& entry : state->views) {
    if (entry.second != nullptr) {
      gtk_widget_destroy(entry.second);
    }
  }
  state->views.clear();
#endif
  g_clear_object(&state->channel);
  delete state;
}

}  // namespace

void noosalt_webview_plugin_register(FlPluginRegistry* registry,
                                     GtkWidget* overlay_fixed) {
  g_autoptr(FlPluginRegistrar) registrar =
      fl_plugin_registry_get_registrar_for_plugin(registry,
                                                  "NoosaltWebViewPlugin");
  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  auto* state = new NoosaltWebViewPluginState();
  state->overlay_fixed = overlay_fixed;
  state->channel = fl_method_channel_new(
      fl_plugin_registrar_get_messenger(registrar), "noosalt_webview",
      FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(
      state->channel, HandleMethodCall, state, DestroyPluginState);
}
