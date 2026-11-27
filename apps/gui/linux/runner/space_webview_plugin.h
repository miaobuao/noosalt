#ifndef SPACE_WEBVIEW_PLUGIN_H_
#define SPACE_WEBVIEW_PLUGIN_H_

#include <flutter_linux/flutter_linux.h>
#include <gtk/gtk.h>

G_BEGIN_DECLS

void spacekernel_webview_plugin_register(FlPluginRegistry* registry,
                                     GtkWidget* overlay_fixed);

G_END_DECLS

#endif  // SPACE_WEBVIEW_PLUGIN_H_
