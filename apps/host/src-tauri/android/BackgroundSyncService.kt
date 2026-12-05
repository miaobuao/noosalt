package spacekernel.host

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

/**
 * Strictly opt-in foreground background connection service (`remoteMessaging` type) for users
 * without an installed push distributor.
 */
class BackgroundSyncService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopServiceGracefully(startId)
            return START_NOT_STICKY
        }

        ensureChannel(applicationContext)
        val notification = buildStatusNotification(applicationContext)
        if (!hasNotificationPermission(applicationContext)) {
            // Satisfy the `startForegroundService()` contract before immediately stopping when
            // POST_NOTIFICATIONS was revoked concurrently so Android never raises RemoteServiceException.
            try {
                promoteToForeground(notification)
            } catch (_: SecurityException) {
                // Best-effort promotion before teardown.
            } catch (_: IllegalStateException) {
                // Best-effort promotion before teardown.
            }
            stopServiceGracefully(startId)
            return START_NOT_STICKY
        }

        return try {
            promoteToForeground(notification)
            running = true
            START_STICKY
        } catch (_: SecurityException) {
            stopServiceGracefully(startId)
            START_NOT_STICKY
        } catch (_: IllegalStateException) {
            stopServiceGracefully(startId)
            START_NOT_STICKY
        }
    }

    private fun promoteToForeground(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        stopServiceGracefully(startId)
    }

    override fun onDestroy() {
        running = false
        super.onDestroy()
    }

    private fun stopServiceGracefully(startId: Int) {
        running = false
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        } catch (_: Throwable) {
            // Ignore foreground teardown errors if service never promoted.
        }
        stopSelf(startId)
    }

    companion object {
        const val CHANNEL_ID = "space_background_connection"
        private const val NOTIFICATION_ID = 4201
        private const val ACTION_START = "spacekernel.host.action.START_BACKGROUND_SYNC"
        private const val ACTION_STOP = "spacekernel.host.action.STOP_BACKGROUND_SYNC"

        @Volatile
        private var running = false

        @JvmStatic
        fun isRunning(): Boolean = running

        @JvmStatic
        fun setEnabled(context: Context, enabled: Boolean): Boolean {
            return if (enabled) {
                start(context)
            } else {
                stop(context)
                true
            }
        }

        @JvmStatic
        fun start(context: Context): Boolean {
            val appContext = context.applicationContext
            if (!hasNotificationPermission(appContext)) {
                return false
            }
            ensureChannel(appContext)
            val intent = Intent(appContext, BackgroundSyncService::class.java).apply {
                action = ACTION_START
            }
            return try {
                ContextCompat.startForegroundService(appContext, intent)
                true
            } catch (_: SecurityException) {
                false
            } catch (_: IllegalStateException) {
                false
            }
        }

        @JvmStatic
        fun stop(context: Context) {
            val appContext = context.applicationContext
            running = false
            try {
                appContext.stopService(Intent(appContext, BackgroundSyncService::class.java))
            } catch (_: Throwable) {
                // Ignore if service is not running.
            }
        }

        private fun hasNotificationPermission(context: Context): Boolean {
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS,
                ) == PackageManager.PERMISSION_GRANTED
            } else {
                NotificationManagerCompat.from(context).areNotificationsEnabled()
            }
        }

        private fun ensureChannel(context: Context) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
                return
            }
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                ?: return
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Background connection",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Keeps messages up to date in the background"
                setShowBadge(false)
            }
            manager.createNotificationChannel(channel)
        }

        private fun buildStatusNotification(context: Context): Notification {
            val launchIntent = context.packageManager.getLaunchIntentForPackage(context.packageName)?.apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP,
                )
            }
            val pendingIntent = launchIntent?.let {
                PendingIntent.getActivity(
                    context,
                    NOTIFICATION_ID,
                    it,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            }
            val iconRes = context.applicationInfo.icon.takeIf { it != 0 }
                ?: android.R.drawable.ic_dialog_info

            val builder = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(iconRes)
                .setContentTitle("Space")
                .setContentText("Background connection active")
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setCategory(NotificationCompat.CATEGORY_SERVICE)
                .setOngoing(true)
                .setSilent(true)
            if (pendingIntent != null) {
                builder.setContentIntent(pendingIntent)
            }
            return builder.build()
        }
    }
}
