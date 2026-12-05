# Preserve Android Keystore, push helper, receiver, and background sync service
# classes and JNI methods under R8 / ProGuard minification.
-keep class spacekernel.host.AndroidKeystoreHelper {
    public static boolean isInitialized();
    public static void ensureInitialized(android.content.Context);
    public static native boolean nativeInit(android.content.Context);
    public static byte[] encrypt(java.lang.String, byte[], byte[]);
    public static byte[] decrypt(java.lang.String, byte[], byte[], byte[]);
    public static void delete(java.lang.String);
}

-keep class spacekernel.host.UnifiedPushHelper {
    public static native java.lang.String nativeDecryptPushHint(android.content.Context, byte[]);
    public static native boolean nativeOnUnifiedPushEndpoint(java.lang.String, java.lang.String, java.lang.String, boolean, long);
    public static native boolean nativeOnUnifiedPushUnregistered(java.lang.String, long);
    public static native boolean nativeOnNotificationRoute(java.lang.String);
    public static void onMainActivityCreated(android.app.Activity, android.content.Intent);
    public static void onMainActivityNewIntent(android.app.Activity, android.content.Intent);
    public static void ensureNotificationChannels(android.content.Context);
    public static java.util.List getDistributors(android.content.Context);
    public static java.lang.String getDistributorsStatusJson(android.content.Context);
    public static boolean registerWithDistributor(android.content.Context, java.lang.String, java.lang.String);
    public static boolean unregister(android.content.Context);
    public static boolean hasNotificationPermission(android.content.Context);
    public static java.lang.String requestNotificationPermission(android.content.Context);
    public static boolean isIgnoringBatteryOptimizations(android.content.Context);
    public static boolean openBatteryOptimizationSettings(android.content.Context);
    public static java.lang.String getSubscriptionStateJson(android.content.Context);
    public static boolean ackSubscriptionSynced(android.content.Context, long);
}

-keep class spacekernel.host.UnifiedPushReceiver {
    public <init>();
    public void onNewEndpoint(android.content.Context, org.unifiedpush.android.connector.data.PushEndpoint, java.lang.String);
    public void onMessage(android.content.Context, org.unifiedpush.android.connector.data.PushMessage, java.lang.String);
    public void onUnregistered(android.content.Context, java.lang.String);
    public void onRegistrationFailed(android.content.Context, org.unifiedpush.android.connector.FailedReason, java.lang.String);
    public void onTempUnavailable(android.content.Context, java.lang.String);
}

-keep class spacekernel.host.BackgroundSyncService {
    public <init>();
    public static boolean isRunning();
    public static boolean setEnabled(android.content.Context, boolean);
    public static boolean start(android.content.Context);
    public static void stop(android.content.Context);
    public void onTimeout(int, int);
}
