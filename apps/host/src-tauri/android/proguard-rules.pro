# Preserve Android Keystore JNI bridge class and methods under R8 / ProGuard minification.
-keep class spacekernel.host.AndroidKeystoreHelper {
    public static void ensureInitialized(android.content.Context);
    public static native boolean nativeInit(android.content.Context);
    public static byte[] encrypt(java.lang.String, byte[], byte[]);
    public static byte[] decrypt(java.lang.String, byte[], byte[], byte[]);
    public static void delete(java.lang.String);
}
