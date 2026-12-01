package spacekernel.host

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.ProviderException
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object AndroidKeystoreHelper {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_IV_LEN_BYTES = 12
    private const val GCM_TAG_LEN_BITS = 128

    private val lock = Any()

    @Volatile
    private var initialized = false

    @JvmStatic
    external fun nativeInit(appContext: Context): Boolean

    @JvmStatic
    fun ensureInitialized(context: Context) {
        if (initialized) {
            return
        }
        synchronized(lock) {
            if (initialized) {
                return
            }
            System.loadLibrary("gui_bridge")
            val appContext = context.applicationContext
            check(nativeInit(appContext)) { "Failed to initialize Rust Android runtime JNI bridge" }
            initialized = true
        }
    }

    @JvmStatic
    fun encrypt(alias: String, aad: ByteArray, plaintext: ByteArray): ByteArray {
        try {
            val secretKey = getOrCreateKey(alias)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            cipher.updateAAD(aad)
            val iv = cipher.iv
            if (iv == null || iv.size != GCM_IV_LEN_BYTES) {
                throw InvalidKeyException("Unexpected AndroidKeyStore GCM IV length")
            }
            val ciphertext = cipher.doFinal(plaintext)
            val output = ByteArray(GCM_IV_LEN_BYTES + ciphertext.size)
            System.arraycopy(iv, 0, output, 0, GCM_IV_LEN_BYTES)
            System.arraycopy(ciphertext, 0, output, GCM_IV_LEN_BYTES, ciphertext.size)
            return output
        } finally {
            Arrays.fill(plaintext, 0.toByte())
        }
    }

    @JvmStatic
    fun decrypt(alias: String, aad: ByteArray, iv: ByteArray, ciphertext: ByteArray): ByteArray? {
        synchronized(lock) {
            if (iv.size != GCM_IV_LEN_BYTES) {
                throw InvalidKeyException("Unexpected AndroidKeyStore GCM IV length")
            }
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (!keyStore.containsAlias(alias)) {
                return null
            }
            val key = keyStore.getKey(alias, null) as? SecretKey
                ?: throw InvalidKeyException("AndroidKeyStore entry is not a SecretKey")
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_LEN_BITS, iv))
            cipher.updateAAD(aad)
            return cipher.doFinal(ciphertext)
        }
    }

    @JvmStatic
    fun delete(alias: String) {
        synchronized(lock) {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
        }
    }

    private fun getOrCreateKey(alias: String): SecretKey {
        synchronized(lock) {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(alias)) {
                return keyStore.getKey(alias, null) as? SecretKey
                    ?: throw InvalidKeyException("AndroidKeyStore entry is not a SecretKey")
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try {
                    return generateAesKey(alias, strongBox = true)
                } catch (_: StrongBoxUnavailableException) {
                    // Fall through to standard TEE-backed AndroidKeyStore only;
                    // never fall back to non-KeyStore software/plaintext storage.
                } catch (_: ProviderException) {
                    // OEM StrongBox HALs frequently throw ProviderException instead of
                    // StrongBoxUnavailableException; fall through strictly to TEE KeyStore.
                } catch (_: KeyStoreException) {
                    // Fall through strictly to TEE-backed AndroidKeyStore.
                }
            }
            return generateAesKey(alias, strongBox = false)
        }
    }

    private fun generateAesKey(alias: String, strongBox: Boolean): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val specBuilder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)

        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            specBuilder.setIsStrongBoxBacked(true)
        }
        generator.init(specBuilder.build())
        return generator.generateKey()
    }
}
