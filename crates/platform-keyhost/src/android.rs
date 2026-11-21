use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use jni::JNIEnv;
use jni::JavaVM;
use jni::errors::Error as JniError;
use jni::objects::{GlobalRef, JByteArray, JClass, JString, JValue};
use local_repository::WriterLock;
use peer_workflows::{KeyHostError, KeyHostInteraction, ProtectedStoreKey, StoreKeyHost};
use protocol_crypto::{EntropySource, LocalStoreKey};
use protocol_types::LocalStoreId;
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RenameFlags, openat, renameat_with, statat, unlinkat,
};
use zeroize::Zeroizing;

use crate::android_envelope::{
    ANDROID_GCM_IV_LEN, MAX_SEALED_BLOB_LEN, build_aad, decode_sealed_blob, encode_sealed_blob,
    keystore_alias,
};
use crate::secret;

struct AndroidKeyHostRuntime {
    jvm: JavaVM,
    helper_class: GlobalRef,
}

static ANDROID_RUNTIME: OnceLock<AndroidKeyHostRuntime> = OnceLock::new();

/// Initialize the Android Keystore JNI bridge from the app's JVM main classloader
/// so worker threads can invoke `AndroidKeystoreHelper` without classloader lookups.
pub fn init_android_keyhost(
    env: &mut JNIEnv<'_>,
    helper_class: JClass<'_>,
) -> Result<(), KeyHostError> {
    if ANDROID_RUNTIME.get().is_some() {
        return Ok(());
    }
    let jvm = env.get_java_vm().map_err(|_| KeyHostError::Unavailable)?;
    let helper_ref = env
        .new_global_ref(helper_class)
        .map_err(|_| KeyHostError::Unavailable)?;
    let _ = ANDROID_RUNTIME.set(AndroidKeyHostRuntime {
        jvm,
        helper_class: helper_ref,
    });
    Ok(())
}

/// Android Keystore-backed store-key adapter that seals installation-bound keys
/// via `AndroidKeystoreHelper` AES-256-GCM wrapping keys and atomic `0o600` files.
pub struct AndroidKeystoreKeyHost {
    path: PathBuf,
    staging: PathBuf,
    parent_path: PathBuf,
    parent: File,
    writer: WriterLock,
}

impl AndroidKeystoreKeyHost {
    pub fn open(namespace_dir: impl AsRef<Path>) -> Result<Self, KeyHostError> {
        let dir = namespace_dir
            .as_ref()
            .canonicalize()
            .map_err(|_| KeyHostError::Unavailable)?;
        let path = dir.join("store.key.android-keystore");
        let staging = dir.join(".noosalt-android-keyhost-v1.pending");
        let writer = WriterLock::acquire(dir.join(".noosalt-android-keyhost-v1.writer"))
            .map_err(map_writer_error)?;
        let parent = File::open(&dir).map_err(|_| KeyHostError::Unavailable)?;
        Ok(Self {
            path,
            staging,
            parent_path: dir,
            parent,
            writer,
        })
    }

    fn check_namespace(&self) -> Result<(), KeyHostError> {
        self.writer.check().map_err(map_writer_error)?;
        let current = std::fs::metadata(&self.parent_path).map_err(|_| KeyHostError::InvalidKey)?;
        let held = self
            .parent
            .metadata()
            .map_err(|_| KeyHostError::Unavailable)?;
        if !current.is_dir() || current.dev() != held.dev() || current.ino() != held.ino() {
            return Err(KeyHostError::InvalidKey);
        }
        Ok(())
    }

    fn publish_staged(&self) -> Result<Vec<u8>, KeyHostError> {
        self.parent
            .sync_all()
            .map_err(|_| KeyHostError::OutcomeUnknown)?;
        renameat_with(
            &self.parent,
            leaf(&self.staging),
            &self.parent,
            leaf(&self.path),
            RenameFlags::NOREPLACE,
        )
        .map_err(|err| {
            if err == rustix::io::Errno::EXIST {
                KeyHostError::Ambiguous
            } else {
                KeyHostError::OutcomeUnknown
            }
        })?;
        self.parent
            .sync_all()
            .map_err(|_| KeyHostError::OutcomeUnknown)?;
        let (published_file, bytes) =
            read_blob_file(&self.parent, leaf(&self.path))?.ok_or(KeyHostError::OutcomeUnknown)?;
        if published_file.metadata().map_err(unavailable)?.nlink() != 1 {
            return Err(KeyHostError::InvalidKey);
        }
        published_file
            .sync_all()
            .map_err(|_| KeyHostError::OutcomeUnknown)?;
        Ok(bytes)
    }

    fn unseal_blob(
        &self,
        store: LocalStoreId,
        bytes: &[u8],
        interaction: KeyHostInteraction,
    ) -> Result<LocalStoreKey, KeyHostError> {
        let parsed = decode_sealed_blob(store, bytes)?;
        let plain = jni_decrypt(store, parsed.iv, parsed.ciphertext, interaction)?;
        secret::decode(store, &plain)
    }

    pub fn delete(&mut self, store: LocalStoreId) -> Result<(), KeyHostError> {
        self.check_namespace()?;
        jni_delete(store)?;
        for target in [&self.staging, &self.path] {
            match unlinkat(&self.parent, leaf(target), AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(_) => return Err(KeyHostError::Unavailable),
            }
        }
        self.parent
            .sync_all()
            .map_err(|_| KeyHostError::OutcomeUnknown)?;
        Ok(())
    }
}

impl StoreKeyHost for AndroidKeystoreKeyHost {
    fn provision(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        self.check_namespace()?;
        if let Some((_file, bytes)) = read_blob_file(&self.parent, leaf(&self.path))? {
            let key = self.unseal_blob(store, &bytes, interaction)?;
            if let Some((_staged_file, staged_bytes)) =
                read_blob_file(&self.parent, leaf(&self.staging))?
            {
                if !staged_bytes.is_empty() {
                    let staged_key = self
                        .unseal_blob(store, &staged_bytes, interaction)
                        .map_err(|_| KeyHostError::Ambiguous)?;
                    if !secret::same(&key, &staged_key) {
                        return Err(KeyHostError::Ambiguous);
                    }
                }
                unlinkat(&self.parent, leaf(&self.staging), AtFlags::empty())
                    .map_err(|_| KeyHostError::OutcomeUnknown)?;
                self.parent
                    .sync_all()
                    .map_err(|_| KeyHostError::OutcomeUnknown)?;
            }
            return Ok(ProtectedStoreKey::system_software(store, key));
        }

        if let Some((_staged_file, staged_bytes)) =
            read_blob_file(&self.parent, leaf(&self.staging))?
        {
            if staged_bytes.is_empty() {
                unlinkat(&self.parent, leaf(&self.staging), AtFlags::empty())
                    .map_err(|_| KeyHostError::OutcomeUnknown)?;
                self.parent
                    .sync_all()
                    .map_err(|_| KeyHostError::OutcomeUnknown)?;
            } else {
                let expected = self.unseal_blob(store, &staged_bytes, interaction)?;
                let published = self.publish_staged()?;
                let restored = self.unseal_blob(store, &published, interaction)?;
                if !secret::same(&expected, &restored) {
                    return Err(KeyHostError::InvalidKey);
                }
                return Ok(ProtectedStoreKey::system_software(store, restored));
            }
        }

        if interaction == KeyHostInteraction::NonInteractive {
            return Err(KeyHostError::InteractionRequired);
        }

        let key = LocalStoreKey::generate(entropy).map_err(|_| KeyHostError::EntropyUnavailable)?;
        let payload = secret::encode(store, &key);
        let (iv, ciphertext) = jni_encrypt(store, &payload, interaction)?;
        let blob = encode_sealed_blob(store, &iv, &ciphertext)?;

        let mut staged = File::from(
            openat(
                &self.parent,
                leaf(&self.staging),
                OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|err| {
                if err == rustix::io::Errno::EXIST {
                    KeyHostError::Ambiguous
                } else {
                    KeyHostError::Unavailable
                }
            })?,
        );
        check_file(&self.parent, &staged, leaf(&self.staging))?;
        if staged.write_all(&blob).is_err() || staged.sync_all().is_err() {
            drop(staged);
            let _ = unlinkat(&self.parent, leaf(&self.staging), AtFlags::empty());
            return Err(KeyHostError::OutcomeUnknown);
        }
        drop(staged);

        let published = self.publish_staged()?;
        let restored = self.unseal_blob(store, &published, interaction)?;
        if !secret::same(&key, &restored) {
            return Err(KeyHostError::InvalidKey);
        }
        Ok(ProtectedStoreKey::system_software(store, restored))
    }

    fn unseal(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        self.check_namespace()?;
        if let Some((_file, bytes)) = read_blob_file(&self.parent, leaf(&self.path))? {
            let key = self.unseal_blob(store, &bytes, interaction)?;
            return Ok(ProtectedStoreKey::system_software(store, key));
        }
        if let Some((_staged_file, staged_bytes)) =
            read_blob_file(&self.parent, leaf(&self.staging))?
            && !staged_bytes.is_empty()
        {
            return Err(KeyHostError::OutcomeUnknown);
        }
        Err(KeyHostError::UnknownKey)
    }
}

fn jni_encrypt(
    store: LocalStoreId,
    plaintext: &[u8],
    interaction: KeyHostInteraction,
) -> Result<(Vec<u8>, Vec<u8>), KeyHostError> {
    let rt = ANDROID_RUNTIME.get().ok_or(KeyHostError::Unavailable)?;
    let mut env = rt
        .jvm
        .attach_current_thread()
        .map_err(|_| KeyHostError::Unavailable)?;
    let alias = env
        .new_string(keystore_alias(store))
        .map_err(|_| KeyHostError::Unavailable)?;
    let aad = build_aad(store);
    let aad_arr = env
        .byte_array_from_slice(&aad)
        .map_err(|_| KeyHostError::Unavailable)?;
    let pt_arr = env
        .byte_array_from_slice(plaintext)
        .map_err(|_| KeyHostError::Unavailable)?;

    let res = env.call_static_method(
        &rt.helper_class,
        "encrypt",
        "(Ljava/lang/String;[B[B)[B",
        &[
            JValue::Object(&alias),
            JValue::Object(&aad_arr),
            JValue::Object(&pt_arr),
        ],
    );
    let zeros = vec![0_i8; plaintext.len()];
    let value = match res {
        Ok(v) => {
            let _ = env.set_byte_array_region(&pt_arr, 0, &zeros);
            v
        }
        Err(JniError::JavaException) => {
            let err = map_jni_exception(&mut env, interaction);
            let _ = env.set_byte_array_region(&pt_arr, 0, &zeros);
            return Err(err);
        }
        Err(_) => {
            let _ = env.exception_clear();
            let _ = env.set_byte_array_region(&pt_arr, 0, &zeros);
            return Err(KeyHostError::Unavailable);
        }
    };
    let obj = value.l().map_err(|_| KeyHostError::Unavailable)?;
    if obj.is_null() {
        return Err(KeyHostError::Unavailable);
    }
    let out_arr = JByteArray::from(obj);
    let bytes = env
        .convert_byte_array(&out_arr)
        .map_err(|_| KeyHostError::Unavailable)?;
    if bytes.len() <= ANDROID_GCM_IV_LEN {
        return Err(KeyHostError::InvalidKey);
    }
    let iv = bytes[..ANDROID_GCM_IV_LEN].to_vec();
    let ciphertext = bytes[ANDROID_GCM_IV_LEN..].to_vec();
    Ok((iv, ciphertext))
}

fn jni_decrypt(
    store: LocalStoreId,
    iv: &[u8],
    ciphertext: &[u8],
    interaction: KeyHostInteraction,
) -> Result<Zeroizing<Vec<u8>>, KeyHostError> {
    let rt = ANDROID_RUNTIME.get().ok_or(KeyHostError::Unavailable)?;
    let mut env = rt
        .jvm
        .attach_current_thread()
        .map_err(|_| KeyHostError::Unavailable)?;
    let alias = env
        .new_string(keystore_alias(store))
        .map_err(|_| KeyHostError::Unavailable)?;
    let aad = build_aad(store);
    let aad_arr = env
        .byte_array_from_slice(&aad)
        .map_err(|_| KeyHostError::Unavailable)?;
    let iv_arr = env
        .byte_array_from_slice(iv)
        .map_err(|_| KeyHostError::Unavailable)?;
    let ct_arr = env
        .byte_array_from_slice(ciphertext)
        .map_err(|_| KeyHostError::Unavailable)?;

    let res = env.call_static_method(
        &rt.helper_class,
        "decrypt",
        "(Ljava/lang/String;[B[B[B)[B",
        &[
            JValue::Object(&alias),
            JValue::Object(&aad_arr),
            JValue::Object(&iv_arr),
            JValue::Object(&ct_arr),
        ],
    );
    let value = match res {
        Ok(v) => v,
        Err(JniError::JavaException) => return Err(map_jni_exception(&mut env, interaction)),
        Err(_) => {
            let _ = env.exception_clear();
            return Err(KeyHostError::Unavailable);
        }
    };
    let obj = value.l().map_err(|_| KeyHostError::Unavailable)?;
    if obj.is_null() {
        return Err(KeyHostError::UnknownKey);
    }
    let out_arr = JByteArray::from(obj);
    let plain = Zeroizing::new(
        env.convert_byte_array(&out_arr)
            .map_err(|_| KeyHostError::Unavailable)?,
    );
    let zeros = vec![0_i8; plain.len()];
    let _ = env.set_byte_array_region(&out_arr, 0, &zeros);
    Ok(plain)
}

fn jni_delete(store: LocalStoreId) -> Result<(), KeyHostError> {
    let rt = ANDROID_RUNTIME.get().ok_or(KeyHostError::Unavailable)?;
    let mut env = rt
        .jvm
        .attach_current_thread()
        .map_err(|_| KeyHostError::Unavailable)?;
    let alias = env
        .new_string(keystore_alias(store))
        .map_err(|_| KeyHostError::Unavailable)?;
    let res = env.call_static_method(
        &rt.helper_class,
        "delete",
        "(Ljava/lang/String;)V",
        &[JValue::Object(&alias)],
    );
    match res {
        Ok(_) => Ok(()),
        Err(JniError::JavaException) => Err(map_jni_exception(
            &mut env,
            KeyHostInteraction::UserInitiated,
        )),
        Err(_) => {
            let _ = env.exception_clear();
            Err(KeyHostError::Unavailable)
        }
    }
}

fn map_jni_exception(env: &mut JNIEnv<'_>, interaction: KeyHostInteraction) -> KeyHostError {
    let Ok(has_exc) = env.exception_check() else {
        let _ = env.exception_clear();
        return KeyHostError::Unavailable;
    };
    if !has_exc {
        return KeyHostError::Unavailable;
    }
    let class_name = env
        .exception_occurred()
        .ok()
        .filter(|t| !t.is_null())
        .and_then(|throwable| {
            let _ = env.exception_clear();
            let cls = env.get_object_class(&throwable).ok()?;
            let name_val = env
                .call_method(cls, "getName", "()Ljava/lang/String;", &[])
                .ok()?;
            let name_obj = name_val.l().ok()?;
            let name_jstr = JString::from(name_obj);
            let name_str: String = env.get_string(&name_jstr).ok()?.into();
            Some(name_str)
        });
    let _ = env.exception_clear();
    match class_name.as_deref() {
        Some("android.security.keystore.UserNotAuthenticatedException") => {
            if interaction == KeyHostInteraction::NonInteractive {
                KeyHostError::InteractionRequired
            } else {
                KeyHostError::Locked
            }
        }
        Some(
            "android.security.keystore.KeyPermanentlyInvalidatedException"
            | "javax.crypto.AEADBadTagException"
            | "java.security.InvalidKeyException"
            | "java.security.UnrecoverableKeyException",
        ) => KeyHostError::InvalidKey,
        _ => KeyHostError::Unavailable,
    }
}

type BlobFileRead = Option<(File, Vec<u8>)>;

fn read_blob_file(parent: &File, name: &OsStr) -> Result<BlobFileRead, KeyHostError> {
    let before = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(meta) => meta,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(_) => return Err(KeyHostError::Unavailable),
    };
    if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile
        || before.st_mode & 0o077 != 0
    {
        return Err(KeyHostError::UnsupportedProtection);
    }
    let mut file = File::from(
        openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| KeyHostError::Unavailable)?,
    );
    check_file(parent, &file, name)?;
    let meta = file.metadata().map_err(unavailable)?;
    if meta.len() > MAX_SEALED_BLOB_LEN as u64 || meta.nlink() != 1 {
        return Err(KeyHostError::InvalidKey);
    }
    let mut bytes = vec![0_u8; meta.len() as usize];
    file.read_exact(&mut bytes).map_err(unavailable)?;
    if file.read(&mut [0]).map_err(unavailable)? != 0 {
        return Err(KeyHostError::InvalidKey);
    }
    check_file(parent, &file, name)?;
    Ok(Some((file, bytes)))
}

fn check_file(parent: &File, file: &File, name: &OsStr) -> Result<(), KeyHostError> {
    let held = file.metadata().map_err(unavailable)?;
    let current =
        statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| KeyHostError::InvalidKey)?;
    if FileType::from_raw_mode(current.st_mode) != FileType::RegularFile
        || current.st_mode & 0o077 != 0
    {
        return Err(KeyHostError::UnsupportedProtection);
    }
    if held.dev() != current.st_dev || held.ino() != current.st_ino {
        return Err(KeyHostError::InvalidKey);
    }
    Ok(())
}

fn leaf(path: &Path) -> &OsStr {
    path.file_name().expect("key path has a file name")
}

fn unavailable(_: impl std::fmt::Display) -> KeyHostError {
    KeyHostError::Unavailable
}

fn map_writer_error(error: replica_kernel::repository::RepositoryError) -> KeyHostError {
    match error {
        replica_kernel::repository::RepositoryError::Busy => KeyHostError::Busy,
        replica_kernel::repository::RepositoryError::Corrupt => KeyHostError::InvalidKey,
        replica_kernel::repository::RepositoryError::OutcomeUnknown => KeyHostError::OutcomeUnknown,
        _ => KeyHostError::Unavailable,
    }
}
