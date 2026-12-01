//! Android Keystore JNI implementation of [`KeyPort`].
//! Strictly domain-agnostic: imports ONLY `node_substrate::hal::*`.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use jni::errors::Error as JniError;
use jni::objects::{GlobalRef, JByteArray, JClass, JString, JValue};
use jni::{JNIEnv, JavaVM};
use node_substrate::hal::{HalError, HalFuture, KeyHostSecurityTier, KeyPort};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RenameFlags, openat, renameat_with, statat, unlinkat,
};
use zeroize::Zeroizing;

use crate::InstallationId;

const MAX_SEALED_BLOB_LEN: usize = 4096;
const ANDROID_GCM_IV_LEN: usize = 12;
const ANDROID_GCM_TAG_LEN: usize = 16;
const BLOB_MAGIC: &[u8; 5] = b"NSAK1";
const AAD_PREFIX: &[u8] = b"spacekernel-android-keyport-v1:";

struct AndroidGcmSealed {
    iv: [u8; ANDROID_GCM_IV_LEN],
    ciphertext: Vec<u8>,
}

impl AndroidGcmSealed {
    fn from_parts(iv: [u8; ANDROID_GCM_IV_LEN], ciphertext: Vec<u8>) -> Result<Self, HalError> {
        if ciphertext.len() < ANDROID_GCM_TAG_LEN {
            return Err(HalError::Key("invalid android gcm output".into()));
        }
        Ok(Self { iv, ciphertext })
    }
}

struct AndroidKeyHostRuntime {
    jvm: JavaVM,
    helper_class: GlobalRef,
}

static ANDROID_RUNTIME: OnceLock<AndroidKeyHostRuntime> = OnceLock::new();

/// Initializes the Android Keystore JNI bridge from the app's main JVM classloader
/// so Rust background threads can invoke `AndroidKeystoreHelper`.
pub fn init_android_keyhost(
    env: &mut JNIEnv<'_>,
    helper_class: JClass<'_>,
) -> Result<(), HalError> {
    if ANDROID_RUNTIME.get().is_some() {
        return Ok(());
    }
    let jvm = env
        .get_java_vm()
        .map_err(|_| HalError::Key("android jvm unavailable".into()))?;
    let helper_ref = env
        .new_global_ref(helper_class)
        .map_err(|_| HalError::Key("android helper global ref failed".into()))?;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "OnceLock::set returns Err only if another thread already initialized the JVM runtime"
    )]
    let _ = ANDROID_RUNTIME.set(AndroidKeyHostRuntime {
        jvm,
        helper_class: helper_ref,
    });
    Ok(())
}

/// Android Keystore-backed master-key port sealing a 32-byte key via `AndroidKeystoreHelper`
/// AES-256-GCM wrapping keys and atomic `0o600` files.
/// Construction requires an initialized JNI runtime (`init_android_keyhost`).
pub struct AndroidKeystoreKeyPort {
    runtime: &'static AndroidKeyHostRuntime,
    installation_id: InstallationId,
    dir_path: PathBuf,
    parent: File,
    file_name: String,
    gate: Mutex<()>,
}

impl AndroidKeystoreKeyPort {
    pub fn open(
        data_dir: impl AsRef<Path>,
        installation_id: InstallationId,
    ) -> Result<Self, HalError> {
        let runtime = ANDROID_RUNTIME
            .get()
            .ok_or_else(|| HalError::Key("android keystore JNI not initialized".into()))?;
        std::fs::create_dir_all(data_dir.as_ref())
            .map_err(|e| HalError::Key(format!("create android key dir: {e}")))?;
        let dir = data_dir
            .as_ref()
            .canonicalize()
            .map_err(|e| HalError::Key(format!("canonicalize android key dir: {e}")))?;
        let parent =
            File::open(&dir).map_err(|e| HalError::Key(format!("open android key dir: {e}")))?;
        Ok(Self {
            runtime,
            installation_id,
            dir_path: dir,
            parent,
            file_name: "master.key.android-keystore".to_owned(),
            gate: Mutex::new(()),
        })
    }

    fn alias(&self) -> String {
        format!(
            "spacekernel.master_key.v1.{}",
            self.installation_id.as_str()
        )
    }

    fn aad(&self) -> Vec<u8> {
        let id = self.installation_id.as_str();
        let mut out = Vec::with_capacity(AAD_PREFIX.len() + id.len());
        out.extend_from_slice(AAD_PREFIX);
        out.extend_from_slice(id.as_bytes());
        out
    }

    fn check_dir(&self) -> Result<(), HalError> {
        let current = std::fs::metadata(&self.dir_path)
            .map_err(|e| HalError::Key(format!("stat key dir: {e}")))?;
        let held = self
            .parent
            .metadata()
            .map_err(|e| HalError::Key(format!("fstat key dir: {e}")))?;
        if !current.is_dir() || current.dev() != held.dev() || current.ino() != held.ino() {
            return Err(HalError::Key("android key directory replaced".into()));
        }
        Ok(())
    }

    fn unseal_blob(&self, bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, HalError> {
        let sealed = decode_sealed_blob(bytes)?;
        let plain = jni_decrypt(
            self.runtime,
            &self.alias(),
            &self.aad(),
            &sealed.iv,
            &sealed.ciphertext,
        )?;
        let slice: &[u8; 32] = plain
            .as_slice()
            .try_into()
            .map_err(|_| HalError::Key("invalid unsealed master key length".into()))?;
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn load_or_create_sync(&self) -> Result<Zeroizing<[u8; 32]>, HalError> {
        let _guard = self
            .gate
            .lock()
            .map_err(|_| HalError::Key("android keyhost lock poisoned".into()))?;
        self.check_dir()?;
        if let Some(bytes) = read_blob_file(&self.parent, OsStr::new(&self.file_name))? {
            return self.unseal_blob(&bytes);
        }
        let key = crate::generate_master_key()?;
        let sealed = jni_encrypt(self.runtime, &self.alias(), &self.aad(), key.as_ref())?;
        let blob = encode_sealed_blob(&sealed)?;
        let staging_name = format!(
            ".spacekernel-android-keyport-v1.pending.{}",
            crate::random_staging_suffix()?
        );

        let mut staged = File::from(
            openat(
                &self.parent,
                OsStr::new(&staging_name),
                OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|e| HalError::Key(format!("create staging blob: {e}")))?,
        );
        if staged.write_all(&blob).is_err() || staged.sync_all().is_err() {
            drop(staged);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of staging file after write failure"
            )]
            let _ = unlinkat(&self.parent, OsStr::new(&staging_name), AtFlags::empty());
            return Err(HalError::Key("write android sealed blob failed".into()));
        }
        drop(staged);

        if let Err(e) = renameat_with(
            &self.parent,
            OsStr::new(&staging_name),
            &self.parent,
            OsStr::new(&self.file_name),
            RenameFlags::NOREPLACE,
        ) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of staging file after rename failure"
            )]
            let _ = unlinkat(&self.parent, OsStr::new(&staging_name), AtFlags::empty());
            return Err(HalError::Key(format!("publish android sealed blob: {e}")));
        }
        self.parent
            .sync_all()
            .map_err(|e| HalError::Key(format!("fsync key dir: {e}")))?;
        Ok(key)
    }

    fn wipe_sync(&self) -> Result<(), HalError> {
        let _guard = self
            .gate
            .lock()
            .map_err(|_| HalError::Key("android keyhost lock poisoned".into()))?;
        self.check_dir()?;
        // Unlink local sealed blob + fsync BEFORE deleting Keystore KEK so a crash mid-wipe
        // never leaves an unreadable orphan sealed blob.
        match unlinkat(&self.parent, OsStr::new(&self.file_name), AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(HalError::Key(format!("unlink android key blob: {e}"))),
        }
        self.parent
            .sync_all()
            .map_err(|e| HalError::Key(format!("fsync key dir: {e}")))?;
        jni_delete(self.runtime, &self.alias())?;
        Ok(())
    }
}

impl KeyPort for AndroidKeystoreKeyPort {
    fn security_tier(&self) -> KeyHostSecurityTier {
        KeyHostSecurityTier::HardwareBacked
    }

    fn load_or_create_master_key(&self) -> HalFuture<'_, Result<Zeroizing<[u8; 32]>, HalError>> {
        Box::pin(async move { self.load_or_create_sync() })
    }

    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move { self.wipe_sync() })
    }
}

fn encode_sealed_blob(sealed: &AndroidGcmSealed) -> Result<Vec<u8>, HalError> {
    let header_len = BLOB_MAGIC.len() + 1 + ANDROID_GCM_IV_LEN + 4;
    let total = header_len
        .checked_add(sealed.ciphertext.len())
        .filter(|n| *n <= MAX_SEALED_BLOB_LEN)
        .ok_or_else(|| HalError::Key("sealed blob too large".into()))?;
    let ct_len = u32::try_from(sealed.ciphertext.len())
        .map_err(|_| HalError::Key("ct len overflow".into()))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(BLOB_MAGIC);
    out.push(u8::try_from(ANDROID_GCM_IV_LEN).map_err(|_| HalError::Key("iv len".into()))?);
    out.extend_from_slice(&sealed.iv);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(&sealed.ciphertext);
    Ok(out)
}

fn decode_sealed_blob(bytes: &[u8]) -> Result<AndroidGcmSealed, HalError> {
    let header_len = BLOB_MAGIC.len() + 1 + ANDROID_GCM_IV_LEN + 4;
    if bytes.len() > MAX_SEALED_BLOB_LEN || bytes.len() < header_len + ANDROID_GCM_TAG_LEN {
        return Err(HalError::Key("corrupt android sealed blob length".into()));
    }
    if &bytes[..BLOB_MAGIC.len()] != BLOB_MAGIC {
        return Err(HalError::Key("invalid android sealed blob magic".into()));
    }
    if usize::from(bytes[BLOB_MAGIC.len()]) != ANDROID_GCM_IV_LEN {
        return Err(HalError::Key("invalid android sealed blob iv len".into()));
    }
    let iv_start = BLOB_MAGIC.len() + 1;
    let iv_end = iv_start + ANDROID_GCM_IV_LEN;
    let ct_len = u32::from_be_bytes([
        bytes[iv_end],
        bytes[iv_end + 1],
        bytes[iv_end + 2],
        bytes[iv_end + 3],
    ]) as usize;
    if ct_len < ANDROID_GCM_TAG_LEN || header_len.checked_add(ct_len) != Some(bytes.len()) {
        return Err(HalError::Key("corrupt android sealed blob ct len".into()));
    }
    let iv: [u8; ANDROID_GCM_IV_LEN] = bytes[iv_start..iv_end]
        .try_into()
        .map_err(|_| HalError::Key("invalid android sealed blob iv".into()))?;
    AndroidGcmSealed::from_parts(iv, bytes[header_len..].to_vec())
}

fn read_blob_file(parent: &File, name: &OsStr) -> Result<Option<Vec<u8>>, HalError> {
    let before = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(m) => m,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(HalError::Key(format!("stat android blob: {e}"))),
    };
    if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile
        || before.st_mode & 0o077 != 0
    {
        return Err(HalError::Key("unsafe android key blob permissions".into()));
    }
    let file = File::from(
        openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| HalError::Key(format!("open android blob: {e}")))?,
    );
    let meta = file
        .metadata()
        .map_err(|e| HalError::Key(format!("fstat android blob: {e}")))?;
    if !meta.is_file()
        || meta.dev() != before.st_dev
        || meta.ino() != before.st_ino
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || meta.len() > MAX_SEALED_BLOB_LEN as u64
    {
        return Err(HalError::Key("invalid android key blob metadata".into()));
    }
    let mut buf = Vec::new();
    file.take(MAX_SEALED_BLOB_LEN as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| HalError::Key(format!("read android blob: {e}")))?;
    if buf.len() > MAX_SEALED_BLOB_LEN {
        return Err(HalError::Key("android blob oversized".into()));
    }
    Ok(Some(buf))
}

fn jni_encrypt(
    rt: &'static AndroidKeyHostRuntime,
    alias: &str,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<AndroidGcmSealed, HalError> {
    let mut env = rt
        .jvm
        .attach_current_thread()
        .map_err(|_| HalError::Key("attach jvm thread failed".into()))?;
    let j_alias = env
        .new_string(alias)
        .map_err(|_| HalError::Key("jni new_string failed".into()))?;
    let j_aad = env
        .byte_array_from_slice(aad)
        .map_err(|_| HalError::Key("jni aad array failed".into()))?;
    let j_pt = env
        .byte_array_from_slice(plaintext)
        .map_err(|_| HalError::Key("jni plaintext array failed".into()))?;
    let res = env.call_static_method(
        &rt.helper_class,
        "encrypt",
        "(Ljava/lang/String;[B[B)[B",
        &[
            JValue::Object(&j_alias),
            JValue::Object(&j_aad),
            JValue::Object(&j_pt),
        ],
    );
    let zeros = vec![0_i8; plaintext.len()];
    let value = match res {
        Ok(v) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort zeroization of JNI staging buffer"
            )]
            let _ = env.set_byte_array_region(&j_pt, 0, &zeros);
            v
        }
        Err(JniError::JavaException) => {
            let err = map_jni_exception(&mut env);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort zeroization of JNI staging buffer"
            )]
            let _ = env.set_byte_array_region(&j_pt, 0, &zeros);
            return Err(err);
        }
        Err(_) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort exception clear and zeroization"
            )]
            let _ = env.exception_clear();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort exception clear and zeroization"
            )]
            let _ = env.set_byte_array_region(&j_pt, 0, &zeros);
            return Err(HalError::Key("android keystore encrypt failed".into()));
        }
    };
    let obj = value
        .l()
        .map_err(|_| HalError::Key("android encrypt return invalid".into()))?;
    if obj.is_null() {
        return Err(HalError::Key("android encrypt returned null".into()));
    }
    let out_arr = JByteArray::from(obj);
    let bytes = env
        .convert_byte_array(&out_arr)
        .map_err(|_| HalError::Key("android encrypt array read failed".into()))?;
    if bytes.len() < ANDROID_GCM_IV_LEN + ANDROID_GCM_TAG_LEN {
        return Err(HalError::Key("android encrypt output truncated".into()));
    }
    let iv: [u8; ANDROID_GCM_IV_LEN] = bytes[..ANDROID_GCM_IV_LEN]
        .try_into()
        .map_err(|_| HalError::Key("android encrypt invalid iv".into()))?;
    AndroidGcmSealed::from_parts(iv, bytes[ANDROID_GCM_IV_LEN..].to_vec())
}

fn jni_decrypt(
    rt: &'static AndroidKeyHostRuntime,
    alias: &str,
    aad: &[u8],
    iv: &[u8; ANDROID_GCM_IV_LEN],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HalError> {
    let mut env = rt
        .jvm
        .attach_current_thread()
        .map_err(|_| HalError::Key("attach jvm thread failed".into()))?;
    let j_alias = env
        .new_string(alias)
        .map_err(|_| HalError::Key("jni new_string failed".into()))?;
    let j_aad = env
        .byte_array_from_slice(aad)
        .map_err(|_| HalError::Key("jni aad array failed".into()))?;
    let j_iv = env
        .byte_array_from_slice(iv)
        .map_err(|_| HalError::Key("jni iv array failed".into()))?;
    let j_ct = env
        .byte_array_from_slice(ciphertext)
        .map_err(|_| HalError::Key("jni ct array failed".into()))?;
    let res = env.call_static_method(
        &rt.helper_class,
        "decrypt",
        "(Ljava/lang/String;[B[B[B)[B",
        &[
            JValue::Object(&j_alias),
            JValue::Object(&j_aad),
            JValue::Object(&j_iv),
            JValue::Object(&j_ct),
        ],
    );
    let value = match res {
        Ok(v) => v,
        Err(JniError::JavaException) => return Err(map_jni_exception(&mut env)),
        Err(_) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort JNI exception clear"
            )]
            let _ = env.exception_clear();
            return Err(HalError::Key("android keystore decrypt failed".into()));
        }
    };
    let obj = value
        .l()
        .map_err(|_| HalError::Key("android decrypt return invalid".into()))?;
    if obj.is_null() {
        return Err(HalError::Key("android keystore key not found".into()));
    }
    let out_arr = JByteArray::from(obj);
    let plain = Zeroizing::new(
        env.convert_byte_array(&out_arr)
            .map_err(|_| HalError::Key("android decrypt array read failed".into()))?,
    );
    let zeros = vec![0_i8; plain.len()];
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort zeroization of JNI return byte array"
    )]
    let _ = env.set_byte_array_region(&out_arr, 0, &zeros);
    Ok(plain)
}

fn jni_delete(rt: &'static AndroidKeyHostRuntime, alias: &str) -> Result<(), HalError> {
    let mut env = rt
        .jvm
        .attach_current_thread()
        .map_err(|_| HalError::Key("attach jvm thread failed".into()))?;
    let j_alias = env
        .new_string(alias)
        .map_err(|_| HalError::Key("jni new_string failed".into()))?;
    match env.call_static_method(
        &rt.helper_class,
        "delete",
        "(Ljava/lang/String;)V",
        &[JValue::Object(&j_alias)],
    ) {
        Ok(_) => Ok(()),
        Err(JniError::JavaException) => Err(map_jni_exception(&mut env)),
        Err(_) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort JNI exception clear"
            )]
            let _ = env.exception_clear();
            Err(HalError::Key("android keystore delete failed".into()))
        }
    }
}

fn map_jni_exception(env: &mut JNIEnv<'_>) -> HalError {
    let class_name = env
        .exception_occurred()
        .ok()
        .filter(|t| !t.is_null())
        .and_then(|throwable| {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "must clear exception before calling reflection methods"
            )]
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
    #[expect(
        clippy::let_underscore_must_use,
        reason = "ensure JVM exception state is clean on return"
    )]
    let _ = env.exception_clear();
    HalError::Key(format!(
        "android keystore exception: {}",
        class_name.as_deref().unwrap_or("unknown")
    ))
}
