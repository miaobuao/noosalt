//! Apple Keychain (`macOS` / `iOS`) implementation of [`KeyPort`] using `Security.framework`.
//!
//! Fail-closed guarantees:
//! - Only `errSecItemNotFound` (`-25300`) is treated as key absence (never overwrites existing
//!   keys on locked keychain, cancelled UI, or auth errors).
//! - Sets `kSecAttrSynchronizable = false` and `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
//! - Uses `SecItemAdd` (atomic create-only; fails on duplicates instead of clobbering).

use std::sync::Arc;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};

use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::CFString;
use core_foundation_sys::base::{CFGetTypeID, CFRelease, CFTypeRef};
use core_foundation_sys::data::CFDataRef;
use core_foundation_sys::string::CFStringRef;
use node_substrate::hal::{HalError, HalFuture, KeyHostSecurityTier, KeyPort};
use security_framework_sys::access_control::kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
use security_framework_sys::item::{
    kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass, kSecClassGenericPassword,
    kSecMatchLimit, kSecReturnData, kSecValueData,
};
use security_framework_sys::keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::{InstallationId, generate_master_key, run_blocking_key_io};

const SERVICE_NAME: &str = "spacekernel.master-key.v1";
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
#[cfg(target_os = "macos")]
const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;

#[allow(
    unsafe_code,
    reason = "Apple Security.framework read-only CFStringRef constant symbols"
)]
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecAttrAccessible: CFStringRef;
    static kSecMatchLimitOne: CFStringRef;
    #[cfg(target_os = "macos")]
    static kSecUseDataProtectionKeychain: CFStringRef;
}

/// Reads an immutable `Security.framework` `extern static CFStringRef` constant into a `CFString`
/// with single-op `unsafe` blocks satisfying `multiple_unsafe_ops_per_block` & `undocumented_unsafe_blocks`.
macro_rules! sec_cf_string {
    ($sym:ident) => {{
        #[allow(
            unsafe_code,
            reason = "Read immutable static Security.framework CFStringRef constant"
        )]
        // SAFETY: `$sym` is a valid process-lifetime read-only Security.framework CFStringRef constant.
        let raw: CFStringRef = unsafe { $sym };
        #[allow(
            unsafe_code,
            reason = "Retain static Security.framework CFStringRef under CoreFoundation Get rule"
        )]
        // SAFETY: `raw` is a non-null immutable CFStringRef constant retained via wrap_under_get_rule.
        unsafe {
            CFString::wrap_under_get_rule(raw)
        }
    }};
}

enum ApplePublishOutcome {
    Published,
    AlreadyExists,
}

struct AppleKeyInner {
    account: InstallationId,
    #[cfg(target_os = "macos")]
    use_data_protection: AtomicBool,
}

/// Apple Keychain generic-password adapter for macOS and iOS.
/// On macOS, prefers the modern Data Protection Keychain (`kSecUseDataProtectionKeychain = true`)
/// when signed with entitlements, falling back to the legacy Login Keychain ONLY on
/// `errSecMissingEntitlement` (`-34018`) for ad-hoc/unsigned dev builds.
pub struct AppleKeychainKeyPort {
    inner: Arc<AppleKeyInner>,
    gate: AsyncMutex<()>,
}

impl AppleKeychainKeyPort {
    pub fn new(installation_id: InstallationId) -> Self {
        Self {
            inner: Arc::new(AppleKeyInner {
                account: installation_id,
                #[cfg(target_os = "macos")]
                use_data_protection: AtomicBool::new(true),
            }),
            gate: AsyncMutex::new(()),
        }
    }
}

impl AppleKeyInner {
    fn append_dp_flag(pairs: &mut Vec<(CFString, CFType)>, use_dp: bool) {
        #[cfg(target_os = "macos")]
        if use_dp {
            pairs.push((
                sec_cf_string!(kSecUseDataProtectionKeychain),
                CFBoolean::true_value().into_CFType(),
            ));
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (pairs, use_dp);
    }

    fn read_existing_with_mode(
        &self,
        use_dp: bool,
    ) -> Result<(i32, Option<Zeroizing<[u8; 32]>>), HalError> {
        let mut pairs: Vec<(CFString, CFType)> = vec![
            (
                sec_cf_string!(kSecClass),
                sec_cf_string!(kSecClassGenericPassword).into_CFType(),
            ),
            (
                sec_cf_string!(kSecAttrService),
                CFString::new(SERVICE_NAME).into_CFType(),
            ),
            (
                sec_cf_string!(kSecAttrAccount),
                CFString::new(self.account.as_str()).into_CFType(),
            ),
            (
                sec_cf_string!(kSecAttrSynchronizable),
                CFBoolean::false_value().into_CFType(),
            ),
            (
                sec_cf_string!(kSecReturnData),
                CFBoolean::true_value().into_CFType(),
            ),
            (
                sec_cf_string!(kSecMatchLimit),
                sec_cf_string!(kSecMatchLimitOne).into_CFType(),
            ),
        ];
        Self::append_dp_flag(&mut pairs, use_dp);
        let query = CFDictionary::from_CFType_pairs(&pairs);
        let mut result: CFTypeRef = std::ptr::null();
        #[allow(
            unsafe_code,
            reason = "SecItemCopyMatching FFI call with valid immutable query CFDictionary"
        )]
        // SAFETY: `query` is a valid immutable CFDictionary and `result` is a valid out-pointer.
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok((status, None));
        }
        if status != 0 {
            return Ok((status, None));
        }
        if result.is_null() {
            return Err(HalError::Key("Apple Keychain returned null data".into()));
        }
        #[allow(
            unsafe_code,
            reason = "Inspect CoreFoundation type ID of SecItemCopyMatching result"
        )]
        // SAFETY: `result` is a non-null CoreFoundation object returned by SecItemCopyMatching.
        let type_id = unsafe { CFGetTypeID(result) };
        if type_id != CFData::type_id() {
            #[allow(
                unsafe_code,
                reason = "Release unexpected CoreFoundation object returned by SecItemCopyMatching"
            )]
            // SAFETY: `result` is owned under the Create rule and has not yet been released.
            unsafe {
                CFRelease(result);
            }
            return Err(HalError::Key("Apple Keychain item is not CFData".into()));
        }
        #[allow(
            unsafe_code,
            reason = "Take ownership of verified CFData returned by SecItemCopyMatching"
        )]
        // SAFETY: `result` was verified to have type ID `CFData::type_id()` and is owned under Create rule.
        let data = unsafe { CFData::wrap_under_create_rule(result as CFDataRef) };
        let arr: [u8; 32] = data
            .bytes()
            .try_into()
            .map_err(|_| HalError::Key("corrupt 32B secret in Apple Keychain".into()))?;
        Ok((0, Some(Zeroizing::new(arr))))
    }

    fn read_existing(&self) -> Result<Option<Zeroizing<[u8; 32]>>, HalError> {
        #[cfg(target_os = "macos")]
        let use_dp = self.use_data_protection.load(Ordering::Acquire);
        #[cfg(not(target_os = "macos"))]
        let use_dp = false;
        let (status, item) = self.read_existing_with_mode(use_dp)?;
        #[cfg(target_os = "macos")]
        if use_dp && status == ERR_SEC_MISSING_ENTITLEMENT {
            self.use_data_protection.store(false, Ordering::Release);
            let (fb_status, fb_item) = self.read_existing_with_mode(false)?;
            if fb_status == ERR_SEC_ITEM_NOT_FOUND {
                return Ok(None);
            }
            if fb_status != 0 {
                return Err(HalError::Key(format!(
                    "Apple Keychain read failed (OSStatus={fb_status})"
                )));
            }
            return Ok(fb_item);
        }
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(HalError::Key(format!(
                "Apple Keychain read failed (OSStatus={status})"
            )));
        }
        Ok(item)
    }

    fn store_new_with_mode(&self, key: &[u8; 32], use_dp: bool) -> i32 {
        let cf_data = CFData::from_buffer(key);
        let mut pairs: Vec<(CFString, CFType)> = vec![
            (
                sec_cf_string!(kSecClass),
                sec_cf_string!(kSecClassGenericPassword).into_CFType(),
            ),
            (
                sec_cf_string!(kSecAttrService),
                CFString::new(SERVICE_NAME).into_CFType(),
            ),
            (
                sec_cf_string!(kSecAttrAccount),
                CFString::new(self.account.as_str()).into_CFType(),
            ),
            (
                sec_cf_string!(kSecAttrSynchronizable),
                CFBoolean::false_value().into_CFType(),
            ),
            (
                sec_cf_string!(kSecAttrAccessible),
                sec_cf_string!(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly).into_CFType(),
            ),
            (sec_cf_string!(kSecValueData), cf_data.into_CFType()),
        ];
        Self::append_dp_flag(&mut pairs, use_dp);
        let attrs = CFDictionary::from_CFType_pairs(&pairs);
        #[allow(
            unsafe_code,
            reason = "SecItemAdd FFI call with valid immutable CFDictionary; fails closed on duplicates"
        )]
        // SAFETY: `attrs` is a valid immutable CFDictionary; null out-pointer requests no return ref.
        unsafe {
            SecItemAdd(attrs.as_concrete_TypeRef(), std::ptr::null_mut())
        }
    }

    fn store_new(&self, key: &[u8; 32]) -> Result<ApplePublishOutcome, HalError> {
        #[cfg(target_os = "macos")]
        let use_dp = self.use_data_protection.load(Ordering::Acquire);
        #[cfg(not(target_os = "macos"))]
        let use_dp = false;
        let mut status = self.store_new_with_mode(key, use_dp);
        #[cfg(target_os = "macos")]
        if use_dp && status == ERR_SEC_MISSING_ENTITLEMENT {
            self.use_data_protection.store(false, Ordering::Release);
            status = self.store_new_with_mode(key, false);
        }
        if status == 0 {
            return Ok(ApplePublishOutcome::Published);
        }
        if status == ERR_SEC_DUPLICATE_ITEM {
            return Ok(ApplePublishOutcome::AlreadyExists);
        }
        Err(HalError::Key(format!(
            "Apple Keychain SecItemAdd failed (OSStatus={status})"
        )))
    }

    fn delete_with_mode(&self, use_dp: bool) -> i32 {
        let mut pairs: Vec<(CFString, CFType)> = vec![
            (
                sec_cf_string!(kSecClass),
                sec_cf_string!(kSecClassGenericPassword).into_CFType(),
            ),
            (
                sec_cf_string!(kSecAttrService),
                CFString::new(SERVICE_NAME).into_CFType(),
            ),
            (
                sec_cf_string!(kSecAttrAccount),
                CFString::new(self.account.as_str()).into_CFType(),
            ),
            (
                sec_cf_string!(kSecAttrSynchronizable),
                CFBoolean::false_value().into_CFType(),
            ),
        ];
        Self::append_dp_flag(&mut pairs, use_dp);
        let query = CFDictionary::from_CFType_pairs(&pairs);
        #[allow(
            unsafe_code,
            reason = "SecItemDelete FFI call matching only this local keychain item"
        )]
        // SAFETY: `query` is a valid immutable CFDictionary matching only this local store item.
        unsafe {
            SecItemDelete(query.as_concrete_TypeRef())
        }
    }
    fn load_or_create_sync(&self) -> Result<Zeroizing<[u8; 32]>, HalError> {
        if let Some(existing) = self.read_existing()? {
            return Ok(existing);
        }
        let key = generate_master_key()?;
        match self.store_new(&key)? {
            ApplePublishOutcome::Published => Ok(key),
            ApplePublishOutcome::AlreadyExists => self.read_existing()?.ok_or_else(|| {
                HalError::Key("Apple Keychain item vanished during concurrent creation".into())
            }),
        }
    }

    fn wipe_sync(&self) -> Result<(), HalError> {
        #[cfg(target_os = "macos")]
        let use_dp = self.use_data_protection.load(Ordering::Acquire);
        #[cfg(not(target_os = "macos"))]
        let use_dp = false;
        let mut status = self.delete_with_mode(use_dp);
        #[cfg(target_os = "macos")]
        if use_dp && status == ERR_SEC_MISSING_ENTITLEMENT {
            self.use_data_protection.store(false, Ordering::Release);
            status = self.delete_with_mode(false);
        }
        if status == 0 || status == ERR_SEC_ITEM_NOT_FOUND {
            Ok(())
        } else {
            Err(HalError::Key(format!(
                "Apple Keychain delete failed (OSStatus={status})"
            )))
        }
    }
}

impl KeyPort for AppleKeychainKeyPort {
    fn security_tier(&self) -> KeyHostSecurityTier {
        KeyHostSecurityTier::OsKeychain
    }

    fn load_or_create_master_key(&self) -> HalFuture<'_, Result<Zeroizing<[u8; 32]>, HalError>> {
        Box::pin(async move {
            let _guard = self.gate.lock().await;
            let inner = Arc::clone(&self.inner);
            run_blocking_key_io(move || inner.load_or_create_sync()).await
        })
    }

    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let _guard = self.gate.lock().await;
            let inner = Arc::clone(&self.inner);
            run_blocking_key_io(move || inner.wipe_sync()).await
        })
    }
}
