//! Apple Keychain (`macOS` / `iOS`) implementation of [`KeyPort`] using `Security.framework`.
//!
//! Fail-closed guarantees:
//! - Only `errSecItemNotFound` (`-25300`) is treated as key absence (never overwrites existing
//!   keys on locked keychain, cancelled UI, or auth errors).
//! - Sets `kSecAttrSynchronizable = false` and `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
//! - Uses `SecItemAdd` (atomic create-only; fails on duplicates instead of clobbering).

use std::sync::Mutex;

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
use zeroize::Zeroizing;

use crate::{InstallationId, generate_master_key};

const SERVICE_NAME: &str = "spacekernel.master-key.v1";
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

#[allow(
    unsafe_code,
    reason = "Apple Security.framework read-only CFStringRef constant symbols"
)]
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecAttrAccessible: CFStringRef;
    static kSecMatchLimitOne: CFStringRef;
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

/// Apple Keychain generic-password adapter for macOS and iOS.
pub struct AppleKeychainKeyPort {
    account: InstallationId,
    gate: Mutex<()>,
}

impl AppleKeychainKeyPort {
    pub fn new(installation_id: InstallationId) -> Self {
        Self {
            account: installation_id,
            gate: Mutex::new(()),
        }
    }

    fn read_existing(&self) -> Result<Option<Zeroizing<[u8; 32]>>, HalError> {
        let pairs: Vec<(CFString, CFType)> = vec![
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
        let query = CFDictionary::from_CFType_pairs(&pairs);
        let mut result: CFTypeRef = std::ptr::null();
        #[allow(
            unsafe_code,
            reason = "SecItemCopyMatching FFI call with valid immutable query CFDictionary"
        )]
        // SAFETY: `query` is a valid immutable CFDictionary and `result` is a valid out-pointer.
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(HalError::Key(format!(
                "Apple Keychain read failed (OSStatus={status})"
            )));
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
        Ok(Some(Zeroizing::new(arr)))
    }

    fn store_new(&self, key: &[u8; 32]) -> Result<(), HalError> {
        let cf_data = CFData::from_buffer(key);
        let pairs: Vec<(CFString, CFType)> = vec![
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
        let attrs = CFDictionary::from_CFType_pairs(&pairs);
        #[allow(
            unsafe_code,
            reason = "SecItemAdd FFI call with valid immutable CFDictionary; fails closed on duplicates"
        )]
        // SAFETY: `attrs` is a valid immutable CFDictionary; null out-pointer requests no return ref.
        let status = unsafe { SecItemAdd(attrs.as_concrete_TypeRef(), std::ptr::null_mut()) };
        if status != 0 {
            return Err(HalError::Key(format!(
                "Apple Keychain SecItemAdd failed (OSStatus={status})"
            )));
        }
        Ok(())
    }
}

impl KeyPort for AppleKeychainKeyPort {
    fn security_tier(&self) -> KeyHostSecurityTier {
        KeyHostSecurityTier::OsKeychain
    }

    fn load_or_create_master_key(&self) -> HalFuture<'_, Result<Zeroizing<[u8; 32]>, HalError>> {
        Box::pin(async move {
            let _guard = self
                .gate
                .lock()
                .map_err(|_| HalError::Key("apple keyhost lock poisoned".into()))?;
            if let Some(existing) = self.read_existing()? {
                return Ok(existing);
            }
            let key = generate_master_key()?;
            self.store_new(&key)?;
            Ok(key)
        })
    }

    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let _guard = self
                .gate
                .lock()
                .map_err(|_| HalError::Key("apple keyhost lock poisoned".into()))?;
            let pairs: Vec<(CFString, CFType)> = vec![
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
            let query = CFDictionary::from_CFType_pairs(&pairs);
            #[allow(
                unsafe_code,
                reason = "SecItemDelete FFI call matching only this local keychain item"
            )]
            // SAFETY: `query` is a valid immutable CFDictionary matching only this local store item.
            let status = unsafe { SecItemDelete(query.as_concrete_TypeRef()) };
            if status == 0 || status == ERR_SEC_ITEM_NOT_FOUND {
                Ok(())
            } else {
                Err(HalError::Key(format!(
                    "Apple Keychain delete failed (OSStatus={status})"
                )))
            }
        })
    }
}
