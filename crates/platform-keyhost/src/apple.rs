use std::path::Path;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::CFString;
use core_foundation_sys::base::{CFGetTypeID, CFRelease, CFTypeRef};
use core_foundation_sys::data::CFDataRef;
use core_foundation_sys::string::CFStringRef;
use local_repository::{RepositoryError, WriterLock};
use protocol_crypto::{
    EntropySource, KeyHostError, KeyHostInteraction, LocalStoreKey, ProtectedStoreKey, StoreKeyHost,
};
use protocol_types::LocalStoreId;
use security_framework_sys::access_control::kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
use security_framework_sys::item::{
    kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass, kSecClassGenericPassword,
    kSecMatchLimit, kSecMatchLimitAll, kSecReturnData, kSecUseAuthenticationUI, kSecValueData,
};
use security_framework_sys::keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete};
use zeroize::Zeroizing;

use crate::secret;

const KEYCHAIN_SERVICE: &str = "com.noosalt.store-key.v1";

// Security.framework OSStatus constants from <Security/SecBase.h>
const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
const ERR_SEC_AUTH_FAILED: i32 = -25293;
const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;
const ERR_SEC_USER_CANCELED: i32 = -128;

#[allow(
    unsafe_code,
    reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
)]
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecAttrAccessible: CFStringRef;
    static kSecUseAuthenticationUIFail: CFStringRef;
}

/// Apple Keychain store-key adapter for macOS and iOS using generic password
/// items keyed by `LocalStoreId` under a namespace writer lock.
pub struct AppleKeychainKeyHost {
    writer: WriterLock,
}

impl AppleKeychainKeyHost {
    pub fn open(namespace_dir: impl AsRef<Path>) -> Result<Self, KeyHostError> {
        let dir = namespace_dir
            .as_ref()
            .canonicalize()
            .map_err(|_| KeyHostError::Unavailable)?;
        let writer = WriterLock::acquire(dir.join(".noosalt-apple-keyhost-v1.writer"))
            .map_err(map_writer_error)?;
        Ok(Self { writer })
    }

    fn account(store: LocalStoreId) -> String {
        format!("store:{}", hex::encode(store.as_bytes()))
    }

    pub fn delete(&mut self, store: LocalStoreId) -> Result<(), KeyHostError> {
        self.writer.check().map_err(map_writer_error)?;
        let account = Self::account(store);
        #[allow(
            unsafe_code,
            reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
        )]
        // SAFETY: Static kSec* CFStringRef symbols are read-only Security constants.
        let pairs: Vec<(CFString, CFType)> = unsafe {
            vec![
                (cf_key(kSecClass), cf_val(kSecClassGenericPassword)),
                (
                    cf_key(kSecAttrService),
                    CFString::new(KEYCHAIN_SERVICE).into_CFType(),
                ),
                (
                    cf_key(kSecAttrAccount),
                    CFString::new(&account).into_CFType(),
                ),
                (
                    cf_key(kSecAttrSynchronizable),
                    CFBoolean::false_value().into_CFType(),
                ),
            ]
        };
        let query = CFDictionary::from_CFType_pairs(&pairs);
        #[allow(
            unsafe_code,
            reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
        )]
        // SAFETY: `query` is a valid immutable CFDictionary matching only this local store item.
        let status = unsafe { SecItemDelete(query.as_concrete_TypeRef()) };
        if status == 0 || status == ERR_SEC_ITEM_NOT_FOUND {
            Ok(())
        } else {
            Err(map_keychain_error(status))
        }
    }
}

impl StoreKeyHost for AppleKeychainKeyHost {
    fn provision(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        self.writer.check().map_err(map_writer_error)?;
        let account = Self::account(store);
        if let Some(bytes) = read_item_opt(&account, interaction)? {
            let key = secret::decode(store, &bytes)?;
            return Ok(ProtectedStoreKey::system_software(store, key));
        }

        if interaction == KeyHostInteraction::NonInteractive {
            return Err(KeyHostError::InteractionRequired);
        }

        let key = LocalStoreKey::generate(entropy).map_err(|_| KeyHostError::EntropyUnavailable)?;
        let payload = secret::encode(store, &key);
        add_item(&account, &payload, interaction)?;

        let saved = read_item_opt(&account, interaction)?.ok_or(KeyHostError::OutcomeUnknown)?;
        let restored = secret::decode(store, &saved)?;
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
        self.writer.check().map_err(map_writer_error)?;
        let account = Self::account(store);
        let bytes = read_item_opt(&account, interaction)?.ok_or(KeyHostError::UnknownKey)?;
        let key = secret::decode(store, &bytes)?;
        Ok(ProtectedStoreKey::system_software(store, key))
    }
}

#[allow(
    unsafe_code,
    reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
)]
fn cf_key(constant: CFStringRef) -> CFString {
    // SAFETY: `constant` is a static immutable Security.framework CFStringRef.
    unsafe { CFString::wrap_under_get_rule(constant) }
}

#[allow(
    unsafe_code,
    reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
)]
fn cf_val(constant: CFStringRef) -> CFType {
    cf_key(constant).into_CFType()
}

fn read_item_opt(
    account: &str,
    interaction: KeyHostInteraction,
) -> Result<Option<Zeroizing<Vec<u8>>>, KeyHostError> {
    #[allow(
        unsafe_code,
        reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
    )]
    // SAFETY: Static kSec* CFStringRef symbols are read-only Security constants.
    let mut pairs: Vec<(CFString, CFType)> = unsafe {
        vec![
            (cf_key(kSecClass), cf_val(kSecClassGenericPassword)),
            (
                cf_key(kSecAttrService),
                CFString::new(KEYCHAIN_SERVICE).into_CFType(),
            ),
            (
                cf_key(kSecAttrAccount),
                CFString::new(account).into_CFType(),
            ),
            (
                cf_key(kSecAttrSynchronizable),
                CFBoolean::false_value().into_CFType(),
            ),
            (
                cf_key(kSecReturnData),
                CFBoolean::true_value().into_CFType(),
            ),
            (cf_key(kSecMatchLimit), cf_val(kSecMatchLimitAll)),
        ]
    };
    if interaction == KeyHostInteraction::NonInteractive {
        #[allow(
            unsafe_code,
            reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
        )]
        // SAFETY: `kSecUseAuthenticationUI` / `kSecUseAuthenticationUIFail` are static Security constants.
        unsafe {
            pairs.push((
                cf_key(kSecUseAuthenticationUI),
                cf_val(kSecUseAuthenticationUIFail),
            ));
        }
    }
    let query = CFDictionary::from_CFType_pairs(&pairs);
    let mut ret: CFTypeRef = std::ptr::null();
    #[allow(
        unsafe_code,
        reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
    )]
    // SAFETY: `query` is a valid immutable CFDictionary and `ret` receives an owned CF object if status == 0.
    let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut ret) };
    if status == ERR_SEC_ITEM_NOT_FOUND {
        return Ok(None);
    }
    if status != 0 {
        return Err(map_keychain_error(status));
    }
    if ret.is_null() {
        return Err(KeyHostError::InvalidKey);
    }

    #[allow(
        unsafe_code,
        reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
    )]
    // SAFETY: `ret` is non-null and follows CoreFoundation Create rule on success.
    unsafe {
        let type_id = CFGetTypeID(ret);
        if type_id == CFData::type_id() {
            let data = CFData::wrap_under_create_rule(ret as CFDataRef);
            return Ok(Some(Zeroizing::new(data.bytes().to_vec())));
        }
        if type_id == CFArray::<CFType>::type_id() {
            let arr = CFArray::<CFType>::wrap_under_create_rule(ret as *mut _);
            if arr.len() == 0 {
                return Ok(None);
            }
            if arr.len() > 1 {
                return Err(KeyHostError::Ambiguous);
            }
            let item = arr.get(0).ok_or(KeyHostError::InvalidKey)?;
            if CFGetTypeID(item.as_CFTypeRef()) != CFData::type_id() {
                return Err(KeyHostError::InvalidKey);
            }
            let data = CFData::wrap_under_get_rule(item.as_CFTypeRef() as CFDataRef);
            return Ok(Some(Zeroizing::new(data.bytes().to_vec())));
        }
        CFRelease(ret);
    }
    Err(KeyHostError::InvalidKey)
}

fn add_item(
    account: &str,
    payload: &[u8],
    interaction: KeyHostInteraction,
) -> Result<(), KeyHostError> {
    #[allow(
        unsafe_code,
        reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
    )]
    // SAFETY: Static kSec* CFStringRef symbols are read-only Security constants.
    let mut pairs: Vec<(CFString, CFType)> = unsafe {
        vec![
            (cf_key(kSecClass), cf_val(kSecClassGenericPassword)),
            (
                cf_key(kSecAttrService),
                CFString::new(KEYCHAIN_SERVICE).into_CFType(),
            ),
            (
                cf_key(kSecAttrAccount),
                CFString::new(account).into_CFType(),
            ),
            (
                cf_key(kSecAttrSynchronizable),
                CFBoolean::false_value().into_CFType(),
            ),
            (
                cf_key(kSecAttrAccessible),
                cf_val(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly),
            ),
            (
                cf_key(kSecValueData),
                CFData::from_buffer(payload).into_CFType(),
            ),
        ]
    };
    if interaction == KeyHostInteraction::NonInteractive {
        #[allow(
            unsafe_code,
            reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
        )]
        // SAFETY: `kSecUseAuthenticationUI` / `kSecUseAuthenticationUIFail` are static Security constants.
        unsafe {
            pairs.push((
                cf_key(kSecUseAuthenticationUI),
                cf_val(kSecUseAuthenticationUIFail),
            ));
        }
    }
    let attrs = CFDictionary::from_CFType_pairs(&pairs);
    #[allow(
        unsafe_code,
        reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
    )]
    // SAFETY: `attrs` is a valid immutable CFDictionary passed to SecItemAdd without overwriting duplicates.
    let status = unsafe { SecItemAdd(attrs.as_concrete_TypeRef(), std::ptr::null_mut()) };
    if status == 0 {
        Ok(())
    } else {
        Err(map_keychain_error(status))
    }
}

fn map_keychain_error(code: i32) -> KeyHostError {
    match code {
        ERR_SEC_ITEM_NOT_FOUND => KeyHostError::UnknownKey,
        ERR_SEC_INTERACTION_NOT_ALLOWED => KeyHostError::InteractionRequired,
        ERR_SEC_USER_CANCELED => KeyHostError::Cancelled,
        ERR_SEC_AUTH_FAILED => KeyHostError::Locked,
        ERR_SEC_DUPLICATE_ITEM => KeyHostError::Ambiguous,
        ERR_SEC_NOT_AVAILABLE | ERR_SEC_MISSING_ENTITLEMENT => KeyHostError::Unavailable,
        _ => KeyHostError::Unavailable,
    }
}

fn map_writer_error(error: RepositoryError) -> KeyHostError {
    match error {
        RepositoryError::Busy => KeyHostError::Busy,
        RepositoryError::Corrupt => KeyHostError::InvalidKey,
        RepositoryError::OutcomeUnknown => KeyHostError::OutcomeUnknown,
        _ => KeyHostError::Unavailable,
    }
}
