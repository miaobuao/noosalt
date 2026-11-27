//! Linux Secret Service (D-Bus encrypted session) implementation of [`KeyPort`].
//!
//! Security guarantees:
//! - Rejects volatile `"session"` collection even if aliased as default.
//! - Unlocks locked collection and individually locked items before reading or deleting.
//! - Fails closed on duplicate installation items.

use std::collections::HashMap;
use std::sync::Mutex;

use node_substrate::hal::{HalError, HalFuture, KeyHostSecurityTier, KeyPort};
use secret_service::EncryptionType;
use secret_service::blocking::{Collection, SecretService};
use zeroize::Zeroizing;

use crate::{InstallationId, generate_master_key};

const CONTENT_TYPE: &str = "application/vnd.spacekernel.master-key-v1";

/// Linux OS Keychain adapter backed by Freedesktop Secret Service.
pub struct LinuxSecretServiceKeyPort {
    installation_id: InstallationId,
    gate: Mutex<()>,
}

impl LinuxSecretServiceKeyPort {
    pub fn new(installation_id: InstallationId) -> Self {
        Self {
            installation_id,
            gate: Mutex::new(()),
        }
    }

    fn attrs(&self) -> HashMap<&str, &str> {
        HashMap::from([
            ("application", "spacekernel"),
            ("purpose", "installation-master-key"),
            ("installation", self.installation_id.as_str()),
            ("schema", "1"),
        ])
    }
}

fn open_persistent_default_collection<'a>(
    service: &'a SecretService<'a>,
) -> Result<Collection<'a>, HalError> {
    let collection = service
        .get_default_collection()
        .map_err(|e| HalError::Key(format!("secret-service default collection: {e}")))?;
    // Reject the volatile in-memory "session" collection even if aliased or renamed as default!
    let is_session_alias = service
        .get_collection_by_alias("session")
        .ok()
        .is_some_and(|session_col| session_col.collection_path == collection.collection_path);
    if is_session_alias
        || collection.collection_path.as_str().ends_with("/session")
        || collection
            .get_label()
            .map(|l| l.eq_ignore_ascii_case("session"))
            .unwrap_or(false)
    {
        return Err(HalError::Key(
            "refusing volatile Secret Service 'session' collection".into(),
        ));
    }
    if collection
        .is_locked()
        .map_err(|e| HalError::Key(format!("secret-service lock check: {e}")))?
    {
        collection
            .unlock()
            .map_err(|e| HalError::Key(format!("secret-service unlock: {e}")))?;
    }
    Ok(collection)
}

impl KeyPort for LinuxSecretServiceKeyPort {
    fn security_tier(&self) -> KeyHostSecurityTier {
        KeyHostSecurityTier::OsKeychain
    }

    fn load_or_create_master_key(&self) -> HalFuture<'_, Result<Zeroizing<[u8; 32]>, HalError>> {
        Box::pin(async move {
            let _guard = self
                .gate
                .lock()
                .map_err(|_| HalError::Key("linux keyhost lock poisoned".into()))?;
            let service = SecretService::connect(EncryptionType::Dh)
                .map_err(|e| HalError::Key(format!("secret-service connect: {e}")))?;
            let collection = open_persistent_default_collection(&service)?;
            let attrs = self.attrs();
            let items = collection
                .search_items(attrs.clone())
                .map_err(|e| HalError::Key(format!("secret-service search: {e}")))?;
            if items.len() > 1 {
                return Err(HalError::Key(
                    "ambiguous duplicate installation keys in secret-service".into(),
                ));
            }
            if let Some(item) = items.into_iter().next() {
                if item
                    .is_locked()
                    .map_err(|e| HalError::Key(format!("secret-service item lock check: {e}")))?
                {
                    item.unlock()
                        .map_err(|e| HalError::Key(format!("secret-service item unlock: {e}")))?;
                }
                let raw = Zeroizing::new(
                    item.get_secret()
                        .map_err(|e| HalError::Key(format!("secret-service read: {e}")))?,
                );
                let arr: [u8; 32] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| HalError::Key("corrupt 32B secret in secret-service".into()))?;
                return Ok(Zeroizing::new(arr));
            }
            let key = generate_master_key()?;
            let _ = collection
                .create_item(
                    "Space Kernel installation master key",
                    attrs,
                    &*key,
                    false,
                    CONTENT_TYPE,
                )
                .map_err(|e| HalError::Key(format!("secret-service create: {e}")))?;
            Ok(key)
        })
    }

    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let _guard = self
                .gate
                .lock()
                .map_err(|_| HalError::Key("linux keyhost lock poisoned".into()))?;
            let service = SecretService::connect(EncryptionType::Dh)
                .map_err(|e| HalError::Key(format!("secret-service connect: {e}")))?;
            let collection = open_persistent_default_collection(&service)?;
            let items = collection
                .search_items(self.attrs())
                .map_err(|e| HalError::Key(format!("secret-service search: {e}")))?;
            for item in items {
                if item
                    .is_locked()
                    .map_err(|e| HalError::Key(format!("secret-service item lock check: {e}")))?
                {
                    item.unlock()
                        .map_err(|e| HalError::Key(format!("secret-service item unlock: {e}")))?;
                }
                item.delete()
                    .map_err(|e| HalError::Key(format!("secret-service delete: {e}")))?;
            }
            Ok(())
        })
    }
}
