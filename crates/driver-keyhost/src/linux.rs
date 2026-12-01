//! Linux Secret Service (D-Bus encrypted session) implementation of [`KeyPort`].
//!
//! Security guarantees:
//! - Rejects volatile `"session"` collection even if aliased as default.
//! - Unlocks locked collection and individually locked items before reading or deleting.
//! - Fails closed on duplicate installation items.

use std::collections::HashMap;

use node_substrate::hal::{HalError, HalFuture, KeyHostSecurityTier, KeyPort};
use secret_service::{Collection, EncryptionType, SecretService};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::{InstallationId, generate_master_key};

const CONTENT_TYPE: &str = "application/vnd.spacekernel.master-key-v1";

/// Linux OS Keychain adapter backed by async Freedesktop Secret Service (non-blocking D-Bus).
pub struct LinuxSecretServiceKeyPort {
    installation_id: InstallationId,
    gate: AsyncMutex<()>,
}

impl LinuxSecretServiceKeyPort {
    pub fn new(installation_id: InstallationId) -> Self {
        Self {
            installation_id,
            gate: AsyncMutex::new(()),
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

async fn open_persistent_default_collection<'a>(
    service: &'a SecretService<'a>,
) -> Result<Collection<'a>, HalError> {
    let collection = service
        .get_default_collection()
        .await
        .map_err(|e| HalError::Key(format!("secret-service default collection: {e}")))?;
    // Reject the volatile in-memory "session" collection even if aliased or renamed as default!
    let is_session_alias = service
        .get_collection_by_alias("session")
        .await
        .ok()
        .is_some_and(|session_col| session_col.collection_path == collection.collection_path);
    let label_is_session = collection
        .get_label()
        .await
        .map(|l| l.eq_ignore_ascii_case("session"))
        .unwrap_or(false);
    if is_session_alias
        || collection.collection_path.as_str().ends_with("/session")
        || label_is_session
    {
        return Err(HalError::Key(
            "refusing volatile Secret Service 'session' collection".into(),
        ));
    }
    if collection
        .is_locked()
        .await
        .map_err(|e| HalError::Key(format!("secret-service lock check: {e}")))?
    {
        collection
            .unlock()
            .await
            .map_err(|e| HalError::Key(format!("secret-service unlock: {e}")))?;
    }
    Ok(collection)
}

async fn read_unique_secret(
    collection: &Collection<'_>,
    attrs: HashMap<&str, &str>,
) -> Result<Option<Zeroizing<[u8; 32]>>, HalError> {
    let items = collection
        .search_items(attrs)
        .await
        .map_err(|e| HalError::Key(format!("secret-service search: {e}")))?;
    if items.len() > 1 {
        return Err(HalError::Key(
            "ambiguous duplicate installation keys in secret-service".into(),
        ));
    }
    let Some(item) = items.into_iter().next() else {
        return Ok(None);
    };
    if item
        .is_locked()
        .await
        .map_err(|e| HalError::Key(format!("secret-service item lock check: {e}")))?
    {
        item.unlock()
            .await
            .map_err(|e| HalError::Key(format!("secret-service item unlock: {e}")))?;
    }
    let raw = Zeroizing::new(
        item.get_secret()
            .await
            .map_err(|e| HalError::Key(format!("secret-service read: {e}")))?,
    );
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| HalError::Key("corrupt 32B secret in secret-service".into()))?;
    Ok(Some(Zeroizing::new(arr)))
}

impl KeyPort for LinuxSecretServiceKeyPort {
    fn security_tier(&self) -> KeyHostSecurityTier {
        KeyHostSecurityTier::OsKeychain
    }

    fn load_or_create_master_key(&self) -> HalFuture<'_, Result<Zeroizing<[u8; 32]>, HalError>> {
        Box::pin(async move {
            let _guard = self.gate.lock().await;
            let service = SecretService::connect(EncryptionType::Dh)
                .await
                .map_err(|e| HalError::Key(format!("secret-service connect: {e}")))?;
            let collection = open_persistent_default_collection(&service).await?;
            let attrs = self.attrs();
            if let Some(existing) = read_unique_secret(&collection, attrs.clone()).await? {
                return Ok(existing);
            }
            let key = generate_master_key()?;
            match collection
                .create_item(
                    "Space Kernel installation master key",
                    attrs.clone(),
                    &*key,
                    false,
                    CONTENT_TYPE,
                )
                .await
            {
                Ok(_) => Ok(key),
                Err(create_err) => {
                    // Concurrent process may have created the unique item between search and create.
                    if let Some(winner) = read_unique_secret(&collection, attrs).await? {
                        return Ok(winner);
                    }
                    Err(HalError::Key(format!(
                        "secret-service create: {create_err}"
                    )))
                }
            }
        })
    }

    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let _guard = self.gate.lock().await;
            let service = SecretService::connect(EncryptionType::Dh)
                .await
                .map_err(|e| HalError::Key(format!("secret-service connect: {e}")))?;
            let collection = open_persistent_default_collection(&service).await?;
            let items = collection
                .search_items(self.attrs())
                .await
                .map_err(|e| HalError::Key(format!("secret-service search: {e}")))?;
            for item in items {
                if item
                    .is_locked()
                    .await
                    .map_err(|e| HalError::Key(format!("secret-service item lock check: {e}")))?
                {
                    item.unlock()
                        .await
                        .map_err(|e| HalError::Key(format!("secret-service item unlock: {e}")))?;
                }
                item.delete()
                    .await
                    .map_err(|e| HalError::Key(format!("secret-service delete: {e}")))?;
            }
            Ok(())
        })
    }
}
