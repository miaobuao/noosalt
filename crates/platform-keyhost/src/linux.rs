use std::collections::HashMap;

use protocol_crypto::{
    EntropySource, KeyHostError, KeyHostInteraction, LocalStoreKey, ProtectedStoreKey, StoreKeyHost,
};
use protocol_types::LocalStoreId;
use secret_service::blocking::{Collection, Item, SecretService};
use secret_service::{EncryptionType, Error};
use zbus::blocking::Connection;
use zbus::fdo::{RequestNameFlags, RequestNameReply};
use zeroize::Zeroizing;

use crate::secret;

const CONTENT_TYPE: &str = "application/vnd.noosalt.store-key-v1";

/// Linux Secret Service with encrypted D-Bus sessions, no file/memory fallback,
/// and only the configured non-session default collection. This is OS-managed
/// software protection, not hardware isolation or a power-loss durability API.
/// Do not run blocking platform IO on ResourceHost's actor/UI thread.
#[derive(Default)]
pub struct SecretServiceKeyHost;

impl SecretServiceKeyHost {
    pub fn new() -> Self {
        Self
    }
}

impl StoreKeyHost for SecretServiceKeyHost {
    fn provision(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        with_service(store, |service| {
            let collection = persistent_default(service)?;
            if let Some(item) = find_accessible(service, &collection, store, interaction)? {
                let key = read_unique(service, &collection, &item, store, interaction)?;
                return Ok(ProtectedStoreKey::system_software(store, key));
            }
            // CreateItem can itself return a prompt even in an unlocked
            // collection. The library executes it, so only explicit bootstrap
            // may reach that call; background reuse never does.
            if interaction == KeyHostInteraction::NonInteractive {
                return Err(KeyHostError::InteractionRequired);
            }
            let key =
                LocalStoreKey::generate(entropy).map_err(|_| KeyHostError::EntropyUnavailable)?;
            let payload = secret::encode(store, &key);
            let id = hex::encode(store.as_bytes());
            collection
                .create_item(
                    "Noosalt installation key",
                    attributes(&id),
                    &payload,
                    false,
                    CONTENT_TYPE,
                )
                .map_err(|_| KeyHostError::OutcomeUnknown)?;
            let restored = (|| {
                let item = find_unique(service, store)?.ok_or(KeyHostError::OutcomeUnknown)?;
                read_unique(
                    service,
                    &collection,
                    &item,
                    store,
                    KeyHostInteraction::NonInteractive,
                )
            })()
            .map_err(|error| match error {
                KeyHostError::Ambiguous
                | KeyHostError::InvalidKey
                | KeyHostError::UnsupportedProtection => error,
                _ => KeyHostError::OutcomeUnknown,
            })?;
            if !secret::same(&key, &restored) {
                return Err(KeyHostError::InvalidKey);
            }
            Ok(ProtectedStoreKey::system_software(store, restored))
        })
    }

    fn unseal(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        with_service(store, |service| {
            let collection = persistent_default(service)?;
            let item = find_accessible(service, &collection, store, interaction)?
                .ok_or(KeyHostError::UnknownKey)?;
            let key = read_unique(service, &collection, &item, store, interaction)?;
            Ok(ProtectedStoreKey::system_software(store, key))
        })
    }
}

impl SecretServiceKeyHost {
    pub fn delete(&mut self, store: LocalStoreId) -> Result<(), KeyHostError> {
        with_service(store, |service| {
            let collection = persistent_default(service)?;
            let Some(item) = find_accessible(
                service,
                &collection,
                store,
                KeyHostInteraction::UserInitiated,
            )?
            else {
                return Ok(());
            };
            unlock_collection(&collection, KeyHostInteraction::UserInitiated)?;
            let id = hex::encode(store.as_bytes());
            if !collection
                .search_items(search_attributes(&id))
                .map_err(read_error)?
                .iter()
                .any(|candidate| candidate.item_path == item.item_path)
            {
                return Err(KeyHostError::UnsupportedProtection);
            }
            let actual = item.get_attributes().map_err(read_error)?;
            if attributes(&id)
                .iter()
                .any(|(key, value)| actual.get(*key).map(String::as_str) != Some(*value))
            {
                return Err(KeyHostError::InvalidKey);
            }
            item.delete().map_err(read_error)
        })
    }
}

fn attributes(id: &str) -> HashMap<&str, &str> {
    let mut attributes = search_attributes(id);
    attributes.insert("schema", "1");
    attributes
}

fn search_attributes(id: &str) -> HashMap<&str, &str> {
    // Encoding metadata cannot make an existing installation look absent.
    HashMap::from([
        ("application", "noosalt"),
        ("purpose", "installation-store-key"),
        ("installation", id),
    ])
}

// Secret Service has no create-if-absent operation. A no-queue, non-replaceable
// D-Bus name serializes cooperating hosts on the same Secret Service bus.
// This does not replace the installation's independent repository writer.
// All other clients remain untrusted concurrent writers: duplicate entries
// fail closed and are never overwritten or automatically deleted.
struct Lease {
    connection: Connection,
    name: String,
}
impl Lease {
    fn acquire(store: LocalStoreId) -> Result<Self, KeyHostError> {
        let connection = Connection::session().map_err(|_| KeyHostError::Unavailable)?;
        let name = format!("org.noosalt.KeyHost.i{}", hex::encode(store.as_bytes()));
        match connection
            .request_name_with_flags(name.as_str(), RequestNameFlags::DoNotQueue.into())
            .map_err(|error| match error {
                zbus::Error::NameTaken => KeyHostError::Busy,
                _ => KeyHostError::Unavailable,
            })? {
            RequestNameReply::PrimaryOwner => Ok(Self { connection, name }),
            _ => Err(KeyHostError::Busy),
        }
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate errors while releasing D-Bus lease name"
        )]
        let _ = self.connection.release_name(self.name.as_str());
    }
}

fn with_service<T>(
    store: LocalStoreId,
    work: impl FnOnce(&SecretService<'_>) -> Result<T, KeyHostError>,
) -> Result<T, KeyHostError> {
    let lease = Lease::acquire(store)?;
    let service =
        SecretService::connect_with_existing(EncryptionType::Dh, lease.connection.clone())
            .map_err(|_| KeyHostError::Unavailable)?;
    work(&service)
}

fn persistent_default<'a>(service: &'a SecretService<'a>) -> Result<Collection<'a>, KeyHostError> {
    let collection = service.get_default_collection().map_err(read_error)?;
    match service.get_collection_by_alias("session") {
        Ok(session) if session.collection_path == collection.collection_path => {
            Err(KeyHostError::UnsupportedProtection)
        }
        Ok(_) | Err(Error::NoResult) => Ok(collection),
        Err(error) => Err(read_error(error)),
    }
}

fn find_unique<'a>(
    service: &'a SecretService<'a>,
    store: LocalStoreId,
) -> Result<Option<Item<'a>>, KeyHostError> {
    let id = hex::encode(store.as_bytes());
    let found = service
        .search_items(search_attributes(&id))
        .map_err(read_error)?;
    let mut all = found.unlocked.into_iter().chain(found.locked);
    let first = all.next();
    if all.next().is_some() {
        return Err(KeyHostError::Ambiguous);
    }
    Ok(first)
}

fn unlock_collection(
    collection: &Collection<'_>,
    interaction: KeyHostInteraction,
) -> Result<(), KeyHostError> {
    if collection.is_locked().map_err(read_error)? {
        if interaction == KeyHostInteraction::NonInteractive {
            return Err(KeyHostError::Locked);
        }
        collection.unlock().map_err(read_error)?;
    }
    collection.ensure_unlocked().map_err(read_error)
}

fn find_accessible<'a>(
    service: &'a SecretService<'a>,
    collection: &Collection<'_>,
    store: LocalStoreId,
    interaction: KeyHostInteraction,
) -> Result<Option<Item<'a>>, KeyHostError> {
    if let Some(item) = find_unique(service, store)? {
        return Ok(Some(item));
    }
    // A provider may hide locked metadata. Neither absence nor permission to
    // allocate a new key follows from a search before the approved unlock.
    unlock_collection(collection, interaction)?;
    find_unique(service, store)
}

fn read_key(
    collection: &Collection<'_>,
    item: &Item<'_>,
    store: LocalStoreId,
    interaction: KeyHostInteraction,
) -> Result<LocalStoreKey, KeyHostError> {
    unlock_collection(collection, interaction)?;
    let id = hex::encode(store.as_bytes());
    if !collection
        .search_items(search_attributes(&id))
        .map_err(read_error)?
        .iter()
        .any(|candidate| candidate.item_path == item.item_path)
    {
        return Err(KeyHostError::UnsupportedProtection);
    }
    // A search response is not itself authenticated metadata.
    let actual = item.get_attributes().map_err(read_error)?;
    if attributes(&id)
        .iter()
        .any(|(key, value)| actual.get(*key).map(String::as_str) != Some(*value))
    {
        return Err(KeyHostError::InvalidKey);
    }
    if item.is_locked().map_err(read_error)? {
        if interaction == KeyHostInteraction::NonInteractive {
            return Err(KeyHostError::Locked);
        }
        item.unlock().map_err(read_error)?;
    }
    // Providers may normalize MIME metadata (including binary values to
    // text/plain). Purpose, schema and installation are bound by the payload.
    let bytes = Zeroizing::new(item.get_secret().map_err(read_error)?);
    secret::decode(store, &bytes)
}

fn read_unique(
    service: &SecretService<'_>,
    collection: &Collection<'_>,
    item: &Item<'_>,
    store: LocalStoreId,
    interaction: KeyHostInteraction,
) -> Result<LocalStoreKey, KeyHostError> {
    let key = read_key(collection, item, store, interaction)?;
    let current = find_unique(service, store)?.ok_or(KeyHostError::OutcomeUnknown)?;
    if current.item_path != item.item_path {
        return Err(KeyHostError::OutcomeUnknown);
    }
    Ok(key)
}

fn read_error(error: Error) -> KeyHostError {
    match error {
        Error::Locked => KeyHostError::Locked,
        Error::Prompt => KeyHostError::Cancelled,
        Error::PromptDisconnected => KeyHostError::OutcomeUnknown,
        Error::Crypto(_) | Error::Zvariant(_) => KeyHostError::InvalidKey,
        _ => KeyHostError::Unavailable,
    }
}

#[cfg(test)]
mod tests;
