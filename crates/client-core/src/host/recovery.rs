use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::ffi::OsString;
#[cfg(not(target_arch = "wasm32"))]
use std::fs::OpenOptions;
#[cfg(not(target_arch = "wasm32"))]
use std::io::Write;
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use identity_root::{EncryptedRecoveryCard, RecoveryCard};
use peer_runtime::OsEntropy;
use peer_workflows::{
    EnrolleePairingPhase, KeyHostInteraction, OutboxExecution, RecoveryMaterialHost,
    RecoverySetupRequest,
};
use platform_keyhost::HandoverRecoveryMaterialHost;
use protocol_types::{DeviceId, OperationId, PairingCeremonyId, UserControlId};
use zeroize::Zeroizing;

use super::helpers::{
    collect_endpoint_addrs, map_approver_phase, map_enrollee_phase, parse_hex_32,
    parse_transport_addrs, rand_32,
};
use super::state::{flush_if_web_for_handle, get_node, mark_recorded_subject, run_on_runtime};
use crate::CLIENT_IDENTITY_PROFILE;
use crate::accounts::{ensure_no_duplicate_user, record_bound_identity};
use crate::bundle::{PairingBundleV1, RecoveryAssistBundleV1};
use crate::error::ClientError;
#[cfg(not(target_arch = "wasm32"))]
use crate::error::ClientErrorCode;
use crate::keyhost::save_subject_hint;
use crate::model::*;

#[cfg(not(target_arch = "wasm32"))]
fn resolve_for_containment(path: &Path) -> Result<PathBuf, ClientError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| ClientError::new(ClientErrorCode::StorageError, format!("cwd: {e}")))?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in abs.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    let mut probe = normalized.clone();
    let mut suffix: Vec<OsString> = Vec::new();
    let base = loop {
        match std::fs::canonicalize(&probe) {
            Ok(canonical) => break canonical,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Ok(meta) = probe.symlink_metadata()
                    && meta.file_type().is_symlink()
                {
                    return Err(ClientError::invalid_input(
                        "recovery card path cannot traverse a broken symlink",
                    ));
                }
                let Some(name) = probe.file_name().map(|s| s.to_os_string()) else {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageError,
                        "cannot resolve recovery card path root",
                    ));
                };
                suffix.push(name);
                if !probe.pop() {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageError,
                        "cannot resolve recovery card path ancestor",
                    ));
                }
            }
            Err(err) => {
                return Err(ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("inspect path {}: {err}", probe.display()),
                ));
            }
        }
    };
    let mut resolved = base;
    for part in suffix.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn ensure_path_outside_dir(target: &Path, dir: &Path) -> Result<(), ClientError> {
    if target.as_os_str().is_empty() {
        return Err(ClientError::invalid_input("recovery card path is empty"));
    }
    let resolved_target = resolve_for_containment(target)?;
    let resolved_dir = resolve_for_containment(dir)?;
    if resolved_target == resolved_dir || resolved_target.starts_with(&resolved_dir) {
        return Err(ClientError::invalid_input(
            "recovery card path must be outside the workspace data directory",
        ));
    }
    Ok(())
}

pub fn prepare_recovery_card() -> Result<PreparedRecoveryCard, ClientError> {
    let mut entropy =
        OsEntropy::open().map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
    let operation = OperationId::from_bytes(rand_32()?);
    let card = RecoveryCard::generate(operation, CLIENT_IDENTITY_PROFILE, &mut entropy)
        .map_err(|e| ClientError::internal(format!("generate recovery card: {e:?}")))?;
    let raw = card.expose_bytes();
    let card_bytes = raw.as_bytes().to_vec();
    drop(raw);
    Ok(PreparedRecoveryCard {
        user_hex: hex::encode(card.binding().user.as_bytes()),
        card_id_hex: hex::encode(card.id().as_bytes()),
        card_bytes,
    })
}

fn prepared_identities_map() -> &'static Mutex<HashMap<String, Zeroizing<Vec<u8>>>> {
    static PREPARED_IDENTITIES: OnceLock<Mutex<HashMap<String, Zeroizing<Vec<u8>>>>> =
        OnceLock::new();
    PREPARED_IDENTITIES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn generate_prepared_encrypted_recovery_card(
    password: Zeroizing<String>,
    hint: Option<String>,
) -> Result<(PreparedEncryptedRecoveryCard, Zeroizing<Vec<u8>>), ClientError> {
    let mut entropy =
        OsEntropy::open().map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
    let operation = OperationId::from_bytes(rand_32()?);
    let prep_rand = rand_32()?;
    let card = RecoveryCard::generate(operation, CLIENT_IDENTITY_PROFILE, &mut entropy)
        .map_err(|e| ClientError::identity("generate recovery card", &e))?;
    let encrypted = EncryptedRecoveryCard::seal(&card, &password, hint.as_deref(), &mut entropy)
        .map_err(|e| ClientError::identity("encrypt recovery card", &e))?;
    let preparation_id = hex::encode(&prep_rand[..16]);
    let raw = card.expose_bytes();
    let raw_bytes = Zeroizing::new(raw.as_bytes().to_vec());
    drop(raw);
    let prepared = PreparedEncryptedRecoveryCard {
        preparation_id,
        user_hex: hex::encode(card.binding().user.as_bytes()),
        card_id_hex: hex::encode(card.id().as_bytes()),
        card_type: encrypted.card_type().to_owned(),
        hint: encrypted.hint().map(str::to_owned),
        card_bytes: encrypted.to_bytes(),
        card_armor: encrypted.to_armor(),
    };
    Ok((prepared, raw_bytes))
}

pub async fn prepare_encrypted_recovery_card(
    password: String,
    hint: Option<String>,
) -> Result<PreparedEncryptedRecoveryCard, ClientError> {
    let password = Zeroizing::new(password);
    let hint = hint.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    });
    let (prepared, raw_bytes) = {
        #[cfg(not(target_arch = "wasm32"))]
        {
            run_on_runtime(async move {
                tokio::task::spawn_blocking(move || {
                    generate_prepared_encrypted_recovery_card(password, hint)
                })
                .await
                .map_err(|e| ClientError::internal(format!("prepare recovery task failed: {e}")))?
            })
            .await?
        }
        #[cfg(target_arch = "wasm32")]
        {
            generate_prepared_encrypted_recovery_card(password, hint)?
        }
    };
    let mut guard = prepared_identities_map()
        .lock()
        .map_err(|_| ClientError::internal("prepared recovery registry poisoned"))?;
    guard.insert(prepared.preparation_id.clone(), raw_bytes);
    Ok(prepared)
}

pub fn discard_prepared_recovery_card(preparation_id: String) {
    if let Ok(mut guard) = prepared_identities_map().lock() {
        guard.remove(preparation_id.trim());
    }
}

pub fn inspect_recovery_card(card_input: Vec<u8>) -> Result<RecoveryCardPreview, ClientError> {
    let card_input = Zeroizing::new(card_input);
    let encrypted = EncryptedRecoveryCard::from_bytes_or_armor(&card_input)
        .map_err(|e| ClientError::identity("decode encrypted recovery card", &e))?;
    if encrypted.profile() != CLIENT_IDENTITY_PROFILE {
        return Err(ClientError::invalid_input(
            "unexpected recovery card identity profile",
        ));
    }
    let preview = encrypted.preview();
    Ok(RecoveryCardPreview {
        card_type: preview.card_type,
        user_hex: hex::encode(preview.user.as_bytes()),
        hint: preview.hint,
    })
}

pub fn export_recovery_card_file(
    target_path: String,
    disallowed_data_dir: String,
    card_bytes: Vec<u8>,
) -> Result<(), ClientError> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (target_path, disallowed_data_dir, card_bytes);
        Err(ClientError::invalid_input(
            "direct filesystem export is unavailable on Web",
        ))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let encrypted = EncryptedRecoveryCard::from_bytes(&card_bytes)
            .map_err(|e| ClientError::identity("invalid encrypted recovery card", &e))?;
        if encrypted.profile() != CLIENT_IDENTITY_PROFILE {
            return Err(ClientError::invalid_input(
                "unexpected recovery card identity profile",
            ));
        }
        if target_path.trim().is_empty() {
            return Err(ClientError::invalid_input("recovery card path is empty"));
        }
        let target = Path::new(&target_path);
        ensure_path_outside_dir(target, Path::new(&disallowed_data_dir))?;
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("create recovery dir: {e}"),
                )
            })?;
        }
        match target.symlink_metadata() {
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(ClientError::invalid_input(
                    "recovery card target path must be a regular file",
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("stat recovery card target: {err}"),
                ));
            }
        }
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
                .open(target)
                .map_err(|e| {
                    ClientError::new(
                        ClientErrorCode::StorageError,
                        format!("open recovery card file: {e}"),
                    )
                })?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    ClientError::new(
                        ClientErrorCode::StorageError,
                        format!("set recovery card permissions: {e}"),
                    )
                })?;
            file
        };
        #[cfg(not(unix))]
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(target)
            .map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("open recovery card file: {e}"),
                )
            })?;
        file.write_all(&card_bytes).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("write recovery card file: {e}"),
            )
        })?;
        file.sync_all().map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("sync recovery card file: {e}"),
            )
        })?;
        #[cfg(unix)]
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = std::fs::File::open(parent)
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort parent directory fsync after recovery card rename; some filesystems disallow directory fsync"
            )]
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

pub(super) fn validate_confirmed_handover(
    bytes: Zeroizing<Vec<u8>>,
) -> Result<HandoverRecoveryMaterialHost, ClientError> {
    let rec_host = HandoverRecoveryMaterialHost::from_confirmed_bytes(bytes)
        .map_err(|e| ClientError::invalid_input(format!("invalid confirmed recovery card: {e}")))?;
    if rec_host.profile() != CLIENT_IDENTITY_PROFILE {
        return Err(ClientError::invalid_input(
            "unexpected recovery card identity profile",
        ));
    }
    Ok(rec_host)
}

async fn initialize_node_identity_with_handover(
    node_id: u64,
    mut rec_host: HandoverRecoveryMaterialHost,
) -> Result<NodeInit, ClientError> {
    let preview_user = rec_host.binding().user;
    let setup = RecoverySetupRequest {
        target: rec_host.target(),
        operation: rec_host.operation(),
        profile: rec_host.profile(),
    };
    run_on_runtime(async move {
        ensure_no_duplicate_user(node_id, preview_user).await?;
        let (dir, _, handle) = get_node(node_id)?;
        let (store, subject) = handle
            .initialize_user_identity(&mut rec_host, setup, KeyHostInteraction::UserInitiated)
            .map_err(|e| ClientError::from_runtime("initialize identity", &e))?;
        #[cfg(not(target_arch = "wasm32"))]
        let _ = save_subject_hint(Path::new(&dir), subject)?;
        #[cfg(target_arch = "wasm32")]
        let _ = save_subject_hint(&dir, subject)?;
        flush_if_web_for_handle(&dir, &handle).await?;
        record_bound_identity(node_id, subject).await?;
        mark_recorded_subject(node_id, subject)?;
        Ok(NodeInit {
            store_hex: hex::encode(store.as_bytes()),
            user_hex: hex::encode(subject.user.as_bytes()),
            device_hex: hex::encode(subject.device.as_bytes()),
            endpoint_hex: hex::encode(handle.endpoint_id().as_bytes()),
            recovery_out: None,
        })
    })
    .await
}

pub async fn initialize_node_identity(
    node_id: u64,
    confirmed_recovery_card: Vec<u8>,
) -> Result<NodeInit, ClientError> {
    let rec_host = validate_confirmed_handover(Zeroizing::new(confirmed_recovery_card))?;
    initialize_node_identity_with_handover(node_id, rec_host).await
}

pub async fn initialize_node_identity_from_prepared(
    node_id: u64,
    preparation_id: String,
) -> Result<NodeInit, ClientError> {
    let trimmed_id = preparation_id.trim().to_owned();
    let raw_bytes = {
        let guard = prepared_identities_map()
            .lock()
            .map_err(|_| ClientError::internal("prepared recovery registry poisoned"))?;
        guard
            .get(&trimmed_id)
            .cloned()
            .ok_or_else(|| ClientError::not_found("prepared recovery card not found"))?
    };
    let rec_host = validate_confirmed_handover(raw_bytes)?;
    let init = initialize_node_identity_with_handover(node_id, rec_host).await?;
    discard_prepared_recovery_card(trimmed_id);
    Ok(init)
}

pub async fn recover_node_identity(
    node_id: u64,
    card_input: Vec<u8>,
    password: String,
    assist_bundle_hex: String,
) -> Result<NodeInit, ClientError> {
    let bundle = RecoveryAssistBundleV1::from_hex(&assist_bundle_hex)
        .map_err(|e| ClientError::invalid_input(format!("decode recovery assist bundle: {e:?}")))?;
    let addrs = parse_transport_addrs(&bundle.addrs)?;
    let card_input = Zeroizing::new(card_input);
    let password = Zeroizing::new(password);
    let encrypted = EncryptedRecoveryCard::from_bytes_or_armor(&card_input)
        .map_err(|e| ClientError::identity("decode encrypted recovery card", &e))?;
    if encrypted.profile() != CLIENT_IDENTITY_PROFILE {
        return Err(ClientError::invalid_input(
            "unexpected recovery card identity profile",
        ));
    }
    let preview_user = encrypted.preview().user;
    run_on_runtime(async move {
        ensure_no_duplicate_user(node_id, preview_user).await?;
        #[cfg(not(target_arch = "wasm32"))]
        let recovery_card = tokio::task::spawn_blocking(move || {
            encrypted
                .open(&password)
                .map_err(|e| ClientError::identity("decrypt recovery card", &e))
        })
        .await
        .map_err(|e| ClientError::internal(format!("decrypt task join error: {e}")))??;
        #[cfg(target_arch = "wasm32")]
        let recovery_card = encrypted
            .open(&password)
            .map_err(|e| ClientError::identity("decrypt recovery card", &e))?;

        let (dir, _, handle) = get_node(node_id)?;
        let (store, subject) = handle
            .recover_identity_from_peer(&recovery_card, bundle.endpoint, addrs)
            .await
            .map_err(|e| ClientError::from_runtime("recover identity", &e))?;
        #[cfg(not(target_arch = "wasm32"))]
        let _ = save_subject_hint(Path::new(&dir), subject)?;
        #[cfg(target_arch = "wasm32")]
        let _ = save_subject_hint(&dir, subject)?;
        flush_if_web_for_handle(&dir, &handle).await?;
        record_bound_identity(node_id, subject).await?;
        mark_recorded_subject(node_id, subject)?;
        Ok(NodeInit {
            store_hex: hex::encode(store.as_bytes()),
            user_hex: hex::encode(subject.user.as_bytes()),
            device_hex: hex::encode(subject.device.as_bytes()),
            endpoint_hex: hex::encode(handle.endpoint_id().as_bytes()),
            recovery_out: None,
        })
    })
    .await
}

fn map_outbox_user_control(outcome: OutboxExecution<UserControlId>) -> ManagementActionResult {
    match outcome {
        OutboxExecution::Executed(control_id) => ManagementActionResult {
            executed: true,
            control_hex: Some(hex::encode(control_id.object_id().as_bytes())),
            operation_hex: None,
        },
        OutboxExecution::Queued(status) => ManagementActionResult {
            executed: false,
            control_hex: None,
            operation_hex: Some(hex::encode(status.id.as_bytes())),
        },
    }
}

pub async fn create_recovery_assist_bundle(node_id: u64) -> Result<String, ClientError> {
    run_on_runtime(async move {
        let (_, relay_enabled, handle) = get_node(node_id)?;
        let status = handle
            .status_committed()
            .await
            .map_err(|e| ClientError::from_runtime("node status", &e))?;
        if status.subject.is_none() {
            return Err(ClientError::invalid_input(
                "identity is not initialized on this device",
            ));
        }
        let addrs = collect_endpoint_addrs(&handle, relay_enabled).await;
        let bundle = RecoveryAssistBundleV1 {
            endpoint: handle.endpoint_id(),
            addrs,
        };
        Ok(bundle.to_hex())
    })
    .await
}

pub async fn list_devices(node_id: u64) -> Result<Vec<DeviceInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let devices = handle
            .list_user_devices_committed()
            .await
            .map_err(|e| ClientError::from_runtime("list devices", &e))?;
        Ok(devices
            .into_iter()
            .map(|d| DeviceInfo {
                device_hex: hex::encode(d.device.as_bytes()),
                endpoint_hex: hex::encode(d.endpoint.as_bytes()),
                is_local: d.is_local,
                is_management_host: d.is_management_host,
                is_retired: d.is_retired,
            })
            .collect())
    })
    .await
}

pub async fn request_management_handover(
    node_id: u64,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let operation = OperationId::from_bytes(rand_32()?);
        let outcome = handle
            .request_management_handover(operation)
            .map_err(|e| ClientError::from_runtime("request management handover", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_outbox_user_control(outcome))
    })
    .await
}

pub async fn retire_device(
    node_id: u64,
    device_hex: String,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let device = DeviceId::from_bytes(parse_hex_32(&device_hex, "device")?);
        let operation = OperationId::from_bytes(rand_32()?);
        let outcome = handle
            .retire_device(operation, device)
            .map_err(|e| ClientError::from_runtime("retire device", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_outbox_user_control(outcome))
    })
    .await
}

pub async fn create_pairing_offer(node_id: u64) -> Result<PairingOfferInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, relay_enabled, handle) = get_node(node_id)?;
        let offer = handle
            .create_pairing_offer()
            .map_err(|e| ClientError::from_runtime("create pairing offer", &e))?;
        let ceremony_hex = hex::encode(offer.ceremony.as_bytes());
        let addrs = collect_endpoint_addrs(&handle, relay_enabled).await;
        let bundle = PairingBundleV1 { offer, addrs };
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(PairingOfferInfo {
            ceremony_hex,
            bundle_hex: bundle.to_hex(),
        })
    })
    .await
}

pub async fn enrollee_pairing_status(
    node_id: u64,
) -> Result<Option<EnrolleePairingInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let status = handle
            .enrollee_pairing_status_committed()
            .await
            .map_err(|e| ClientError::from_runtime("enrollee pairing status", &e))?;
        Ok(status.map(|s| EnrolleePairingInfo {
            ceremony_hex: hex::encode(s.ceremony.as_bytes()),
            phase: map_enrollee_phase(s.phase),
            user_hex: hex::encode(s.local_subject.user.as_bytes()),
            device_hex: hex::encode(s.local_subject.device.as_bytes()),
        }))
    })
    .await
}

pub async fn reset_enrollee_pairing(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        handle
            .reset_enrollee_pairing()
            .await
            .map_err(|e| ClientError::from_runtime("reset enrollee pairing", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn join_pairing(
    node_id: u64,
    bundle_hex: String,
) -> Result<EnrolleePairingInfo, ClientError> {
    run_on_runtime(async move {
        let bundle = PairingBundleV1::from_hex(&bundle_hex)
            .map_err(|e| ClientError::invalid_input(format!("decode pairing bundle: {e:?}")))?;
        ensure_no_duplicate_user(node_id, bundle.offer.user).await?;
        let (dir, _, handle) = get_node(node_id)?;
        let addrs = parse_transport_addrs(&bundle.addrs)?;
        let status = handle
            .join_pairing_transport(bundle.offer, addrs)
            .await
            .map_err(|e| ClientError::from_runtime("join pairing", &e))?;
        if status.phase == EnrolleePairingPhase::Enrolled {
            #[cfg(not(target_arch = "wasm32"))]
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "subject hint is an optional UI cache; authoritative state is in the store"
                )]
                let _ = save_subject_hint(Path::new(&dir), status.local_subject);
            }
            #[cfg(target_arch = "wasm32")]
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "subject hint is an optional UI cache; authoritative state is in the store"
                )]
                let _ = save_subject_hint(&dir, status.local_subject);
            }
        }
        flush_if_web_for_handle(&dir, &handle).await?;
        if status.phase == EnrolleePairingPhase::Enrolled {
            record_bound_identity(node_id, status.local_subject).await?;
            mark_recorded_subject(node_id, status.local_subject)?;
        }
        Ok(EnrolleePairingInfo {
            ceremony_hex: hex::encode(status.ceremony.as_bytes()),
            phase: map_enrollee_phase(status.phase),
            user_hex: hex::encode(status.local_subject.user.as_bytes()),
            device_hex: hex::encode(status.local_subject.device.as_bytes()),
        })
    })
    .await
}

pub async fn list_pairings(node_id: u64) -> Result<Vec<ApproverPairingInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let list = handle
            .list_approver_pairings_committed()
            .await
            .map_err(|e| ClientError::from_runtime("list pairings", &e))?;
        Ok(list
            .into_iter()
            .map(|p| ApproverPairingInfo {
                ceremony_hex: hex::encode(p.ceremony.as_bytes()),
                phase: map_approver_phase(p.phase),
                verified: p.verified,
                candidate_user_hex: p.candidate.map(|s| hex::encode(s.user.as_bytes())),
                candidate_device_hex: p.candidate.map(|s| hex::encode(s.device.as_bytes())),
            })
            .collect())
    })
    .await
}

pub async fn approve_pairing(
    node_id: u64,
    ceremony_hex: String,
) -> Result<ApproverPairingInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let ceremony = PairingCeremonyId::from_bytes(parse_hex_32(&ceremony_hex, "ceremony")?);
        let p = handle
            .approve_pairing(ceremony)
            .map_err(|e| ClientError::from_runtime("approve pairing", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(ApproverPairingInfo {
            ceremony_hex: hex::encode(p.ceremony.as_bytes()),
            phase: map_approver_phase(p.phase),
            verified: p.verified,
            candidate_user_hex: p.candidate.map(|s| hex::encode(s.user.as_bytes())),
            candidate_device_hex: p.candidate.map(|s| hex::encode(s.device.as_bytes())),
        })
    })
    .await
}

pub async fn reject_pairing(
    node_id: u64,
    ceremony_hex: String,
) -> Result<ApproverPairingInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let ceremony = PairingCeremonyId::from_bytes(parse_hex_32(&ceremony_hex, "ceremony")?);
        let p = handle
            .reject_pairing(ceremony)
            .map_err(|e| ClientError::from_runtime("reject pairing", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(ApproverPairingInfo {
            ceremony_hex: hex::encode(p.ceremony.as_bytes()),
            phase: map_approver_phase(p.phase),
            verified: p.verified,
            candidate_user_hex: p.candidate.map(|s| hex::encode(s.user.as_bytes())),
            candidate_device_hex: p.candidate.map(|s| hex::encode(s.device.as_bytes())),
        })
    })
    .await
}

pub async fn dismiss_pairing(node_id: u64, ceremony_hex: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let ceremony = PairingCeremonyId::from_bytes(parse_hex_32(&ceremony_hex, "ceremony")?);
        handle
            .dismiss_pairing(ceremony)
            .map_err(|e| ClientError::from_runtime("dismiss pairing", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}
