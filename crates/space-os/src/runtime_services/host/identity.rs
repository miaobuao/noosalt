#[cfg(not(target_arch = "wasm32"))]
use std::ffi::OsString;
#[cfg(not(target_arch = "wasm32"))]
use std::fs::OpenOptions;
#[cfg(not(target_arch = "wasm32"))]
use std::io::Write;
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use peer_fabric::{
    CLIENT_IDENTITY_PROFILE, DeviceId, DeviceRef, EncryptedRecoveryCard, EnrolleePairingPhase,
    OperationId, PairingBundleV1, PairingCeremonyId, RecoveryAssistBundleV1, RecoveryCard,
    RecoveryPhrase, SpaceId, WireValue,
};
use zeroize::Zeroizing;

use super::blind::hydrate_dedicated_blind_nodes_on_ready;
use super::mappers::{map_approver_pairing, map_device_status, map_enrollee_phase};
use super::push::hydrate_push_preferences_on_ready;
#[cfg(not(target_arch = "wasm32"))]
use super::tokio_rt;
use super::{
    ENROLLEE_PAIRING_FAST_ATTEMPTS, ENROLLEE_PAIRING_FAST_POLL_MS,
    ENROLLEE_PAIRING_MAX_POLL_ATTEMPTS, ENROLLEE_PAIRING_SLOW_POLL_MS, get_node,
    get_node_push_runtime, has_recorded_subject, mark_recorded_subject, nodes_map,
    notify_node_sys_topic, parse_id_hex, rand_32, run_on_runtime,
};
use crate::runtime_services::accounts::{
    ensure_no_duplicate_user, now_epoch_ms, record_bound_identity,
};
use crate::runtime_services::error::ClientError;
#[cfg(not(target_arch = "wasm32"))]
use crate::runtime_services::error::ClientErrorCode;
use crate::runtime_services::model::*;
use crate::runtime_services::sys_views::SysWatchTopic;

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
    let mut probe = normalized;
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
fn ensure_path_outside_dir(target: &Path, dir: &Path) -> Result<(), ClientError> {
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

fn build_exported_recovery_card(
    root_entropy: Zeroizing<[u8; 32]>,
    password: Option<Zeroizing<String>>,
    hint: Option<String>,
    display_name: Option<String>,
    exported_at_ms: u64,
) -> Result<ExportedRecoveryCard, ClientError> {
    let operation = OperationId::from_bytes(rand_32()?);
    let card = RecoveryCard::generate_with_display_name(
        operation,
        CLIENT_IDENTITY_PROFILE,
        *root_entropy,
        display_name.as_deref(),
    )
    .map_err(|e| ClientError::from_recovery("generate recovery card", &e))?;
    let sealed = match password {
        Some(pw) => {
            let mut salt = [0u8; 16];
            let mut nonce = [0u8; 24];
            getrandom::fill(&mut salt)
                .map_err(|_| ClientError::internal("OS entropy unavailable"))?;
            getrandom::fill(&mut nonce)
                .map_err(|_| ClientError::internal("OS entropy unavailable"))?;
            EncryptedRecoveryCard::seal(&card, &pw, hint.as_deref(), salt, nonce)
                .map_err(|e| ClientError::from_recovery("encrypt recovery card", &e))?
        }
        None => EncryptedRecoveryCard::seal_unencrypted(&card, hint.as_deref())
            .map_err(|e| ClientError::from_recovery("encode recovery card", &e))?,
    };
    Ok(ExportedRecoveryCard {
        user_hex: hex::encode(card.binding().user.as_bytes()),
        card_id_hex: hex::encode(card.id().as_bytes()),
        card_type: sealed.card_type().to_owned(),
        is_encrypted: sealed.is_encrypted(),
        hint: sealed.hint().map(str::to_owned),
        card_bytes: sealed.to_bytes(),
        card_armor: sealed.to_armor(),
        exported_at_ms,
    })
}

pub async fn export_recovery_card(
    node_id: u64,
    password: Option<String>,
    hint: Option<String>,
    label: Option<String>,
) -> Result<ExportedRecoveryCard, ClientError> {
    let password = password.and_then(|s| (!s.is_empty()).then(|| Zeroizing::new(s)));
    let hint = hint.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    });
    let card_label = label.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    });
    if let Some(ref text) = card_label
        && text.chars().count() > 128
    {
        return Err(ClientError::invalid_input(
            "recovery card label must be at most 128 characters",
        ));
    }
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let root_entropy = fabric
            .unseal_root_entropy()
            .await
            .map_err(|e| ClientError::from_fabric("unseal sovereign root", &e))?
            .ok_or_else(|| {
                ClientError::not_found("sovereign recovery root is not available on this device")
            })?;
        let exported_at_ms = now_epoch_ms();
        let exported = {
            #[cfg(not(target_arch = "wasm32"))]
            {
                tokio::task::spawn_blocking(move || {
                    build_exported_recovery_card(
                        root_entropy,
                        password,
                        hint,
                        card_label,
                        exported_at_ms,
                    )
                })
                .await
                .map_err(|e| ClientError::internal(format!("export recovery task failed: {e}")))??
            }
            #[cfg(target_arch = "wasm32")]
            {
                build_exported_recovery_card(
                    root_entropy,
                    password,
                    hint,
                    card_label,
                    exported_at_ms,
                )?
            }
        };
        fabric
            .mark_recovery_backup_exported(exported_at_ms)
            .await
            .map_err(|e| ClientError::from_fabric("record recovery backup export", &e))?;
        notify_node_sys_topic(node_id, SysWatchTopic::Node);
        Ok(exported)
    })
    .await
}

pub fn inspect_recovery_card(card_input: Vec<u8>) -> Result<RecoveryCardPreview, ClientError> {
    let card_input = Zeroizing::new(card_input);
    let encrypted = EncryptedRecoveryCard::from_bytes_or_armor(&card_input)
        .map_err(|e| ClientError::from_recovery("decode encrypted recovery card", &e))?;
    let preview = encrypted.preview();
    if preview.profile != CLIENT_IDENTITY_PROFILE {
        return Err(ClientError::invalid_input(
            "unexpected recovery card identity profile",
        ));
    }
    Ok(RecoveryCardPreview {
        card_type: preview.card_type,
        is_encrypted: preview.is_encrypted,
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
            .map_err(|e| ClientError::from_recovery("invalid encrypted recovery card", &e))?;
        if encrypted.preview().profile != CLIENT_IDENTITY_PROFILE {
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
                reason = "best-effort parent directory fsync"
            )]
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

pub async fn create_node_identity(node_id: u64) -> Result<NodeInit, ClientError> {
    let root_entropy = Zeroizing::new(rand_32()?);
    let device_seed = Zeroizing::new(rand_32()?);
    let preview_user = RecoveryPhrase::from_entropy(*root_entropy)
        .map_err(|e| ClientError::from_recovery("derive root identity", &e))?
        .user_id();
    run_on_runtime(async move {
        ensure_no_duplicate_user(node_id, preview_user).await?;
        stop_enrollee_pairing_poller(node_id)?;
        let fabric = get_node(node_id)?;
        let subject = fabric
            .initialize_identity_with_root_entropy(*root_entropy, *device_seed)
            .await
            .map_err(|e| ClientError::from_fabric("initialize identity", &e))?;
        hydrate_dedicated_blind_nodes_on_ready(&fabric, None).await?;
        let push_runtime = get_node_push_runtime(node_id)?;
        hydrate_push_preferences_on_ready(&fabric, push_runtime.as_ref()).await?;
        notify_node_sys_topic(node_id, SysWatchTopic::Node);
        let personal = SpaceId::personal(subject.user);
        record_bound_identity(node_id, subject).await?;
        mark_recorded_subject(node_id, subject)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("status after init", &e))?;
        Ok(NodeInit {
            store_hex: hex::encode(fabric.store_id()),
            user_hex: hex::encode(subject.user.as_bytes()),
            device_hex: hex::encode(subject.device.as_bytes()),
            endpoint_hex: hex::encode(status.endpoint.as_bytes()),
            personal_space_hex: hex::encode(personal.as_bytes()),
            recovery_label: None,
            standalone: true,
        })
    })
    .await
}

pub async fn recover_node_identity(
    node_id: u64,
    card_input: Vec<u8>,
    password: String,
    assist_bundle_hex: Option<String>,
) -> Result<NodeInit, ClientError> {
    let assist = match assist_bundle_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(hex) => Some(RecoveryAssistBundleV1::from_hex(hex).map_err(|e| {
            ClientError::invalid_input(format!("decode recovery assist bundle: {e:?}"))
        })?),
        None => None,
    };
    let card_input = Zeroizing::new(card_input);
    let password = Zeroizing::new(password);
    let encrypted = EncryptedRecoveryCard::from_bytes_or_armor(&card_input)
        .map_err(|e| ClientError::from_recovery("decode encrypted recovery card", &e))?;
    let preview = encrypted.preview();
    if preview.profile != CLIENT_IDENTITY_PROFILE {
        return Err(ClientError::invalid_input(
            "unexpected recovery card identity profile",
        ));
    }
    let preview_user = preview.user;
    run_on_runtime(async move {
        ensure_no_duplicate_user(node_id, preview_user).await?;
        #[cfg(not(target_arch = "wasm32"))]
        let recovery_card = tokio::task::spawn_blocking(move || {
            encrypted
                .open(&password)
                .map_err(|e| ClientError::from_recovery("decrypt recovery card", &e))
        })
        .await
        .map_err(|e| ClientError::internal(format!("decrypt task join error: {e}")))??;
        #[cfg(target_arch = "wasm32")]
        let recovery_card = encrypted
            .open(&password)
            .map_err(|e| ClientError::from_recovery("decrypt recovery card", &e))?;

        let root_entropy = recovery_card
            .root_entropy()
            .map_err(|e| ClientError::from_recovery("extract root entropy", &e))?;
        let card_label = recovery_card.display_name().map(str::to_owned);
        let fabric = get_node(node_id)?;
        stop_enrollee_pairing_poller(node_id)?;
        let (subject, standalone) = match assist {
            Some(assist_bundle) => (
                fabric
                    .recover_identity_from_peer_with_root(*root_entropy, assist_bundle)
                    .await
                    .map_err(|e| ClientError::from_fabric("recover identity", &e))?,
                false,
            ),
            None => (
                fabric
                    .recover_identity_standalone(*root_entropy)
                    .await
                    .map_err(|e| ClientError::from_fabric("recover identity standalone", &e))?,
                true,
            ),
        };
        let personal = SpaceId::personal(subject.user);
        hydrate_dedicated_blind_nodes_on_ready(&fabric, None).await?;
        let push_runtime = get_node_push_runtime(node_id)?;
        hydrate_push_preferences_on_ready(&fabric, push_runtime.as_ref()).await?;
        notify_node_sys_topic(node_id, SysWatchTopic::Node);
        record_bound_identity(node_id, subject).await?;
        mark_recorded_subject(node_id, subject)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("status after recover", &e))?;
        Ok(NodeInit {
            store_hex: hex::encode(fabric.store_id()),
            user_hex: hex::encode(subject.user.as_bytes()),
            device_hex: hex::encode(subject.device.as_bytes()),
            endpoint_hex: hex::encode(status.endpoint.as_bytes()),
            personal_space_hex: hex::encode(personal.as_bytes()),
            recovery_label: card_label,
            standalone,
        })
    })
    .await
}

pub async fn create_recovery_assist_bundle(node_id: u64) -> Result<String, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let bundle = fabric
            .create_recovery_assist_bundle()
            .await
            .map_err(|e| ClientError::from_fabric("create recovery assist bundle", &e))?;
        Ok(bundle.to_hex())
    })
    .await
}

pub async fn list_devices(node_id: u64) -> Result<Vec<DeviceInfo>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("status", &e))?;
        let devices = fabric
            .list_devices()
            .await
            .map_err(|e| ClientError::from_fabric("list devices", &e))?;
        Ok(devices
            .into_iter()
            .map(|d| DeviceInfo {
                device_hex: hex::encode(d.device.as_bytes()),
                endpoint_hex: d
                    .endpoint
                    .map(|ep| hex::encode(ep.as_bytes()))
                    .unwrap_or_default(),
                is_local: status.device() == Some(d.device),
                status: map_device_status(d.status),
            })
            .collect())
    })
    .await
}

pub async fn request_management_handover(
    node_id: u64,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let rec = fabric
            .request_management_handover()
            .await
            .map_err(|e| ClientError::from_fabric("request management handover", &e))?;
        notify_node_sys_topic(node_id, SysWatchTopic::Devices);
        Ok(ManagementActionResult {
            control_hex: hex::encode(blake3::hash(&rec.to_canonical_bytes()).as_bytes()),
        })
    })
    .await
}

pub async fn retire_device(
    node_id: u64,
    device_hex: String,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let device = parse_id_hex(&device_hex, "device", DeviceId::from_hex)?;
        let rec = fabric
            .retire_device(device)
            .await
            .map_err(|e| ClientError::from_fabric("retire device", &e))?;
        notify_node_sys_topic(node_id, SysWatchTopic::Devices);
        notify_node_sys_topic(node_id, SysWatchTopic::Spaces);
        Ok(ManagementActionResult {
            control_hex: hex::encode(blake3::hash(&rec.to_canonical_bytes()).as_bytes()),
        })
    })
    .await
}

// ==================== Pairing ====================

pub async fn create_pairing_offer(node_id: u64) -> Result<PairingOfferInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let bundle = fabric
            .create_pairing_offer()
            .await
            .map_err(|e| ClientError::from_fabric("create pairing offer", &e))?;
        notify_node_sys_topic(node_id, SysWatchTopic::Devices);
        Ok(PairingOfferInfo {
            ceremony_hex: hex::encode(bundle.offer.ceremony.as_bytes()),
            bundle_hex: bundle.to_hex(),
        })
    })
    .await
}

pub(super) fn stop_enrollee_pairing_poller(node_id: u64) -> Result<(), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    if let Some(entry) = guard.get(&node_id) {
        entry.pairing_poll_gen.fetch_add(1, Ordering::AcqRel);
        entry.pairing_poll_cancel.notify_waiters();
    }
    Ok(())
}

fn spawn_enrollee_pairing_poller(node_id: u64) -> Result<(), ClientError> {
    let (fabric, poll_gen, cancel, gen_id) = {
        let guard = nodes_map()
            .lock()
            .map_err(|_| ClientError::internal("node registry poisoned"))?;
        let entry = guard
            .get(&node_id)
            .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
        let gen_id = entry.pairing_poll_gen.fetch_add(1, Ordering::AcqRel) + 1;
        entry.pairing_poll_cancel.notify_waiters();
        (
            Arc::clone(&entry.fabric),
            Arc::clone(&entry.pairing_poll_gen),
            Arc::clone(&entry.pairing_poll_cancel),
            gen_id,
        )
    };
    let task_fut = async move {
        for attempt in 0..ENROLLEE_PAIRING_MAX_POLL_ATTEMPTS {
            let delay_ms = if attempt < ENROLLEE_PAIRING_FAST_ATTEMPTS {
                ENROLLEE_PAIRING_FAST_POLL_MS
            } else {
                ENROLLEE_PAIRING_SLOW_POLL_MS
            };
            tokio::select! {
                () = n0_future::time::sleep(Duration::from_millis(delay_ms)) => {}
                () = cancel.notified() => break,
            }
            if poll_gen.load(Ordering::Acquire) != gen_id {
                break;
            }
            match fabric.enrollee_pairing_status().await {
                Ok(Some(status)) => match status.phase {
                    EnrolleePairingPhase::ApproverVerified => {}
                    EnrolleePairingPhase::Enrolled => {
                        let subj = DeviceRef {
                            user: status.user,
                            device: status.device,
                        };
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort registry update; node_status also reconciles bound subject"
                        )]
                        let _ = record_bound_identity(node_id, subj).await;
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort subject marker after background enrollment"
                        )]
                        let _ = mark_recorded_subject(node_id, subj);
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort dedicated blind nodes hydration after background enrollment"
                        )]
                        let _ = hydrate_dedicated_blind_nodes_on_ready(&fabric, None).await;
                        let push_runtime = get_node_push_runtime(node_id).ok().flatten();
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort push preferences hydration after background enrollment"
                        )]
                        let _ =
                            hydrate_push_preferences_on_ready(&fabric, push_runtime.as_ref()).await;
                        notify_node_sys_topic(node_id, SysWatchTopic::Node);
                        break;
                    }
                    EnrolleePairingPhase::Rejected => break,
                },
                Ok(None) => break,
                Err(_) => {
                    // Transient transport errors retry on the next bounded poll tick.
                }
            }
        }
    };
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio_rt()?.spawn(task_fut);
    }
    #[cfg(target_arch = "wasm32")]
    {
        n0_future::task::spawn(task_fut);
    }
    Ok(())
}

pub async fn enrollee_pairing_status(
    node_id: u64,
) -> Result<Option<EnrolleePairingInfo>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        // UI status checks read the cached ceremony snapshot only; the bounded background
        // poller (`spawn_enrollee_pairing_poller`) is the sole network poll driver so
        // approver anti-replay nonce budgets are never exhausted prematurely.
        let status = fabric
            .enrollee_pairing_snapshot()
            .await
            .map_err(|e| ClientError::from_fabric("enrollee pairing status", &e))?;
        if let Some(ref s) = status
            && s.phase == EnrolleePairingPhase::Enrolled
        {
            stop_enrollee_pairing_poller(node_id)?;
            let subj = DeviceRef {
                user: s.user,
                device: s.device,
            };
            if !has_recorded_subject(node_id, subj)? {
                record_bound_identity(node_id, subj).await?;
                mark_recorded_subject(node_id, subj)?;
                hydrate_dedicated_blind_nodes_on_ready(&fabric, None).await?;
                let push_runtime = get_node_push_runtime(node_id)?;
                hydrate_push_preferences_on_ready(&fabric, push_runtime.as_ref()).await?;
                notify_node_sys_topic(node_id, SysWatchTopic::Node);
            }
        }
        Ok(status.map(|s| EnrolleePairingInfo {
            ceremony_hex: hex::encode(s.ceremony.as_bytes()),
            phase: map_enrollee_phase(s.phase),
            user_hex: hex::encode(s.user.as_bytes()),
            device_hex: hex::encode(s.device.as_bytes()),
        }))
    })
    .await
}

pub async fn reset_enrollee_pairing(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        stop_enrollee_pairing_poller(node_id)?;
        let fabric = get_node(node_id)?;
        fabric
            .reset_enrollee_pairing()
            .await
            .map_err(|e| ClientError::from_fabric("reset enrollee pairing", &e))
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
        ensure_no_duplicate_user(node_id, bundle.offer.user()).await?;
        let fabric = get_node(node_id)?;
        let status = fabric
            .join_pairing(bundle)
            .await
            .map_err(|e| ClientError::from_fabric("join pairing", &e))?;
        match status.phase {
            EnrolleePairingPhase::Enrolled => {
                stop_enrollee_pairing_poller(node_id)?;
                let subj = DeviceRef {
                    user: status.user,
                    device: status.device,
                };
                record_bound_identity(node_id, subj).await?;
                mark_recorded_subject(node_id, subj)?;
                hydrate_dedicated_blind_nodes_on_ready(&fabric, None).await?;
                let push_runtime = get_node_push_runtime(node_id)?;
                hydrate_push_preferences_on_ready(&fabric, push_runtime.as_ref()).await?;
                notify_node_sys_topic(node_id, SysWatchTopic::Node);
            }
            EnrolleePairingPhase::ApproverVerified => {
                spawn_enrollee_pairing_poller(node_id)?;
            }
            EnrolleePairingPhase::Rejected => {
                stop_enrollee_pairing_poller(node_id)?;
            }
        }
        Ok(EnrolleePairingInfo {
            ceremony_hex: hex::encode(status.ceremony.as_bytes()),
            phase: map_enrollee_phase(status.phase),
            user_hex: hex::encode(status.user.as_bytes()),
            device_hex: hex::encode(status.device.as_bytes()),
        })
    })
    .await
}

pub async fn list_pairings(node_id: u64) -> Result<Vec<ApproverPairingInfo>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let list = fabric
            .list_pairings()
            .await
            .map_err(|e| ClientError::from_fabric("list pairings", &e))?;
        Ok(list.into_iter().map(map_approver_pairing).collect())
    })
    .await
}

pub async fn approve_pairing(
    node_id: u64,
    ceremony_hex: String,
) -> Result<ApproverPairingInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let ceremony = parse_id_hex(&ceremony_hex, "ceremony", PairingCeremonyId::from_hex)?;
        let p = fabric
            .approve_pairing(ceremony)
            .await
            .map_err(|e| ClientError::from_fabric("approve pairing", &e))?;
        notify_node_sys_topic(node_id, SysWatchTopic::Devices);
        notify_node_sys_topic(node_id, SysWatchTopic::Spaces);
        Ok(map_approver_pairing(p))
    })
    .await
}

pub async fn reject_pairing(
    node_id: u64,
    ceremony_hex: String,
) -> Result<ApproverPairingInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let ceremony = parse_id_hex(&ceremony_hex, "ceremony", PairingCeremonyId::from_hex)?;
        let p = fabric
            .reject_pairing(ceremony)
            .await
            .map_err(|e| ClientError::from_fabric("reject pairing", &e))?;
        notify_node_sys_topic(node_id, SysWatchTopic::Devices);
        Ok(map_approver_pairing(p))
    })
    .await
}

pub async fn dismiss_pairing(node_id: u64, ceremony_hex: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let ceremony = parse_id_hex(&ceremony_hex, "ceremony", PairingCeremonyId::from_hex)?;
        fabric
            .dismiss_pairing(ceremony)
            .await
            .map_err(|e| ClientError::from_fabric("dismiss pairing", &e))?;
        notify_node_sys_topic(node_id, SysWatchTopic::Devices);
        Ok(())
    })
    .await
}
