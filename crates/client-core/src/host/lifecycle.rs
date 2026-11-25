#[cfg(not(target_arch = "wasm32"))]
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

#[cfg(not(target_arch = "wasm32"))]
use iroh::RelayMode;
use iroh::endpoint::presets;
#[cfg(target_arch = "wasm32")]
use local_repository::wasm::NamespaceAccess;
#[cfg(not(target_arch = "wasm32"))]
use local_repository::{FileObjectRepository, SqliteRepository};
#[cfg(target_arch = "wasm32")]
use local_repository::{WebInstallationRepository, WebObjectRepository};
use peer_runtime::{
    ObservationBatch, ObserveScope, OsEntropy, ProductEvent, RuntimeConfig, RuntimeCursor,
    RuntimeError, RuntimeHandle,
};
use peer_transport::TransportEndpoint;
use peer_workflows::{
    EnrolleePairingPhase, Host, HostError, IntentError, KeyHostInteraction, ProductError,
    RecoveryMaterialHost, RecoverySetupRequest,
};
#[cfg(not(target_arch = "wasm32"))]
use platform_keyhost::FileRecoveryMaterialHost;
use platform_keyhost::HandoverRecoveryMaterialHost;
#[cfg(not(target_arch = "wasm32"))]
use protocol_types::OperationId;
use protocol_types::{EndpointId, EntryName};
#[cfg(target_arch = "wasm32")]
use replica_kernel::repository::InstallationRepository;
use space_apps::{CAP_EVENT_BUS, ProcessManager, SpaceIconCache, UnitActivation, UnitKind};
use zeroize::Zeroizing;

#[cfg(not(target_arch = "wasm32"))]
use super::helpers::rand_32;
use super::helpers::{
    collect_endpoint_addrs, map_event, map_lock_state, map_sync_phase, now_epoch_ms,
};
#[cfg(not(target_arch = "wasm32"))]
use super::recovery::ensure_path_outside_dir;
use super::recovery::validate_confirmed_handover;
use super::service_bus::ServiceBusState;
use super::state::{
    NEXT_NODE_ID, NodeDirectory, NodeEntry, flush_if_web, flush_if_web_for_handle, get_node,
    get_node_event_parts, get_node_service_bus, get_node_streaming, has_recorded_subject,
    mark_recorded_subject, nodes_map, run_on_runtime,
};
#[cfg(not(target_arch = "wasm32"))]
use super::state::{ShellRuntimeState, get_node_shell_state, tokio_rt};
#[cfg(target_arch = "wasm32")]
use super::state::{
    finish_namespace, map_namespace_open_error, merge_cleanup, provision_web_startup,
};
use super::streaming::StreamingSessionRegistry;
use crate::accounts::{AccountBinding, record_bound_identity};
use crate::error::{ClientError, ClientErrorCode};
#[cfg(not(target_arch = "wasm32"))]
use crate::keyhost::{ClientKeyHost, resolve_key_file_path};
#[cfg(target_arch = "wasm32")]
use crate::keyhost::{
    KeyHostInitializationState, inspect_client_key_host_for_initialization, open_client_key_host,
};
use crate::keyhost::{load_or_create_endpoint_key, load_subject_hint, save_subject_hint};
use crate::model::*;
use crate::{CLIENT_IDENTITY_PROFILE, CLIENT_PROTOCOL_PROFILE};

#[cfg(not(target_arch = "wasm32"))]
fn cleanup_blank_native_dir(dir: &Path, key_file: Option<&str>) -> Result<(), ClientError> {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && (s == "store.sqlite" || s.starts_with("store.sqlite"))
            {
                std::fs::remove_file(entry.path()).map_err(|e| {
                    ClientError::new(
                        ClientErrorCode::StorageError,
                        format!("remove blank {s}: {e}"),
                    )
                })?;
            }
        }
    }
    let obj_dir = dir.join("objects");
    if obj_dir.exists() {
        std::fs::remove_dir_all(&obj_dir).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("remove blank objects dir: {e}"),
            )
        })?;
    }
    let mailbox_dir = dir.join("blind_mailbox");
    if mailbox_dir.exists() {
        std::fs::remove_dir_all(&mailbox_dir).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("remove blank blind_mailbox dir: {e}"),
            )
        })?;
    }
    if let Some(kpath) = resolve_key_file_path(dir, key_file.map(Path::new))
        && let (Some(kparent), Some(kname)) =
            (kpath.parent(), kpath.file_name().and_then(|n| n.to_str()))
        && let Ok(entries) = std::fs::read_dir(kparent)
    {
        for entry in entries.flatten() {
            if let Some(s) = entry.file_name().to_str()
                && (s == kname || s.starts_with(&format!("{kname}.noosalt-store-key-v1")))
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort removal of stale key files during local account purge"
                )]
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    Ok(())
}

enum InitRecoverySource {
    #[cfg(not(target_arch = "wasm32"))]
    File(PathBuf),
    ConfirmedHandover(Box<HandoverRecoveryMaterialHost>),
}

pub async fn init_node(
    data_dir: String,
    key_file: Option<String>,
    recovery_out: Option<String>,
    confirmed_recovery_card: Option<Vec<u8>>,
) -> Result<NodeInit, ClientError> {
    let source = match (recovery_out.as_deref(), confirmed_recovery_card) {
        (Some(_), Some(_)) => {
            return Err(ClientError::invalid_input(
                "specify either recovery_out or confirmed_recovery_card, not both",
            ));
        }
        (None, None) => {
            return Err(ClientError::invalid_input(
                "recovery material must be confirmed or exported before initializing",
            ));
        }
        (Some(path), None) => {
            #[cfg(target_arch = "wasm32")]
            {
                let _ = path;
                return Err(ClientError::invalid_input(
                    "web recovery export uses pre-confirmed handover",
                ));
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                ensure_path_outside_dir(Path::new(path), Path::new(&data_dir))?;
                InitRecoverySource::File(PathBuf::from(path))
            }
        }
        (None, Some(bytes)) => {
            let rec_host = validate_confirmed_handover(Zeroizing::new(bytes))?;
            InitRecoverySource::ConfirmedHandover(Box::new(rec_host))
        }
    };
    run_on_runtime(async move {
        #[cfg(not(target_arch = "wasm32"))]
        let (store_hex, user_hex, device_hex, endpoint_hex) = {
            let dir = PathBuf::from(&data_dir);
            std::fs::create_dir_all(&dir).map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("create data-dir: {e}"),
                )
            })?;
            let db_path = dir.join("store.sqlite");
            if db_path.exists() {
                if load_subject_hint(&dir)?.is_some() {
                    return Err(ClientError::already_exists(format!(
                        "installation already exists at {}",
                        db_path.display()
                    )));
                }
                cleanup_blank_native_dir(&dir, key_file.as_deref())?;
            }
            let mut entropy = OsEntropy::open()
                .map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
            let ep_secret = load_or_create_endpoint_key(&dir, &mut entropy)?;
            let endpoint_id = EndpointId::from_bytes(*ep_secret.public().as_bytes());
            let mut key_host = ClientKeyHost::open(&dir, key_file.as_deref().map(Path::new))
                .map_err(|e| ClientError::key_host("open key host", &e))?;
            let repo = SqliteRepository::discover(&db_path)
                .map_err(|e| {
                    ClientError::new(ClientErrorCode::StorageError, format!("discover db: {e:?}"))
                })?
                .into_repository();
            let objects_path = dir.join("objects");

            let mut host = match source {
                InitRecoverySource::File(rec_path) => {
                    if let Some(parent) = rec_path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        std::fs::create_dir_all(parent).map_err(|e| {
                            ClientError::new(
                                ClientErrorCode::StorageError,
                                format!("create recovery dir: {e}"),
                            )
                        })?;
                    }
                    let mut rec_host = FileRecoveryMaterialHost::approve_target(&rec_path)
                        .map_err(|e| ClientError::recovery_material("approve recovery file", &e))?;
                    let setup = RecoverySetupRequest {
                        target: rec_host.target(),
                        operation: OperationId::from_bytes(rand_32()?),
                        profile: CLIENT_IDENTITY_PROFILE,
                    };
                    Host::create_installation(
                        repo,
                        |store| FileObjectRepository::create(&objects_path, store),
                        &mut key_host,
                        &mut rec_host,
                        setup,
                        endpoint_id,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime("create installation", &RuntimeError::Product(e))
                    })?
                }
                InitRecoverySource::ConfirmedHandover(mut rec_host) => {
                    let setup = RecoverySetupRequest {
                        target: rec_host.target(),
                        operation: rec_host.operation(),
                        profile: rec_host.profile(),
                    };
                    Host::create_installation(
                        repo,
                        |store| FileObjectRepository::create(&objects_path, store),
                        &mut key_host,
                        &mut *rec_host,
                        setup,
                        endpoint_id,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime("create installation", &RuntimeError::Product(e))
                    })?
                }
            };

            host.ensure_personal_space(
                CLIENT_PROTOCOL_PROFILE,
                EntryName::new("Personal")
                    .map_err(|e| ClientError::internal(format!("default personal space name: {e:?}")))?,
                &mut entropy,
            )
            .map_err(|e| {
                ClientError::from_runtime("ensure personal space", &RuntimeError::Product(e))
            })?;
            let status = host.status();
            let subject = status
                .subject
                .ok_or_else(|| ClientError::internal("initialized host missing subject"))?;
            let _ = save_subject_hint(&dir, subject)?;
            drop(host);
            (
                hex::encode(status.store.as_bytes()),
                hex::encode(subject.user.as_bytes()),
                hex::encode(subject.device.as_bytes()),
                hex::encode(endpoint_id.as_bytes()),
            )
        };

        #[cfg(target_arch = "wasm32")]
        let (store_hex, user_hex, device_hex, endpoint_hex) = {
            let mut rec_host = match source {
                InitRecoverySource::ConfirmedHandover(rec_host) => *rec_host,
            };
            let lease = local_repository::wasm::open_namespace(&data_dir)
                .await
                .map_err(map_namespace_open_error)?;
            let directory = NodeDirectory::for_lease(&lease);
            let result = async {
                if !local_repository::wasm::is_empty_for_initialization(&directory.access)
                    .map_err(|e| ClientError::repository("inspect storage for initialization", e))?
                {
                    return Err(ClientError::already_exists(format!(
                        "cannot initialize {data_dir}: storage contains existing or unrecognized data"
                    )));
                }
                let namespace = data_dir.clone();
                let key_host_state = directory
                    .run_key_host(async move {
                        inspect_client_key_host_for_initialization(&namespace)
                            .await
                            .map_err(|e| ClientError::key_host("inspect key host for initialization", &e))
                    })
                    .await?;
                match key_host_state {
                    KeyHostInitializationState::Empty
                    | KeyHostInitializationState::PreparedWrappingKey => {}
                    KeyHostInitializationState::StoreKeyEvidence => {
                        return Err(ClientError::already_exists(format!(
                            "cannot initialize {data_dir}: key host contains sealed or in-memory store-key evidence"
                        )));
                    }
                }
                let mut entropy = OsEntropy::open()
                    .map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
                let namespace = data_dir.clone();
                let key_file = key_file.clone();
                let mut key_host = directory
                    .run_key_host(async move {
                        open_client_key_host(&namespace, key_file.as_deref())
                            .await
                            .map_err(|e| ClientError::key_host("open key host", &e))
                    })
                    .await?;
                let ep_secret = load_or_create_endpoint_key(&data_dir, &mut entropy)?;
                let endpoint_id = EndpointId::from_bytes(*ep_secret.public().as_bytes());
                let repo = WebInstallationRepository::discover(&data_dir)
                    .map_err(|e| ClientError::repository("discover storage", e))?;
                let setup = RecoverySetupRequest {
                    target: rec_host.target(),
                    operation: rec_host.operation(),
                    profile: rec_host.profile(),
                };
                provision_web_startup(&lease, &directory, || {
                    let mut host = Host::create_installation(
                        repo,
                        |store| WebObjectRepository::create(&data_dir, store),
                        &mut key_host,
                        &mut rec_host,
                        setup,
                        endpoint_id,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime("create installation", &RuntimeError::Product(e))
                    })?;
                    host.ensure_personal_space(
                        CLIENT_PROTOCOL_PROFILE,
                        EntryName::new("Personal").map_err(|e| {
                            ClientError::internal(format!("default personal space name: {e:?}"))
                        })?,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime(
                            "ensure personal space",
                            &RuntimeError::Product(e),
                        )
                    })?;
                    let status = host.status();
                    let subject = status
                        .subject
                        .ok_or_else(|| ClientError::internal("initialized host missing subject"))?;
                    let _ = save_subject_hint(&data_dir, subject)?;
                    drop(host);
                    Ok((
                        hex::encode(status.store.as_bytes()),
                        hex::encode(subject.user.as_bytes()),
                        hex::encode(subject.device.as_bytes()),
                        hex::encode(endpoint_id.as_bytes()),
                    ))
                })
                .await
            }
            .await;
            // The recovery card was already exported and confirmed by the user
            // prior to init_node, so release waits cleanly without one-shot loss.
            finish_namespace(lease, result).await?
        };

        Ok(NodeInit {
            store_hex,
            user_hex,
            device_hex,
            endpoint_hex,
            recovery_out,
        })
    })
    .await
}

pub async fn open_node(
    data_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
) -> Result<u64, ClientError> {
    open_node_with_binding(data_dir, key_file, bind_addr, no_relay, None).await
}

pub(crate) async fn open_node_with_binding(
    data_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
    account_binding: Option<AccountBinding>,
) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let relay_enabled = !no_relay;
        #[cfg(not(target_arch = "wasm32"))]
        let host = {
            let dir = PathBuf::from(&data_dir);
            std::fs::create_dir_all(&dir).map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("create data-dir: {e}"),
                )
            })?;
            let mut entropy = OsEntropy::open()
                .map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
            let secret = load_or_create_endpoint_key(&dir, &mut entropy)?;
            let builder = if no_relay {
                let bind = match bind_addr.as_deref() {
                    Some(raw) => raw.parse::<SocketAddr>().map_err(|e| {
                        ClientError::invalid_input(format!("invalid bind addr '{raw}': {e}"))
                    })?,
                    None => SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                };
                iroh::Endpoint::builder(presets::Minimal)
                    .secret_key(secret)
                    .relay_mode(RelayMode::Disabled)
                    .clear_ip_transports()
                    .bind_addr(bind)
                    .map_err(|e| {
                        ClientError::new(
                            ClientErrorCode::NetworkError,
                            format!("configure bind addr: {e}"),
                        )
                    })?
            } else {
                let mut b = iroh::Endpoint::builder(presets::N0).secret_key(secret);
                if let Some(raw) = bind_addr.as_deref() {
                    let bind = raw.parse::<SocketAddr>().map_err(|e| {
                        ClientError::invalid_input(format!("invalid bind addr '{raw}': {e}"))
                    })?;
                    b = b.clear_ip_transports().bind_addr(bind).map_err(|e| {
                        ClientError::new(
                            ClientErrorCode::NetworkError,
                            format!("configure bind addr: {e}"),
                        )
                    })?;
                }
                b
            };
            let endpoint = TransportEndpoint::bind(builder).await.map_err(|e| {
                ClientError::new(
                    ClientErrorCode::NetworkError,
                    format!("bind transport endpoint: {e:?}"),
                )
            })?;

            let db_path = dir.join("store.sqlite");
            let objects_path = dir.join("objects");
            let mut key_host = ClientKeyHost::open(&dir, key_file.as_deref().map(Path::new))
                .map_err(|e| ClientError::key_host("open key host", &e))?;

            let host = if !db_path.exists() {
                let repo = SqliteRepository::discover(&db_path)
                    .map_err(|e| {
                        ClientError::new(
                            ClientErrorCode::StorageError,
                            format!("discover db: {e:?}"),
                        )
                    })?
                    .into_repository();
                Host::create_blank_installation(
                    repo,
                    |store| {
                        if objects_path.exists() {
                            FileObjectRepository::open(&objects_path)
                        } else {
                            FileObjectRepository::create(&objects_path, store)
                        }
                    },
                    &mut key_host,
                    KeyHostInteraction::UserInitiated,
                    &mut entropy,
                )
                .map_err(|e| {
                    ClientError::from_runtime(
                        "create blank installation",
                        &RuntimeError::Product(e),
                    )
                })?
            } else {
                let repo = SqliteRepository::discover(&db_path)
                    .map_err(|e| {
                        ClientError::new(
                            ClientErrorCode::StorageError,
                            format!("discover existing db: {e:?}"),
                        )
                    })?
                    .into_repository();
                let mut host = Host::open_existing(
                    repo,
                    |store| {
                        if objects_path.exists() {
                            FileObjectRepository::open(&objects_path)
                        } else {
                            FileObjectRepository::create(&objects_path, store)
                        }
                    },
                    &mut key_host,
                    KeyHostInteraction::UserInitiated,
                    &mut entropy,
                )
                .map_err(|e| {
                    ClientError::from_runtime(
                        "open existing installation",
                        &RuntimeError::Product(e),
                    )
                })?;

                if let Some(subj) = load_subject_hint(&dir)? {
                    host.unlock(
                        subj,
                        &mut key_host,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime("unlock installation", &RuntimeError::Product(e))
                    })?;
                    host
                } else {
                    match host.unlock_enrollee_pairing(
                        &mut key_host,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    ) {
                        Ok(status) => {
                            if status.phase == EnrolleePairingPhase::Enrolled {
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "subject hint is an optional UI cache; authoritative state is in the store"
                                )]
                                let _ = save_subject_hint(&dir, status.local_subject);
                            }
                            host
                        }
                        Err(ProductError::Host(HostError::Session(
                            IntentError::UnknownPairingCeremony,
                        ))) => {
                            drop(host);
                            let repo = SqliteRepository::discover(&db_path)
                                .map_err(|e| {
                                    ClientError::new(
                                        ClientErrorCode::StorageError,
                                        format!("discover existing db: {e:?}"),
                                    )
                                })?
                                .into_repository();
                            Host::open_blank_installation(
                                repo,
                                |store| {
                                    if objects_path.exists() {
                                        FileObjectRepository::open(&objects_path)
                                    } else {
                                        FileObjectRepository::create(&objects_path, store)
                                    }
                                },
                                &mut key_host,
                                KeyHostInteraction::UserInitiated,
                                &mut entropy,
                            )
                            .map_err(|e| {
                                ClientError::from_runtime(
                                    "open blank installation",
                                    &RuntimeError::Product(e),
                                )
                            })?
                        }
                        Err(e) => {
                            return Err(ClientError::from_runtime(
                                "unlock enrollee pairing",
                                &RuntimeError::Product(e),
                            ));
                        }
                    }
                }
            };
            (host, endpoint)
        };

        #[cfg(target_arch = "wasm32")]
        let _ = bind_addr;
        #[cfg(target_arch = "wasm32")]
        let lease = local_repository::wasm::open_namespace(&data_dir)
            .await
            .map_err(map_namespace_open_error)?;
        #[cfg(target_arch = "wasm32")]
        let directory = NodeDirectory::for_lease(&lease);
        #[cfg(target_arch = "wasm32")]
        let prepared = async {
            if no_relay {
                return Err(ClientError::invalid_input(
                    "Web runtime requires relay connectivity",
                ));
            }
            let existing = {
                let repo = WebInstallationRepository::discover(&data_dir)
                    .map_err(|e| ClientError::repository("discover storage", e))?;
                repo.database_state()
                    != replica_kernel::repository::InstallationDatabaseState::Absent
            };
            if !existing {
                if !local_repository::wasm::is_empty_for_initialization(&directory.access)
                    .map_err(|e| ClientError::repository("inspect storage for initialization", e))?
                {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageCorrupt,
                        format!(
                            "cannot initialize blank storage for {data_dir}: repository contains existing or unrecognized data"
                        ),
                    ));
                }
                let namespace = data_dir.clone();
                let key_host_state = directory
                    .run_key_host(async move {
                        inspect_client_key_host_for_initialization(&namespace)
                            .await
                            .map_err(|e| {
                                ClientError::key_host("inspect key host for initialization", &e)
                            })
                    })
                    .await?;
                match key_host_state {
                    KeyHostInitializationState::Empty
                    | KeyHostInitializationState::PreparedWrappingKey => {}
                    KeyHostInitializationState::StoreKeyEvidence => {
                        return Err(ClientError::new(
                            ClientErrorCode::StorageCorrupt,
                            format!(
                                "cannot create blank installation for {data_dir}: key host already contains store-key evidence"
                            ),
                        ));
                    }
                }
            }
            let mut entropy = OsEntropy::open()
                .map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
            let secret = load_or_create_endpoint_key(&data_dir, &mut entropy)?;
            let builder = iroh::Endpoint::builder(presets::N0).secret_key(secret);
            let endpoint = TransportEndpoint::bind(builder).await.map_err(|e| {
                ClientError::new(
                    ClientErrorCode::NetworkError,
                    format!("bind transport endpoint: {e:?}"),
                )
            })?;

            let namespace = data_dir.clone();
            let key_file = key_file.clone();
            let mut key_host = directory
                .run_key_host(async move {
                    open_client_key_host(&namespace, key_file.as_deref())
                        .await
                        .map_err(|e| ClientError::key_host("open key host", &e))
                })
                .await?;
            let repo = WebInstallationRepository::discover(&data_dir)
                .map_err(|e| ClientError::repository("discover storage", e))?;
            let host = if !existing {
                provision_web_startup(&lease, &directory, || {
                    Host::create_blank_installation(
                        repo,
                        |store| {
                            if WebObjectRepository::exists_in_namespace(&data_dir) {
                                WebObjectRepository::open(&data_dir)
                            } else {
                                WebObjectRepository::create(&data_dir, store)
                            }
                        },
                        &mut key_host,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime(
                            "create blank installation",
                            &RuntimeError::Product(e),
                        )
                    })
                })
                .await?
            } else {
                let mut host = Host::open_existing(
                    repo,
                    |store| {
                        if WebObjectRepository::exists_in_namespace(&data_dir) {
                            WebObjectRepository::open(&data_dir)
                        } else {
                            WebObjectRepository::create(&data_dir, store)
                        }
                    },
                    &mut key_host,
                    KeyHostInteraction::UserInitiated,
                    &mut entropy,
                )
                .map_err(|e| {
                    ClientError::from_runtime(
                        "open existing installation",
                        &RuntimeError::Product(e),
                    )
                })?;

                let host = if let Some(subj) = load_subject_hint(&data_dir)? {
                    host.unlock(
                        subj,
                        &mut key_host,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime("unlock installation", &RuntimeError::Product(e))
                    })?;
                    host
                } else {
                    match host.unlock_enrollee_pairing(
                        &mut key_host,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    ) {
                        Ok(status) => {
                            if status.phase == EnrolleePairingPhase::Enrolled {
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "subject hint is an optional UI cache; authoritative state is in the store"
                                )]
                                let _ = save_subject_hint(&data_dir, status.local_subject);
                            }
                            host
                        }
                        Err(ProductError::Host(HostError::Session(
                            IntentError::UnknownPairingCeremony,
                        ))) => {
                            drop(host);
                            let repo = WebInstallationRepository::discover(&data_dir)
                                .map_err(|e| ClientError::repository("discover storage", e))?;
                            Host::open_blank_installation(
                                repo,
                                |store| {
                                    if WebObjectRepository::exists_in_namespace(&data_dir) {
                                        WebObjectRepository::open(&data_dir)
                                    } else {
                                        WebObjectRepository::create(&data_dir, store)
                                    }
                                },
                                &mut key_host,
                                KeyHostInteraction::UserInitiated,
                                &mut entropy,
                            )
                            .map_err(|e| {
                                ClientError::from_runtime(
                                    "open blank installation",
                                    &RuntimeError::Product(e),
                                )
                            })?
                        }
                        Err(e) => {
                            return Err(ClientError::from_runtime(
                                "unlock enrollee pairing",
                                &RuntimeError::Product(e),
                            ));
                        }
                    }
                };
                flush_if_web(&directory).await?;
                host
            };
            Ok::<_, ClientError>((host, endpoint))
        }
        .await;
        #[cfg(target_arch = "wasm32")]
        let (host, endpoint) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return finish_namespace(lease, Err(error)).await,
        };

        #[cfg(not(target_arch = "wasm32"))]
        let (host, endpoint) = host;
        #[cfg(not(target_arch = "wasm32"))]
        let directory = NodeDirectory {
            name: data_dir.clone(),
        };

        let sys = crate::sys_backend::shared_sys_tree()?;
        let mut cfg = RuntimeConfig::new(CLIENT_IDENTITY_PROFILE, CLIENT_PROTOCOL_PROFILE);
        #[cfg(not(target_arch = "wasm32"))]
        {
            cfg.blind_mailbox.storage_dir =
                Some(std::path::Path::new(&data_dir).join("blind_mailbox"));
        }
        #[cfg(target_arch = "wasm32")]
        {
            cfg.storage_namespace = Some(data_dir.clone());
        }
        // On Web, acquire the registry before spawning tasks. There is no
        // cancellation point between spawning and transferring the lease.
        #[cfg(target_arch = "wasm32")]
        let mut guard = match nodes_map().lock() {
            Ok(guard) => guard,
            Err(_) => {
                drop(host);
                drop(endpoint);
                return finish_namespace(
                    lease,
                    Err(ClientError::internal("node registry poisoned")),
                )
                .await;
            }
        };
        #[cfg(target_arch = "wasm32")]
        let handle = match RuntimeHandle::spawn(host, endpoint, cfg) {
            Ok(handle) => handle,
            Err(error) => {
                drop(guard);
                return finish_namespace(
                    lease,
                    Err(ClientError::from_runtime("spawn runtime", &error)),
                )
                .await;
            }
        };
        #[cfg(not(target_arch = "wasm32"))]
        let handle = RuntimeHandle::spawn(host, endpoint, cfg)
            .map_err(|e| ClientError::from_runtime("spawn runtime", &e))?;
        let id = NEXT_NODE_ID.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(target_arch = "wasm32"))]
        let mut guard = nodes_map()
            .lock()
            .map_err(|_| ClientError::internal("node registry poisoned"))?;
        guard.insert(
            id,
            NodeEntry {
                data_dir: directory,
                relay_enabled,
                vfs_apps: Arc::new(ProcessManager::with_sys_tree(handle.clone(), sys)),
                service_bus: Arc::new(ServiceBusState::new()),
                streaming: Arc::new(StreamingSessionRegistry::new()),
                #[cfg(not(target_arch = "wasm32"))]
                shell_state: Arc::new(ShellRuntimeState::new()),
                space_icon_cache: Arc::new(SpaceIconCache::default()),
                account_binding,
                recorded_subject: Mutex::new(None),
                handle,
                #[cfg(target_arch = "wasm32")]
                lease: Some(lease),
            },
        );
        Ok(id)
    })
    .await
}

async fn close_entry(
    #[cfg_attr(
        not(target_arch = "wasm32"),
        expect(unused_mut, reason = "entry is mutated only in wasm32 builds")
    )]
    mut entry: NodeEntry,
    #[cfg(target_arch = "wasm32")] closing: Result<NamespaceAccess, ClientError>,
) -> Result<(), ClientError> {
    entry.handle.shutdown().await;
    #[cfg(not(target_arch = "wasm32"))]
    {
        flush_if_web(&entry.data_dir).await
    }
    #[cfg(target_arch = "wasm32")]
    {
        let result = match closing {
            Ok(access) => {
                let Some(lease) = entry.lease.as_ref() else {
                    return Err(ClientError::internal("node missing namespace lease"));
                };
                match lease.wait_for_operations().await {
                    Ok(()) => {
                        let mut directory = entry.data_dir.clone();
                        directory.access = access;
                        flush_if_web(&directory).await
                    }
                    Err(error) => Err(ClientError::repository("wait for storage", error)),
                }
            }
            Err(error) => Err(error),
        };
        let Some(lease) = entry.lease.take() else {
            return result;
        };
        finish_namespace(lease, result).await
    }
}

pub async fn close_node(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let entry = {
            let mut guard = nodes_map()
                .lock()
                .map_err(|_| ClientError::internal("node registry poisoned"))?;
            guard.remove(&node_id)
        };
        let Some(entry) = entry else {
            return Ok(());
        };
        #[cfg(target_arch = "wasm32")]
        let closing = match entry.lease.as_ref() {
            Some(lease) => lease
                .begin_close()
                .map_err(|error| ClientError::repository("close storage", error)),
            None => Err(ClientError::internal("node missing namespace lease")),
        };
        // Only a committed identity may become the reopen hint. Do not wait
        // for a dirty view here: stop other handle clones before yielding.
        let hint_result = if let Ok(status) = entry.handle.status()
            && let Some(subj) = status.subject
        {
            #[cfg(not(target_arch = "wasm32"))]
            {
                save_subject_hint(Path::new(&entry.data_dir), subj).map(|_| ())
            }
            #[cfg(target_arch = "wasm32")]
            {
                save_subject_hint(&entry.data_dir, subj).map(|_| ())
            }
        } else {
            Ok(())
        };
        entry.vfs_apps.invalidate_all();
        entry.service_bus.clear();
        #[cfg(not(target_arch = "wasm32"))]
        entry.shell_state.try_clear();
        entry.streaming.abort_all(&entry.handle).await;
        entry.handle.begin_shutdown();
        #[cfg(not(target_arch = "wasm32"))]
        {
            let result = close_entry(entry).await;
            result.and(hint_result)
        }
        #[cfg(target_arch = "wasm32")]
        {
            // The namespace is reserved before the first await, including the
            // interval after the repositories are dropped but before release.
            // A cancelled caller must not abandon a live host or release its
            // lock early. Dropping the join handle detaches this cleanup.
            n0_future::task::spawn(async move {
                let result = close_entry(entry, closing).await;
                merge_cleanup(result, hint_result)
            })
            .await
            .map_err(|error| ClientError::internal(format!("close task join error: {error}")))?
        }
    })
    .await
}

pub async fn node_status(node_id: u64) -> Result<NodeStatus, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let status = handle
            .status_committed()
            .await
            .map_err(|e| ClientError::from_runtime("status", &e))?;
        if let Some(subj) = status.subject {
            #[cfg(not(target_arch = "wasm32"))]
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "subject hint is an optional UI cache; authoritative state is in the store"
                )]
                let _ = save_subject_hint(Path::new(&dir), subj);
            }
            #[cfg(target_arch = "wasm32")]
            if save_subject_hint(&dir, subj).unwrap_or(false) {
                flush_if_web_for_handle(&dir, &handle).await?;
            }
            if !has_recorded_subject(node_id, subj)? {
                record_bound_identity(node_id, subj).await?;
                mark_recorded_subject(node_id, subj)?;
            }
        }
        let addrs = collect_endpoint_addrs(&handle, false).await;
        Ok(NodeStatus {
            node_id,
            store_hex: hex::encode(status.store.as_bytes()),
            lock_state: map_lock_state(status.lock_state),
            user_hex: status.subject.map(|s| hex::encode(s.user.as_bytes())),
            device_hex: status.subject.map(|s| hex::encode(s.device.as_bytes())),
            endpoint_hex: hex::encode(handle.endpoint_id().as_bytes()),
            addrs,
        })
    })
    .await
}

pub async fn list_domain_sync_progress(
    node_id: u64,
) -> Result<Vec<DomainSyncProgressInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let entries = handle
            .domain_sync_progress()
            .map_err(|e| ClientError::from_runtime("domain sync progress", &e))?;
        Ok(entries
            .into_iter()
            .map(|p| DomainSyncProgressInfo {
                domain_hex: hex::encode(p.domain.as_bytes()),
                phase: map_sync_phase(p.phase),
                meta_done: p.meta_done,
                meta_total: p.meta_total,
                files_done: p.files_done,
                files_total: p.files_total,
                bytes_done: p.bytes_done,
                bytes_total: p.bytes_total,
            })
            .collect())
    })
    .await
}

pub async fn trigger_sync(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        handle
            .sync_now()
            .map_err(|e| ClientError::from_runtime("trigger sync", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn latest_cursor(node_id: u64) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        Ok(handle
            .latest_committed_cursor()
            .await
            .map_err(|e| ClientError::from_runtime("latest cursor", &e))?
            .0)
    })
    .await
}

pub fn subscribe_events(
    node_id: u64,
    cursor: u64,
    mut on_batch: impl FnMut(WatchBatch) -> bool + Send + 'static,
) -> Result<(), ClientError> {
    let (handle, pm, service_bus) = get_node_event_parts(node_id)?;
    let task_fut = async move {
        let mut cur = RuntimeCursor(cursor);
        let mut local_rx = service_bus.subscribe_local_events();
        loop {
            enum NextEventPoll {
                Runtime(Result<ObservationBatch, RuntimeError>),
                Local(Result<ServiceEvent, tokio::sync::broadcast::error::RecvError>),
            }

            let next = tokio::select! {
                res = handle.wait_for_events(ObserveScope::All, cur) => NextEventPoll::Runtime(res),
                res = local_rx.recv() => NextEventPoll::Local(res),
            };

            match next {
                NextEventPoll::Local(Ok(first)) => {
                    let mut service_events = vec![first];
                    while service_events.len() < 128 {
                        match local_rx.try_recv() {
                            Ok(ev) => service_events.push(ev),
                            Err(_) => break,
                        }
                    }
                    let batch = WatchBatch {
                        events: Vec::new(),
                        service_events,
                        next_cursor: cur.0,
                        lagged: false,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextEventPoll::Local(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    continue;
                }
                NextEventPoll::Local(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                    break;
                }
                NextEventPoll::Runtime(Ok(ObservationBatch::Events {
                    events,
                    next_cursor,
                })) => {
                    cur = next_cursor;
                    let mut service_events = Vec::new();
                    let mut vfs_trigger_domains = std::collections::BTreeSet::new();
                    let mut vfs_trigger_spaces = std::collections::BTreeSet::new();

                    for se in &events {
                        match &se.event {
                            ProductEvent::MemberChannelMessageReceived {
                                parent_domain,
                                app_id,
                                channel,
                                sender_subject,
                                payload,
                            } => {
                                let targets = service_bus.matching_member_channel_targets(
                                    *parent_domain,
                                    app_id,
                                    &pm,
                                );
                                if !targets.is_empty() {
                                    let event_json = serde_json::json!({
                                        "appId": app_id,
                                        "channel": channel,
                                        "senderUserHex": hex::encode(sender_subject.user.as_bytes()),
                                        "senderDeviceHex": hex::encode(sender_subject.device.as_bytes()),
                                    })
                                    .to_string();
                                    for target in targets {
                                        service_events.push(ServiceEvent {
                                            pid: target.pid,
                                            connection_id: target.connection_id,
                                            service_id: target.service_id,
                                            event_json: event_json.clone(),
                                            binary_payload: Some(payload.clone()),
                                        });
                                    }
                                }
                            }
                            ProductEvent::RealtimeDeltaReceived {
                                target,
                                author,
                                update,
                            } => {
                                let targets =
                                    service_bus.matching_realtime_targets(*target, &pm).await;
                                if !targets.is_empty() {
                                    let domain_hex = hex::encode(target.domain.as_bytes());
                                    let resource_hex = hex::encode(target.resource.as_bytes());
                                    let sender_user_hex = hex::encode(author.user.as_bytes());
                                    let sender_device_hex = hex::encode(author.device.as_bytes());
                                    for (conn, path) in targets {
                                        let event_json = serde_json::json!({
                                            "kind": "delta",
                                            "path": path,
                                            "domainHex": domain_hex,
                                            "resourceHex": resource_hex,
                                            "senderUserHex": sender_user_hex,
                                            "senderDeviceHex": sender_device_hex,
                                        })
                                        .to_string();
                                        service_events.push(ServiceEvent {
                                            pid: conn.pid,
                                            connection_id: conn.connection_id,
                                            service_id: conn.service_id,
                                            event_json,
                                            binary_payload: Some(update.clone()),
                                        });
                                    }
                                }
                            }
                            ProductEvent::RealtimePresenceReceived {
                                target,
                                author,
                                cursor,
                                selection_end,
                                status,
                            } => {
                                let targets =
                                    service_bus.matching_realtime_targets(*target, &pm).await;
                                if !targets.is_empty() {
                                    let domain_hex = hex::encode(target.domain.as_bytes());
                                    let resource_hex = hex::encode(target.resource.as_bytes());
                                    let sender_user_hex = hex::encode(author.user.as_bytes());
                                    let sender_device_hex = hex::encode(author.device.as_bytes());
                                    let bin =
                                        (!status.is_empty()).then(|| status.as_bytes().to_vec());
                                    for (conn, path) in targets {
                                        let event_json = serde_json::json!({
                                            "kind": "presence",
                                            "path": path,
                                            "domainHex": domain_hex,
                                            "resourceHex": resource_hex,
                                            "senderUserHex": sender_user_hex,
                                            "senderDeviceHex": sender_device_hex,
                                            "cursor": cursor,
                                            "selectionEnd": selection_end,
                                            "status": status,
                                        })
                                        .to_string();
                                        service_events.push(ServiceEvent {
                                            pid: conn.pid,
                                            connection_id: conn.connection_id,
                                            service_id: conn.service_id,
                                            event_json,
                                            binary_payload: bin.clone(),
                                        });
                                    }
                                }
                            }
                            ProductEvent::SpaceChanged { space, domain } => {
                                vfs_trigger_spaces.insert(*space);
                                let targets = service_bus.matching_event_bus_targets(
                                    *space,
                                    "sys.vfs.changed",
                                    None,
                                    &pm,
                                );
                                if !targets.is_empty() {
                                    let event_json = serde_json::json!({
                                        "topic": "sys.vfs.changed",
                                        "senderAppId": "kernel",
                                        "senderPid": 0,
                                        "spaceHex": hex::encode(space.as_bytes()),
                                        "publishedAtMs": now_epoch_ms(),
                                        "payload": {
                                            "kind": "spaceChanged",
                                            "domainHex": hex::encode(domain.as_bytes()),
                                        },
                                    })
                                    .to_string();
                                    for conn in targets {
                                        service_events.push(ServiceEvent {
                                            pid: conn.pid,
                                            connection_id: conn.connection_id,
                                            service_id: CAP_EVENT_BUS.to_owned(),
                                            event_json: event_json.clone(),
                                            binary_payload: None,
                                        });
                                    }
                                }
                            }
                            ProductEvent::ResourceUpdated { target, .. } => {
                                vfs_trigger_domains.insert(target.domain);
                                let targets = service_bus.matching_event_bus_targets_by_domain(
                                    target.domain,
                                    "sys.vfs.changed",
                                    &pm,
                                );
                                if !targets.is_empty() {
                                    let domain_hex = hex::encode(target.domain.as_bytes());
                                    let resource_hex = hex::encode(target.resource.as_bytes());
                                    let ts = now_epoch_ms();
                                    for conn in targets {
                                        let event_json = serde_json::json!({
                                            "topic": "sys.vfs.changed",
                                            "senderAppId": "kernel",
                                            "senderPid": 0,
                                            "spaceHex": hex::encode(conn.space.as_bytes()),
                                            "publishedAtMs": ts,
                                            "payload": {
                                                "kind": "resourceUpdated",
                                                "domainHex": domain_hex,
                                                "resourceHex": resource_hex,
                                            },
                                        })
                                        .to_string();
                                        service_events.push(ServiceEvent {
                                            pid: conn.pid,
                                            connection_id: conn.connection_id,
                                            service_id: CAP_EVENT_BUS.to_owned(),
                                            event_json,
                                            binary_payload: None,
                                        });
                                    }
                                }
                            }
                            _ => {}
                        }
                    }

                    if !vfs_trigger_domains.is_empty()
                        && let Ok(spaces) = handle.list_spaces_committed().await
                    {
                        for sp in spaces {
                            if vfs_trigger_domains.contains(&sp.default_domain) {
                                vfs_trigger_spaces.insert(sp.space);
                            }
                        }
                    }
                    for space in vfs_trigger_spaces {
                        if let Ok(matches) = pm.resolve_matching_vfs_triggers(space, None).await {
                            for m in matches {
                                if matches!(m.unit_kind, UnitKind::Service | UnitKind::Oneshot)
                                    && m.activation == UnitActivation::OnDemand
                                {
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "background VFS trigger activation is best-effort during event dispatch"
                                    )]
                                    let _ = pm
                                        .ensure_service_unit_running(
                                            space,
                                            m.source_space_hex.as_deref(),
                                            &m.app_id,
                                            &m.unit_id,
                                        )
                                        .await;
                                }
                            }
                        }
                    }

                    let batch = WatchBatch {
                        events: events.iter().map(map_event).collect(),
                        service_events,
                        next_cursor: next_cursor.0,
                        lagged: false,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextEventPoll::Runtime(Ok(ObservationBatch::Lagged { resumed_at, .. })) => {
                    cur = resumed_at;
                    let batch = WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        next_cursor: resumed_at.0,
                        lagged: true,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextEventPoll::Runtime(Err(RuntimeError::Shutdown)) => break,
                NextEventPoll::Runtime(Err(err)) => {
                    let _ = on_batch(WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        next_cursor: cur.0,
                        lagged: false,
                        fault: Some(ClientError::from_runtime("event stream", &err)),
                    });
                    break;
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

pub async fn lock_node(node_id: u64) -> Result<LockState, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, vfs_apps, streaming) = get_node_streaming(node_id)?;
        streaming.abort_all(&handle).await;
        let lock_state = handle
            .lock()
            .map_err(|e| ClientError::from_runtime("lock node", &e))?;
        vfs_apps.invalidate_all();
        if let Ok(service_bus) = get_node_service_bus(node_id) {
            service_bus.clear();
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(shell_state) = get_node_shell_state(node_id) {
            shell_state.clear().await;
        }
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_lock_state(lock_state))
    })
    .await
}
