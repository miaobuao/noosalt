use crdt_doc::DocEdit;
use peer_runtime::RuntimeHandle;
use peer_workflows::product::DirectoryListing;
use protocol_types::{
    EntryId, EntryName, FileImportId, OperationId, ResourceId, ResourceKind, ResourceRef, SpaceId,
};
use space_vfs::VfsPath;

use super::helpers::{
    doc_state_info, from_model_write_policy, map_mounts, map_vfs_error, map_vfs_kind,
    map_vfs_write_policy, parse_hex_32, parse_resource_ref, rand_32,
};
use super::state::{
    HostObjects, HostRepo, NodeDirectory, flush_if_web_for_handle, get_node, get_node_vfs,
    run_on_runtime,
};
use crate::error::{ClientError, ClientErrorCode, is_missing_object};
use crate::model::*;

async fn resolve_directory(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    space: SpaceId,
    segments: &[String],
) -> Result<ResourceRef, ClientError> {
    let mut current = space.root_ref();
    for seg in segments {
        let listing: DirectoryListing = handle
            .list_directory_committed(current)
            .await
            .map_err(|e| ClientError::from_runtime("list directory", &e))?;
        let matches: Vec<_> = listing
            .entries
            .into_iter()
            .filter(|e| !e.is_removed() && e.names.iter().any(|n| n.name.as_str() == seg))
            .collect();
        match matches.len() {
            0 => {
                return Err(ClientError::not_found(format!(
                    "directory not found: {seg}"
                )));
            }
            1 => current = matches[0].target,
            _ => {
                return Err(ClientError::new(
                    ClientErrorCode::Conflict,
                    format!("conflicting directory entries named '{seg}'"),
                ));
            }
        }
    }
    Ok(current)
}

fn map_directory_listing(listing: DirectoryListing) -> Vec<DirectoryEntryInfo> {
    let mut out = Vec::new();
    for entry in listing.entries {
        if entry.is_removed() {
            continue;
        }
        let name = entry
            .names
            .first()
            .map(|n| n.name.as_str().to_owned())
            .unwrap_or_else(|| hex::encode(entry.id.as_bytes()));
        let kind = match entry.kind {
            Some(ResourceKind::Directory) => EntryKind::Directory,
            Some(ResourceKind::File) => EntryKind::File,
            None => EntryKind::Unknown,
        };
        out.push(DirectoryEntryInfo {
            entry_hex: hex::encode(entry.id.as_bytes()),
            name,
            kind,
            domain_hex: hex::encode(entry.target.domain.as_bytes()),
            resource_hex: hex::encode(entry.target.resource.as_bytes()),
        });
    }
    out
}

fn find_live_entry_id(listing: &DirectoryListing, entry_id: EntryId) -> Option<ResourceRef> {
    listing
        .entries
        .iter()
        .find(|e| !e.is_removed() && e.id == entry_id)
        .map(|e| e.target)
}

async fn list_directory_inner(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    dir_ref: ResourceRef,
) -> Result<Vec<DirectoryEntryInfo>, ClientError> {
    let listing = handle
        .list_directory_committed(dir_ref)
        .await
        .map_err(|e| ClientError::from_runtime("list directory", &e))?;
    Ok(map_directory_listing(listing))
}

async fn create_directory_inner(
    dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    parent: ResourceRef,
    name: String,
) -> Result<DirectoryEntryInfo, ClientError> {
    let entry_name = EntryName::new(&name)
        .map_err(|e| ClientError::invalid_input(format!("invalid folder name: {e}")))?;
    let listing = handle
        .list_directory_committed(parent)
        .await
        .map_err(|e| ClientError::from_runtime("list directory", &e))?;
    if listing.entries.iter().any(|e| {
        !e.is_removed()
            && e.names
                .iter()
                .any(|n| n.name.as_str() == entry_name.as_str())
    }) {
        return Err(ClientError::already_exists(format!(
            "an entry named '{}' already exists",
            entry_name.as_str()
        )));
    }
    let child = ResourceRef {
        domain: parent.domain,
        resource: ResourceId::from_bytes(rand_32()?),
    };
    let (entry_id, _, _) = handle
        .create_mounted_directory(
            OperationId::from_bytes(rand_32()?),
            OperationId::from_bytes(rand_32()?),
            parent,
            entry_name,
            child,
        )
        .map_err(|e| ClientError::from_runtime("create directory", &e))?;
    flush_if_web_for_handle(dir, handle).await?;
    Ok(DirectoryEntryInfo {
        entry_hex: hex::encode(entry_id.as_bytes()),
        name,
        kind: EntryKind::Directory,
        domain_hex: hex::encode(child.domain.as_bytes()),
        resource_hex: hex::encode(child.resource.as_bytes()),
    })
}

async fn rename_entry_inner(
    dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    parent: ResourceRef,
    entry_id: EntryId,
    new_name: String,
) -> Result<(), ClientError> {
    let target_name = EntryName::new(&new_name)
        .map_err(|e| ClientError::invalid_input(format!("invalid entry name: {e}")))?;
    let listing = handle
        .list_directory_committed(parent)
        .await
        .map_err(|e| ClientError::from_runtime("list directory", &e))?;
    if find_live_entry_id(&listing, entry_id).is_none() {
        return Err(ClientError::not_found("entry not found in directory"));
    }
    if listing.entries.iter().any(|e| {
        !e.is_removed()
            && e.id != entry_id
            && e.names
                .iter()
                .any(|n| n.name.as_str() == target_name.as_str())
    }) {
        return Err(ClientError::already_exists(format!(
            "an entry named '{}' already exists",
            target_name.as_str()
        )));
    }
    handle
        .rename_directory_entry(
            OperationId::from_bytes(rand_32()?),
            parent,
            entry_id,
            target_name,
        )
        .map_err(|e| ClientError::from_runtime("rename entry", &e))?;
    flush_if_web_for_handle(dir, handle).await?;
    Ok(())
}

async fn remove_entry_inner(
    dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    parent: ResourceRef,
    entry_id: EntryId,
) -> Result<(), ClientError> {
    handle
        .remove_directory_entry(OperationId::from_bytes(rand_32()?), parent, entry_id)
        .map_err(|e| ClientError::from_runtime("remove entry", &e))?;
    flush_if_web_for_handle(dir, handle).await?;
    Ok(())
}

async fn save_file_inner(
    dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    target: ResourceRef,
    data: Vec<u8>,
) -> Result<FileSaved, ClientError> {
    let import = FileImportId::from_bytes(rand_32()?);
    let history = handle
        .list_file_history_committed(target)
        .await
        .map_err(|e| ClientError::from_runtime("inspect file history", &e))?;
    let base = history
        .current
        .ok_or_else(|| ClientError::invalid_input("target is not a file with an active version"))?;
    let receipt = handle
        .save_file_committed(import, target, base, &data)
        .await
        .map_err(|e| ClientError::from_runtime("save file", &e))?;
    flush_if_web_for_handle(dir, handle).await?;
    Ok(FileSaved {
        domain_hex: hex::encode(receipt.target.domain.as_bytes()),
        resource_hex: hex::encode(receipt.target.resource.as_bytes()),
        version_hex: hex::encode(receipt.version.fact_id().object_id().as_bytes()),
        total_length: receipt.total_length,
    })
}

async fn write_file_inner(
    dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    parent: ResourceRef,
    name: String,
    data: Vec<u8>,
) -> Result<FileSaved, ClientError> {
    let entry_name = EntryName::new(&name)
        .map_err(|e| ClientError::invalid_input(format!("invalid file name: {e}")))?;
    let listing = handle
        .list_directory_committed(parent)
        .await
        .map_err(|e| ClientError::from_runtime("list directory", &e))?;

    let matches: Vec<_> = listing
        .entries
        .into_iter()
        .filter(|e| {
            !e.is_removed()
                && e.names
                    .iter()
                    .any(|n| n.name.as_str() == entry_name.as_str())
        })
        .collect();
    if matches.len() > 1 {
        return Err(ClientError::new(
            ClientErrorCode::Conflict,
            format!(
                "multiple entries named '{}' exist; address by resource ref or rename first",
                entry_name.as_str()
            ),
        ));
    }
    if let Some(existing) = matches.into_iter().next() {
        return match existing.kind {
            Some(ResourceKind::File) => save_file_inner(dir, handle, existing.target, data).await,
            Some(ResourceKind::Directory) => Err(ClientError::already_exists(format!(
                "a directory named '{}' already exists",
                entry_name.as_str()
            ))),
            None => Err(ClientError::new(
                ClientErrorCode::Conflict,
                format!("entry '{}' metadata is not yet synced", entry_name.as_str()),
            )),
        };
    }

    let import = FileImportId::from_bytes(rand_32()?);
    let target = ResourceRef {
        domain: parent.domain,
        resource: ResourceId::from_bytes(rand_32()?),
    };
    let (receipt, _, _) = handle
        .create_mounted_file(
            import,
            OperationId::from_bytes(rand_32()?),
            parent,
            entry_name,
            target,
            &data,
        )
        .map_err(|e| ClientError::from_runtime("create file", &e))?;
    flush_if_web_for_handle(dir, handle).await?;
    Ok(FileSaved {
        domain_hex: hex::encode(receipt.target.domain.as_bytes()),
        resource_hex: hex::encode(receipt.target.resource.as_bytes()),
        version_hex: hex::encode(receipt.version.fact_id().object_id().as_bytes()),
        total_length: receipt.total_length,
    })
}

pub async fn list_directory_by_ref(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
) -> Result<Vec<DirectoryEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let dir_ref = parse_resource_ref(&domain_hex, &resource_hex)?;
        list_directory_inner(&handle, dir_ref).await
    })
    .await
}

pub async fn list_directory(
    node_id: u64,
    space_hex: String,
    path_segments: Vec<String>,
) -> Result<Vec<DirectoryEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let dir_ref = resolve_directory(&handle, space, &path_segments).await?;
        list_directory_inner(&handle, dir_ref).await
    })
    .await
}

pub async fn create_directory_in(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    name: String,
) -> Result<DirectoryEntryInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let parent = parse_resource_ref(&domain_hex, &resource_hex)?;
        create_directory_inner(&dir, &handle, parent, name).await
    })
    .await
}

pub async fn create_directory(
    node_id: u64,
    space_hex: String,
    parent_segments: Vec<String>,
    name: String,
) -> Result<DirectoryEntryInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let parent = resolve_directory(&handle, space, &parent_segments).await?;
        create_directory_inner(&dir, &handle, parent, name).await
    })
    .await
}

pub async fn rename_entry_in(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    entry_hex: String,
    new_name: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let parent = parse_resource_ref(&domain_hex, &resource_hex)?;
        let entry_id = EntryId::from_bytes(parse_hex_32(&entry_hex, "entry")?);
        rename_entry_inner(&dir, &handle, parent, entry_id, new_name).await
    })
    .await
}

pub async fn rename_entry(
    node_id: u64,
    space_hex: String,
    parent_segments: Vec<String>,
    entry_hex: String,
    new_name: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let parent = resolve_directory(&handle, space, &parent_segments).await?;
        let entry_id = EntryId::from_bytes(parse_hex_32(&entry_hex, "entry")?);
        rename_entry_inner(&dir, &handle, parent, entry_id, new_name).await
    })
    .await
}

pub async fn remove_entry_in(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    entry_hex: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let parent = parse_resource_ref(&domain_hex, &resource_hex)?;
        let entry_id = EntryId::from_bytes(parse_hex_32(&entry_hex, "entry")?);
        remove_entry_inner(&dir, &handle, parent, entry_id).await
    })
    .await
}

pub async fn remove_entry(
    node_id: u64,
    space_hex: String,
    parent_segments: Vec<String>,
    entry_hex: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let parent = resolve_directory(&handle, space, &parent_segments).await?;
        let entry_id = EntryId::from_bytes(parse_hex_32(&entry_hex, "entry")?);
        remove_entry_inner(&dir, &handle, parent, entry_id).await
    })
    .await
}

pub async fn write_file_in(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    name: String,
    data: Vec<u8>,
) -> Result<FileSaved, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let parent = parse_resource_ref(&domain_hex, &resource_hex)?;
        write_file_inner(&dir, &handle, parent, name, data).await
    })
    .await
}

pub async fn save_file_bytes(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    data: Vec<u8>,
) -> Result<FileSaved, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let target = parse_resource_ref(&domain_hex, &resource_hex)?;
        save_file_inner(&dir, &handle, target, data).await
    })
    .await
}

pub async fn put_file_bytes(
    node_id: u64,
    space_hex: String,
    parent_segments: Vec<String>,
    name: String,
    data: Vec<u8>,
) -> Result<FileSaved, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let parent = resolve_directory(&handle, space, &parent_segments).await?;
        write_file_inner(&dir, &handle, parent, name, data).await
    })
    .await
}

pub async fn read_file_bytes(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
) -> Result<FileContent, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let target = parse_resource_ref(&domain_hex, &resource_hex)?;
        let res = match handle.read_file_committed(target).await {
            Ok(res) => res,
            Err(err) => {
                if is_missing_object(&err)
                    && let Ok(history) = handle.list_file_history_committed(target).await
                {
                    let mut fallback = None;
                    for v in history.versions.iter().rev() {
                        if let Ok(read) =
                            handle.read_file_version_committed(target, v.version).await
                        {
                            fallback = Some(read);
                            break;
                        }
                    }
                    match fallback {
                        Some(res) => res,
                        None => return Err(ClientError::from_runtime("read file", &err)),
                    }
                } else {
                    return Err(ClientError::from_runtime("read file", &err));
                }
            }
        };
        Ok(FileContent {
            domain_hex: hex::encode(res.target.domain.as_bytes()),
            resource_hex: hex::encode(res.target.resource.as_bytes()),
            version_hex: hex::encode(res.version.fact_id().object_id().as_bytes()),
            total_length: res.total_length,
            bytes: res.bytes,
        })
    })
    .await
}

pub async fn file_history(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
) -> Result<Vec<FileVersionInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let target = parse_resource_ref(&domain_hex, &resource_hex)?;
        let listing = handle
            .list_file_history_committed(target)
            .await
            .map_err(|e| ClientError::from_runtime("list file history", &e))?;
        Ok(listing
            .versions
            .into_iter()
            .map(|v| FileVersionInfo {
                version_hex: hex::encode(v.version.fact_id().object_id().as_bytes()),
                author_user_hex: hex::encode(v.author.user.as_bytes()),
                author_device_hex: hex::encode(v.author.device.as_bytes()),
                total_length: v.total_length,
                parent_count: v.parents.as_slice().len() as u64,
            })
            .collect())
    })
    .await
}

fn resolve_proc_namespace(
    proc_ref: &space_apps::AppProcess<HostRepo, HostObjects>,
    shell_scoped: bool,
) -> Result<std::sync::Arc<space_vfs::Namespace>, ClientError> {
    if shell_scoped {
        proc_ref
            .fork_shell_namespace()
            .map_err(|e| map_vfs_error("shell fork namespace", e))
    } else {
        Ok(std::sync::Arc::clone(&proc_ref.namespace))
    }
}

pub async fn vfs_stat(node_id: u64, pid: u64, path: String) -> Result<VfsStatInfo, ClientError> {
    vfs_stat_scoped(node_id, pid, path, false).await
}

pub async fn vfs_stat_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    shell_scoped: bool,
) -> Result<VfsStatInfo, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs stat pid", e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs stat path", e))?;
        let st = ns
            .stat(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs stat", e))?;
        Ok(VfsStatInfo {
            path: st.path.as_str().to_owned(),
            kind: map_vfs_kind(st.kind),
            size: st.size,
            readonly: st.readonly,
            version_hex: st.version_hex,
            resource_hex: st.resource_hex,
            entry_hex: st.entry_hex,
            write_policy: st.write_policy.map(map_vfs_write_policy),
            creator_user_hex: st.creator_user_hex,
        })
    })
    .await
}

pub async fn vfs_readdir(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<VfsDirEntryInfo>, ClientError> {
    vfs_readdir_scoped(node_id, pid, path, false).await
}

pub async fn vfs_readdir_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    shell_scoped: bool,
) -> Result<Vec<VfsDirEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs readdir pid", e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs readdir path", e))?;
        let items = ns
            .readdir(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs readdir", e))?;
        Ok(items
            .into_iter()
            .map(|e| VfsDirEntryInfo {
                name: e.name,
                kind: map_vfs_kind(e.kind),
                size: e.size,
                readonly: e.readonly,
                resource_hex: e.resource_hex,
                entry_hex: e.entry_hex,
                write_policy: e.write_policy.map(map_vfs_write_policy),
                creator_user_hex: e.creator_user_hex,
            })
            .collect())
    })
    .await
}

pub async fn vfs_read(node_id: u64, pid: u64, path: String) -> Result<Vec<u8>, ClientError> {
    vfs_read_scoped(node_id, pid, path, false).await
}

pub async fn vfs_read_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    shell_scoped: bool,
) -> Result<Vec<u8>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs read pid", e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs read path", e))?;
        ns.read(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs read", e))
    })
    .await
}

pub async fn vfs_write(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
) -> Result<(), ClientError> {
    vfs_write_scoped(node_id, pid, path, data, false).await
}

pub async fn vfs_write_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    shell_scoped: bool,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs write pid", e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs write path", e))?;
        ns.write(&vfs_path, &data)
            .await
            .map_err(|e| map_vfs_error("vfs write", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn vfs_write_with_policy(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    write_policy: VfsWritePolicy,
) -> Result<(), ClientError> {
    vfs_write_with_policy_scoped(node_id, pid, path, data, write_policy, false).await
}

pub async fn vfs_write_with_policy_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    write_policy: VfsWritePolicy,
    shell_scoped: bool,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs write_with_policy pid", e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs write_with_policy path", e))?;
        ns.write_with_policy(&vfs_path, &data, from_model_write_policy(write_policy))
            .await
            .map_err(|e| map_vfs_error("vfs write_with_policy", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn vfs_mkdir(
    node_id: u64,
    pid: u64,
    path: String,
    write_policy: Option<VfsWritePolicy>,
) -> Result<(), ClientError> {
    vfs_mkdir_scoped(node_id, pid, path, write_policy, false).await
}

pub async fn vfs_mkdir_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    write_policy: Option<VfsWritePolicy>,
    shell_scoped: bool,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs mkdir pid", e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs mkdir path", e))?;
        match write_policy {
            Some(policy) => ns
                .mkdir_with_policy(&vfs_path, from_model_write_policy(policy))
                .await
                .map_err(|e| map_vfs_error("vfs mkdir", e))?,
            None => ns
                .mkdir(&vfs_path)
                .await
                .map_err(|e| map_vfs_error("vfs mkdir", e))?,
        }
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn vfs_remove(node_id: u64, pid: u64, path: String) -> Result<(), ClientError> {
    vfs_remove_scoped(node_id, pid, path, false).await
}

pub async fn vfs_remove_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    shell_scoped: bool,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs remove pid", e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs remove path", e))?;
        ns.remove(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs remove", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn vfs_rename(
    node_id: u64,
    pid: u64,
    from: String,
    to: String,
) -> Result<(), ClientError> {
    vfs_rename_scoped(node_id, pid, from, to, false).await
}

pub async fn vfs_rename_scoped(
    node_id: u64,
    pid: u64,
    from: String,
    to: String,
    shell_scoped: bool,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs rename pid", e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let from_path = VfsPath::parse(&from).map_err(|e| map_vfs_error("vfs rename from", e))?;
        let to_path = VfsPath::parse(&to).map_err(|e| map_vfs_error("vfs rename to", e))?;
        ns.rename(&from_path, &to_path)
            .await
            .map_err(|e| map_vfs_error("vfs rename", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn vfs_open(
    node_id: u64,
    pid: u64,
    path: String,
    writable: bool,
) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs open pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs open path", e))?;
        proc_ref
            .vfs_open_handle(&vfs_path, writable)
            .await
            .map_err(|e| map_vfs_error("vfs open", e))
    })
    .await
}

pub async fn vfs_read_range(
    node_id: u64,
    pid: u64,
    handle_id: u64,
    offset: u64,
    len: u64,
) -> Result<VfsReadChunkInfo, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs read range pid", e))?;
        let chunk = proc_ref
            .vfs_read_handle_range(handle_id, offset, len)
            .await
            .map_err(|e| map_vfs_error("vfs read range", e))?;
        Ok(VfsReadChunkInfo {
            data: chunk.data,
            total_size: chunk.total_size,
            eof: chunk.eof,
        })
    })
    .await
}

pub async fn vfs_write_cas(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    expected_version_hex: Option<String>,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs write cas pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs write cas path", e))?;
        let version = proc_ref
            .vfs_write_cas(&vfs_path, &data, expected_version_hex.as_deref())
            .await
            .map_err(|e| map_vfs_error("vfs write cas", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(version)
    })
    .await
}

pub async fn vfs_close(node_id: u64, pid: u64, handle_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs close pid", e))?;
        proc_ref
            .vfs_close_handle(handle_id)
            .map_err(|e| map_vfs_error("vfs close", e))
    })
    .await
}

pub async fn vfs_read_tips(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<VfsFileTipInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs read tips pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs read tips path", e))?;
        let tips = proc_ref
            .read_tips(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs read tips", e))?;
        Ok(tips
            .into_iter()
            .map(|t| VfsFileTipInfo {
                version_hex: t.version_hex,
                size: t.size,
            })
            .collect())
    })
    .await
}

pub async fn vfs_read_version(
    node_id: u64,
    pid: u64,
    path: String,
    version_hex: String,
) -> Result<Vec<u8>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs read version pid", e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs read version path", e))?;
        proc_ref
            .read_version(&vfs_path, &version_hex)
            .await
            .map_err(|e| map_vfs_error("vfs read version", e))
    })
    .await
}

pub async fn vfs_merge_write(
    node_id: u64,
    pid: u64,
    path: String,
    parent_version_hexes: Vec<String>,
    data: Vec<u8>,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs merge write pid", e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs merge write path", e))?;
        let version = proc_ref
            .merge_write(&vfs_path, &parent_version_hexes, &data)
            .await
            .map_err(|e| map_vfs_error("vfs merge write", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(version)
    })
    .await
}

pub async fn vfs_list_mounts(node_id: u64, pid: u64) -> Result<Vec<VfsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs mounts pid", e))?;
        let mounts = proc_ref
            .namespace
            .mounts()
            .map_err(|e| map_vfs_error("vfs mounts", e))?;
        Ok(map_mounts(mounts))
    })
    .await
}

pub async fn vfs_file_history(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<FileVersionInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs history pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs history path", e))?;
        let versions = proc_ref
            .file_history(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs history", e))?;
        Ok(versions
            .into_iter()
            .map(|v| FileVersionInfo {
                version_hex: v.version_hex,
                author_user_hex: v.author_user_hex,
                author_device_hex: v.author_device_hex,
                total_length: v.total_length,
                parent_count: v.parent_count,
            })
            .collect())
    })
    .await
}

pub async fn crdt_open(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<CrdtDocStateInfo, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("crdt open pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("crdt open path", e))?;
        let opened = proc_ref
            .open_crdt_doc(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("crdt open", e))?;
        doc_state_info(&opened.doc, opened.tips)
    })
    .await
}

pub async fn crdt_apply_edit(
    node_id: u64,
    pid: u64,
    path: String,
    edit_json: String,
) -> Result<CrdtDocStateInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("crdt edit pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("crdt edit path", e))?;
        let edit: DocEdit = serde_json::from_str(&edit_json)
            .map_err(|e| ClientError::invalid_input(format!("invalid crdt edit json: {e}")))?;
        let (doc, _target, tips) = proc_ref
            .apply_crdt_edit(&vfs_path, edit)
            .await
            .map_err(|e| map_vfs_error("crdt edit", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        doc_state_info(&doc, tips)
    })
    .await
}

pub async fn crdt_export_shallow_snapshot(
    node_id: u64,
    pid: u64,
    path: String,
    dest_path: String,
) -> Result<CrdtShallowExportInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("crdt shallow pid", e))?;
        let src_vfs = VfsPath::parse(&path).map_err(|e| map_vfs_error("crdt shallow src", e))?;
        let dst_vfs =
            VfsPath::parse(&dest_path).map_err(|e| map_vfs_error("crdt shallow dst", e))?;
        let (shallow_doc, bytes) = proc_ref
            .export_crdt_shallow_snapshot(&src_vfs, &dst_vfs)
            .await
            .map_err(|e| map_vfs_error("crdt shallow export", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        let state = doc_state_info(&shallow_doc, Vec::new())?;
        Ok(CrdtShallowExportInfo {
            dest_path,
            byte_len: bytes.len() as u64,
            state,
        })
    })
    .await
}

pub async fn crdt_export_clean_snapshot(
    node_id: u64,
    pid: u64,
    path: String,
    dest_path: String,
) -> Result<CrdtShallowExportInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("crdt clean pid", e))?;
        let src_vfs = VfsPath::parse(&path).map_err(|e| map_vfs_error("crdt clean src", e))?;
        let dst_vfs = VfsPath::parse(&dest_path).map_err(|e| map_vfs_error("crdt clean dst", e))?;
        let (clean_doc, bytes) = proc_ref
            .export_crdt_clean_snapshot(&src_vfs, &dst_vfs)
            .await
            .map_err(|e| map_vfs_error("crdt clean export", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        let state = doc_state_info(&clean_doc, Vec::new())?;
        Ok(CrdtShallowExportInfo {
            dest_path,
            byte_len: bytes.len() as u64,
            state,
        })
    })
    .await
}
