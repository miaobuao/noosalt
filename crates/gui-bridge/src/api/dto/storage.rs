use space_os::runtime_services::model;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageItemCategoryDto {
    File,
    ChatMedia,
}

impl From<model::StorageItemCategory> for StorageItemCategoryDto {
    fn from(v: model::StorageItemCategory) -> Self {
        match v {
            model::StorageItemCategory::File => Self::File,
            model::StorageItemCategory::ChatMedia => Self::ChatMedia,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LargeFileDto {
    pub space_hex: String,
    pub space_name: String,
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub category: StorageItemCategoryDto,
}

impl From<model::LargeFileInfo> for LargeFileDto {
    fn from(v: model::LargeFileInfo) -> Self {
        Self {
            space_hex: v.space_hex,
            space_name: v.space_name,
            path: v.path,
            file_name: v.file_name,
            size_bytes: v.size_bytes,
            category: v.category.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceStorageDto {
    pub space_hex: String,
    pub name: String,
    pub is_personal: bool,
    pub can_remove: bool,
    pub icon_data_url: Option<String>,
    pub total_bytes: u64,
    pub files_bytes: u64,
    pub chat_media_bytes: u64,
    pub other_bytes: u64,
    pub largest_files: Vec<LargeFileDto>,
}

impl From<model::SpaceStorageInfo> for SpaceStorageDto {
    fn from(v: model::SpaceStorageInfo) -> Self {
        Self {
            space_hex: v.space_hex,
            name: v.name,
            is_personal: v.is_personal,
            can_remove: v.can_remove,
            icon_data_url: v.icon_data_url,
            total_bytes: v.total_bytes,
            files_bytes: v.files_bytes,
            chat_media_bytes: v.chat_media_bytes,
            other_bytes: v.other_bytes,
            largest_files: v.largest_files.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageOverviewDto {
    pub total_used_bytes: u64,
    pub physical_blob_bytes: u64,
    pub quota_bytes: Option<u64>,
    pub available_disk_bytes: Option<u64>,
    pub files_bytes: u64,
    pub chat_media_bytes: u64,
    pub history_bytes: u64,
    pub reclaimable_bytes: u64,
    pub other_bytes: u64,
    pub reclaimable_chunk_count: u64,
    pub reclaim_blocked_pending_sync: bool,
    pub truncated: bool,
    pub large_file_threshold_bytes: u64,
    pub spaces: Vec<SpaceStorageDto>,
    pub largest_files: Vec<LargeFileDto>,
}

impl From<model::StorageOverview> for StorageOverviewDto {
    fn from(v: model::StorageOverview) -> Self {
        Self {
            total_used_bytes: v.total_used_bytes,
            physical_blob_bytes: v.physical_blob_bytes,
            quota_bytes: v.quota_bytes,
            available_disk_bytes: v.available_disk_bytes,
            files_bytes: v.files_bytes,
            chat_media_bytes: v.chat_media_bytes,
            history_bytes: v.history_bytes,
            reclaimable_bytes: v.reclaimable_bytes,
            other_bytes: v.other_bytes,
            reclaimable_chunk_count: v.reclaimable_chunk_count,
            reclaim_blocked_pending_sync: v.reclaim_blocked_pending_sync,
            truncated: v.truncated,
            large_file_threshold_bytes: v.large_file_threshold_bytes,
            spaces: v.spaces.into_iter().map(Into::into).collect(),
            largest_files: v.largest_files.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageReclaimResultDto {
    pub freed_bytes: u64,
    pub freed_chunks: u64,
    pub remaining_physical_bytes: u64,
    pub aborted_pending_deps: bool,
}

impl From<model::StorageReclaimResult> for StorageReclaimResultDto {
    fn from(v: model::StorageReclaimResult) -> Self {
        Self {
            freed_bytes: v.freed_bytes,
            freed_chunks: v.freed_chunks,
            remaining_physical_bytes: v.remaining_physical_bytes,
            aborted_pending_deps: v.aborted_pending_deps,
        }
    }
}
