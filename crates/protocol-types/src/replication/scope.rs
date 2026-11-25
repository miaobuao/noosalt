use super::ReplicaBodySelection;
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::control::ControlScope;
use crate::{
    AccessDomainId, BackupId, DomainControlId, FactId, RecoveryTargetId, ResourceKind, ResourceRef,
    UserId,
};

/// An untrusted stream selection, never a view or a source-disclosure grant.
/// Exact originals do not require disclosure of the whole resource inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaMetadataScope {
    Inventory {
        target: ResourceRef,
        kind: ResourceKind,
    },
    Facts {
        target: ResourceRef,
    },
}

impl ReplicaMetadataScope {
    pub const ENCODED_LEN: usize = 73;

    pub fn target(self) -> ResourceRef {
        match self {
            Self::Inventory { target, .. } | Self::Facts { target } => target,
        }
    }
}

/// Fix one resource, exact version and explicit object selection. A decoded
/// scope contains no root descriptor, key, caller or qualification credential.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicaBodyScope {
    pub target: ResourceRef,
    pub version: FactId,
    pub selection: ReplicaBodySelection,
}

/// One exact untrusted proof query. The reply uses the existing resource-seal
/// proof encoding and conveys neither metadata acceptance nor completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplicaResourceSealScope {
    pub target: ResourceRef,
    pub control: DomainControlId,
}

/// Fix one recovery destination and one backup ID on a live device connection.
/// Decoding grants neither custody approval, read permission, nor space access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplicaCustodyScope {
    pub destination: RecoveryTargetId,
    pub backup: BackupId,
}

impl ReplicaCustodyScope {
    pub const ENCODED_LEN: usize = 71;
}

/// All replication streams share one dispatch header and one accepting path.
/// A user-control stream has no caller-supplied user or resource scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaStreamScope {
    Metadata(ReplicaMetadataScope),
    Body(ReplicaBodyScope),
    UserControl,
    DomainControl(AccessDomainId),
    DomainUserControl {
        domain: AccessDomainId,
        user: UserId,
    },
    ResourceSeal(ReplicaResourceSealScope),
    Custody(ReplicaCustodyScope),
    DomainSeal(AccessDomainId),
    ManagementRequest(ControlScope),
    UserCatalog(UserId),
    DomainCatalog(AccessDomainId),
    KeyShard(AccessDomainId),
    DomainSync(AccessDomainId),
    BlindDepot,
    MemberChannel,
    RealtimeCrdt(ResourceRef),
    PeerCaps,
}

impl ReplicaStreamScope {
    /// The largest header contains two full-width unsigned range endpoints.
    pub const MAX_ENCODED_LEN: usize = 127;
}

impl WireValue for ReplicaStreamScope {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Metadata(scope) => scope.encode(encoder),
            Self::Body(scope) => scope.encode(encoder),
            Self::UserControl => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                encoder.null();
                encoder.null();
            }
            Self::DomainControl(domain) => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                domain.encode(encoder);
                encoder.null();
            }
            Self::DomainUserControl { domain, user } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
                domain.encode(encoder);
                user.encode(encoder);
            }
            Self::ResourceSeal(scope) => scope.encode(encoder),
            Self::Custody(scope) => scope.encode(encoder),
            Self::DomainSeal(domain) => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(8);
                domain.encode(encoder);
                encoder.null();
            }
            Self::ManagementRequest(scope) => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(9);
                scope.encode(encoder);
                encoder.null();
            }
            Self::UserCatalog(user) => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(10);
                user.encode(encoder);
                encoder.null();
            }
            Self::DomainCatalog(domain) => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(11);
                domain.encode(encoder);
                encoder.null();
            }
            Self::KeyShard(domain) => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(12);
                domain.encode(encoder);
                encoder.null();
            }
            Self::DomainSync(domain) => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(13);
                domain.encode(encoder);
                encoder.null();
            }
            Self::BlindDepot => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(14);
                encoder.null();
                encoder.null();
            }
            Self::MemberChannel => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(15);
                encoder.null();
                encoder.null();
            }
            Self::RealtimeCrdt(target) => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(16);
                target.encode(encoder);
                encoder.null();
            }
            Self::PeerCaps => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(17);
                encoder.null();
                encoder.null();
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match tag {
            0 => Ok(Self::Metadata(ReplicaMetadataScope::Inventory {
                target: ResourceRef::decode(decoder)?,
                kind: ResourceKind::decode(decoder)?,
            })),
            1 => {
                let target = ResourceRef::decode(decoder)?;
                decoder.null()?;
                Ok(Self::Metadata(ReplicaMetadataScope::Facts { target }))
            }
            2 => {
                let target = ResourceRef::decode(decoder)?;
                decoder.array(2)?;
                Ok(Self::Body(ReplicaBodyScope {
                    target,
                    version: FactId::decode(decoder)?,
                    selection: ReplicaBodySelection::decode(decoder)?,
                }))
            }
            3 => {
                decoder.null()?;
                decoder.null()?;
                Ok(Self::UserControl)
            }
            4 => {
                let domain = AccessDomainId::decode(decoder)?;
                decoder.null()?;
                Ok(Self::DomainControl(domain))
            }
            5 => Ok(Self::DomainUserControl {
                domain: AccessDomainId::decode(decoder)?,
                user: UserId::decode(decoder)?,
            }),
            6 => Ok(Self::ResourceSeal(ReplicaResourceSealScope {
                target: ResourceRef::decode(decoder)?,
                control: DomainControlId::decode(decoder)?,
            })),
            7 => Ok(Self::Custody(ReplicaCustodyScope {
                destination: RecoveryTargetId::decode(decoder)?,
                backup: BackupId::decode(decoder)?,
            })),
            8 => {
                let domain = AccessDomainId::decode(decoder)?;
                decoder.null()?;
                Ok(Self::DomainSeal(domain))
            }
            9 => {
                let scope = ControlScope::decode(decoder)?;
                decoder.null()?;
                Ok(Self::ManagementRequest(scope))
            }
            10 => {
                let user = UserId::decode(decoder)?;
                decoder.null()?;
                Ok(Self::UserCatalog(user))
            }
            11 => {
                let domain = AccessDomainId::decode(decoder)?;
                decoder.null()?;
                Ok(Self::DomainCatalog(domain))
            }
            12 => {
                let domain = AccessDomainId::decode(decoder)?;
                decoder.null()?;
                Ok(Self::KeyShard(domain))
            }
            13 => {
                let domain = AccessDomainId::decode(decoder)?;
                decoder.null()?;
                Ok(Self::DomainSync(domain))
            }
            14 => {
                decoder.null()?;
                decoder.null()?;
                Ok(Self::BlindDepot)
            }
            15 => {
                decoder.null()?;
                decoder.null()?;
                Ok(Self::MemberChannel)
            }
            16 => {
                let target = ResourceRef::decode(decoder)?;
                decoder.null()?;
                Ok(Self::RealtimeCrdt(target))
            }
            17 => {
                decoder.null()?;
                decoder.null()?;
                Ok(Self::PeerCaps)
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for ReplicaMetadataScope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        match self {
            Self::Inventory { target, kind } => {
                encoder.unsigned(0);
                target.encode(encoder);
                kind.encode(encoder);
            }
            Self::Facts { target } => {
                encoder.unsigned(1);
                target.encode(encoder);
                encoder.null();
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match ReplicaStreamScope::decode(decoder)? {
            ReplicaStreamScope::Metadata(scope) => Ok(scope),
            ReplicaStreamScope::Body(_)
            | ReplicaStreamScope::UserControl
            | ReplicaStreamScope::DomainControl(_)
            | ReplicaStreamScope::DomainUserControl { .. }
            | ReplicaStreamScope::ResourceSeal(_)
            | ReplicaStreamScope::Custody(_)
            | ReplicaStreamScope::DomainSeal(_)
            | ReplicaStreamScope::ManagementRequest(_)
            | ReplicaStreamScope::UserCatalog(_)
            | ReplicaStreamScope::DomainCatalog(_)
            | ReplicaStreamScope::KeyShard(_)
            | ReplicaStreamScope::DomainSync(_)
            | ReplicaStreamScope::BlindDepot
            | ReplicaStreamScope::MemberChannel
            | ReplicaStreamScope::RealtimeCrdt(_)
            | ReplicaStreamScope::PeerCaps => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for ReplicaBodyScope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.unsigned(2);
        self.target.encode(encoder);
        encoder.array(2);
        self.version.encode(encoder);
        self.selection.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match ReplicaStreamScope::decode(decoder)? {
            ReplicaStreamScope::Body(scope) => Ok(scope),
            ReplicaStreamScope::Metadata(_)
            | ReplicaStreamScope::UserControl
            | ReplicaStreamScope::DomainControl(_)
            | ReplicaStreamScope::DomainUserControl { .. }
            | ReplicaStreamScope::ResourceSeal(_)
            | ReplicaStreamScope::Custody(_)
            | ReplicaStreamScope::DomainSeal(_)
            | ReplicaStreamScope::ManagementRequest(_)
            | ReplicaStreamScope::UserCatalog(_)
            | ReplicaStreamScope::DomainCatalog(_)
            | ReplicaStreamScope::KeyShard(_)
            | ReplicaStreamScope::DomainSync(_)
            | ReplicaStreamScope::BlindDepot
            | ReplicaStreamScope::MemberChannel
            | ReplicaStreamScope::RealtimeCrdt(_)
            | ReplicaStreamScope::PeerCaps => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for ReplicaResourceSealScope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.unsigned(6);
        self.target.encode(encoder);
        self.control.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match ReplicaStreamScope::decode(decoder)? {
            ReplicaStreamScope::ResourceSeal(scope) => Ok(scope),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for ReplicaCustodyScope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.unsigned(7);
        self.destination.encode(encoder);
        self.backup.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match ReplicaStreamScope::decode(decoder)? {
            ReplicaStreamScope::Custody(scope) => Ok(scope),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
