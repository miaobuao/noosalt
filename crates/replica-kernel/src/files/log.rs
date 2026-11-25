use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use protocol_types::{
    AccessDomainId, CanonicalSet, FactId, LogEventRoot, MAX_INLINE_LOG_SEGMENT_BYTES,
    MAX_LOG_SEGMENT_PARENTS, MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES, PayloadCompressionV1,
    ProtocolProfileId, ResourceKind, ResourceRef, ResourceWritePolicy, StorageEpoch,
};

use crate::authority::Role;
use crate::{RuleError, Subject};

use super::{
    FileContentRef, OpenedResourceFact, ResourceHistory, ResourceHistoryBasis, ResourceMetadata,
};

/// Payload locator inside one immutable authored log segment fact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogBodyRef {
    Inline(Vec<u8>),
    External(FileContentRef),
}

impl LogBodyRef {
    pub fn external_content(&self) -> Option<&FileContentRef> {
        match self {
            Self::External(content) => Some(content),
            Self::Inline(_) => None,
        }
    }

    pub fn inline_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Inline(bytes) => Some(bytes),
            Self::External(_) => None,
        }
    }
}

impl WireValue for LogBodyRef {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::Inline(bytes) => {
                encoder.unsigned(0);
                encoder.bytes(bytes);
            }
            Self::External(content) => {
                encoder.unsigned(1);
                content.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => {
                let bytes = decoder.bytes()?;
                if bytes.is_empty() || bytes.len() > MAX_INLINE_LOG_SEGMENT_BYTES {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Inline(bytes.to_vec()))
            }
            1 => Ok(Self::External(FileContentRef::decode(decoder)?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Immutable authored segment payload inside one `AppendLog` resource fact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogSegment {
    pub storage_epoch: StorageEpoch,
    pub event_count: u32,
    pub event_root: LogEventRoot,
    pub compression: PayloadCompressionV1,
    pub body: LogBodyRef,
}

impl WireValue for LogSegment {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        self.storage_epoch.encode(encoder);
        encoder.unsigned(u64::from(self.event_count));
        self.event_root.encode(encoder);
        self.compression.encode(encoder);
        self.body.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        let storage_epoch = StorageEpoch::decode(decoder)?;
        let event_count =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
        if event_count == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let event_root = LogEventRoot::decode(decoder)?;
        let compression = PayloadCompressionV1::decode(decoder)?;
        let body = LogBodyRef::decode(decoder)?;
        Ok(Self {
            storage_epoch,
            event_count,
            event_root,
            compression,
            body,
        })
    }
}

/// Typed metadata carried by one `ResourceKind::AppendLog` fact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogFact {
    Initialize { write_policy: ResourceWritePolicy },
    AppendSegment(LogSegment),
}

impl WireValue for LogFact {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::Initialize { write_policy } => {
                encoder.unsigned(0);
                write_policy.encode(encoder);
            }
            Self::AppendSegment(segment) => {
                encoder.unsigned(1);
                segment.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Initialize {
                write_policy: ResourceWritePolicy::decode(decoder)?,
            }),
            1 => Ok(Self::AppendSegment(LogSegment::decode(decoder)?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Deterministic snapshot of eligible `AppendLog` facts, ordered from genesis
/// through causally ordered immutable segments.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LogHistory {
    genesis: Option<FactId>,
    facts: Vec<FactId>,
    segments: Vec<FactId>,
}

impl LogHistory {
    pub(crate) fn new(genesis: Option<FactId>, facts: Vec<FactId>, segments: Vec<FactId>) -> Self {
        Self {
            genesis,
            facts,
            segments,
        }
    }

    pub fn genesis(&self) -> Option<FactId> {
        self.genesis
    }

    pub fn facts(&self) -> &[FactId] {
        &self.facts
    }

    pub fn segments(&self) -> &[FactId] {
        &self.segments
    }
}

fn validate_segment_body(
    domain: AccessDomainId,
    parents: &CanonicalSet<FactId>,
    segment: &LogSegment,
) -> Result<(), RuleError> {
    if segment.event_count == 0 || parents.as_slice().len() > MAX_LOG_SEGMENT_PARENTS {
        return Err(RuleError::InvalidResourceMetadata);
    }
    match &segment.body {
        LogBodyRef::Inline(bytes) => {
            if bytes.is_empty() || bytes.len() > MAX_INLINE_LOG_SEGMENT_BYTES {
                return Err(RuleError::InvalidResourceMetadata);
            }
        }
        LogBodyRef::External(content) => {
            if content.domain() != domain
                || content.length() == 0
                || content.length() > MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES as u64
            {
                return Err(RuleError::InvalidResourceMetadata);
            }
        }
    }
    Ok(())
}

impl ResourceHistory {
    fn has_author_or_genesis_anchor(
        &self,
        parents: &CanonicalSet<FactId>,
        genesis: FactId,
        author: Subject,
    ) -> bool {
        parents.as_slice().iter().any(|parent| {
            *parent == genesis
                || self
                    .facts
                    .get(parent)
                    .is_some_and(|prev| prev.fact.body().author.subject == author)
        })
    }

    pub(super) fn validate_log(
        &self,
        fact: &OpenedResourceFact,
        genesis: FactId,
    ) -> Result<(), RuleError> {
        let body = fact.body();
        let ResourceMetadata::AppendLog(log_fact) = &body.metadata else {
            return Ok(());
        };
        if body.is_genesis() {
            return match log_fact {
                LogFact::Initialize { .. } => Ok(()),
                LogFact::AppendSegment(_) => Err(RuleError::InvalidResourceMetadata),
            };
        }
        let LogFact::AppendSegment(segment) = log_fact else {
            return Err(RuleError::InvalidResourceMetadata);
        };
        validate_segment_body(body.domain, &body.parents, segment)?;
        if !self.has_author_or_genesis_anchor(&body.parents, genesis, body.author.subject) {
            return Err(RuleError::InvalidResourceMetadata);
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub(crate) fn validate_log_proposal(
        &self,
        target: ResourceRef,
        profile: ProtocolProfileId,
        parents: &CanonicalSet<FactId>,
        log_fact: &LogFact,
        basis: ResourceHistoryBasis<'_>,
        author: Subject,
        author_role: Role,
        has_valid_write_grant: bool,
    ) -> Result<(), RuleError> {
        if target.domain != basis.domain || target.resource != basis.resource {
            return Err(RuleError::WrongScope);
        }
        let metadata = ResourceMetadata::AppendLog(log_fact.clone());
        let groups = basis.groups();
        let in_write_group =
            |policy| ResourceHistoryBasis::group_contains(groups, author.user, policy);
        if parents.as_slice().is_empty() {
            if !matches!(log_fact, LogFact::Initialize { .. }) {
                return Err(RuleError::InvalidResourceMetadata);
            }
            if self.contains_resource(target.domain, target.resource) {
                return Err(RuleError::ResourceAlreadyExists);
            }
            return self.authorize_metadata_write(
                true,
                &metadata,
                author.user,
                author_role,
                None,
                None,
                &in_write_group,
                has_valid_write_grant,
            );
        }
        let LogFact::AppendSegment(segment) = log_fact else {
            return Err(RuleError::InvalidResourceMetadata);
        };
        validate_segment_body(target.domain, parents, segment)?;
        let eligible_genesis =
            self.eligible_genesis(target.resource, ResourceKind::AppendLog, &basis)?;
        for parent in parents.as_slice() {
            let previous = self.fact(*parent).ok_or(RuleError::MissingFact(*parent))?;
            let previous_body = previous.body();
            if previous_body.domain != target.domain || previous_body.resource != target.resource {
                return Err(RuleError::WrongScope);
            }
            if !matches!(previous_body.metadata, ResourceMetadata::AppendLog(_)) {
                return Err(RuleError::WrongResourceKind);
            }
            let Some(expected_genesis) = eligible_genesis else {
                return Err(RuleError::ClosedPhase);
            };
            self.qualify_under_genesis(*parent, expected_genesis, &basis)?;
            if previous_body.profile != profile {
                return Err(RuleError::InvalidResourceMetadata);
            }
        }
        let genesis = self.facts[&parents.as_slice()[0]].genesis;
        if !self.has_author_or_genesis_anchor(parents, genesis, author) {
            return Err(RuleError::InvalidResourceMetadata);
        }
        self.authorize_metadata_write(
            false,
            &metadata,
            author.user,
            author_role,
            Some(genesis),
            None,
            &in_write_group,
            has_valid_write_grant,
        )?;
        Ok(())
    }
}
