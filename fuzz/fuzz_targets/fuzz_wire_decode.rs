#![no_main]

use libfuzzer_sys::fuzz_target;
use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::WireValue;
use protocol_types::control::{DomainControlPayloadV1, UserControlPayloadV1};
use protocol_types::envelope::KeyEnvelopeShardV1;
use protocol_types::replication::{
    DomainSyncRangeResolution, DomainSyncRequest, DomainSyncResponse, InvitationClaimRequestV1,
    ReplicaBodyRequest, ReplicaMetadataResponse,
};

fn check_canonical<T: WireValue>(data: &[u8]) {
    if let Ok(val) = T::from_canonical_bytes(data) {
        let reencoded = val.to_canonical_bytes();
        assert_eq!(
            reencoded.as_slice(),
            data,
            "canonical bijection violation in {}",
            std::any::type_name::<T>()
        );
        let roundtrip = T::from_canonical_bytes(&reencoded).expect("re-decode canonical");
        assert_eq!(roundtrip.to_canonical_bytes(), reencoded);
    }
}

fuzz_target!(|data: &[u8]| {
    check_canonical::<CipherObjectV1>(data);
    check_canonical::<DomainSyncRangeResolution>(data);
    check_canonical::<DomainSyncRequest>(data);
    check_canonical::<DomainSyncResponse>(data);
    check_canonical::<InvitationClaimRequestV1>(data);
    check_canonical::<ReplicaBodyRequest>(data);
    check_canonical::<ReplicaMetadataResponse>(data);
    check_canonical::<DomainControlPayloadV1>(data);
    check_canonical::<UserControlPayloadV1>(data);
    check_canonical::<KeyEnvelopeShardV1>(data);
});
