#![no_main]

use libfuzzer_sys::fuzz_target;
use peer_fabric::{DropStreamFrame, GossipFrameV1, PeerLinkReq, PeerLinkResp, WireValue};

fuzz_target!(|data: &[u8]| {
    // Adversarial Sync / Fetch / Gossip / Drop frame decoding must remain strictly bounded
    // and canonical without panicking or pre-allocating untrusted lengths.
    if let Ok(req) = PeerLinkReq::from_canonical_bytes(data) {
        let encoded = req.to_canonical_bytes();
        assert_eq!(encoded.as_slice(), data);
    }
    if let Ok(resp) = PeerLinkResp::from_canonical_bytes(data) {
        let encoded = resp.to_canonical_bytes();
        assert_eq!(encoded.as_slice(), data);
    }
    if let Ok(gossip) = GossipFrameV1::from_canonical_bytes(data) {
        let encoded = gossip.to_canonical_bytes();
        assert_eq!(encoded.as_slice(), data);
    }
    if let Ok(drop_frame) = DropStreamFrame::from_canonical_bytes(data) {
        let encoded = drop_frame.to_canonical_bytes();
        assert_eq!(encoded.as_slice(), data);
    }
});
