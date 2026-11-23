#![no_main]

use crdt_doc::{CrdtDoc, RealtimeEnvelope};
use libfuzzer_sys::fuzz_target;
use protocol_types::codec::WireValue;

fuzz_target!(|data: &[u8]| {
    // Untrusted Loro snapshot / update bytes must never panic or abort.
    if let Ok(mut doc) = CrdtDoc::from_snapshot(data) {
        let _ = doc.export_snapshot();
        let _ = doc.export_clean_snapshot();
        let _ = doc.to_json_summary();
        let _ = doc.apply_update(data);
    }

    let mut fresh = CrdtDoc::new_empty();
    let _ = fresh.apply_update(data);

    // Untrusted RealtimeEnvelope canonical decoding must enforce strict bijection.
    if let Ok(env) = RealtimeEnvelope::from_canonical_bytes(data) {
        assert_eq!(env.to_canonical_bytes().as_slice(), data);
    }
});
