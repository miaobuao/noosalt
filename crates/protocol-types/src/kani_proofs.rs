use crate::codec::{Decoder, Encoder, SchemaVersion, WireValue};

#[kani::proof]
#[kani::unwind(12)]
fn codec_unsigned_roundtrip() {
    let value: u64 = kani::any();
    let mut encoder = Encoder::default();
    encoder.unsigned(value);
    let bytes = encoder.into_bytes();
    let mut decoder = Decoder::new(&bytes);
    assert_eq!(decoder.unsigned(), Ok(value));
    assert_eq!(decoder.finish(), Ok(()));
}

#[kani::proof]
#[kani::unwind(12)]
fn codec_integer_roundtrip() {
    let value: i64 = kani::any();
    let mut encoder = Encoder::default();
    encoder.integer(value);
    let bytes = encoder.into_bytes();
    let mut decoder = Decoder::new(&bytes);
    assert_eq!(decoder.integer(), Ok(value));
    assert_eq!(decoder.finish(), Ok(()));
}

#[kani::proof]
#[kani::unwind(12)]
fn codec_decode_bounded_arbitrary_no_panic() {
    let buf: [u8; 9] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    let mut d1 = Decoder::new(slice);
    let _ = d1.unsigned();
    let mut d2 = Decoder::new(slice);
    let _ = d2.integer();
    let mut d3 = Decoder::new(slice);
    let _ = d3.boolean();
    let mut d4 = Decoder::new(slice);
    let _ = SchemaVersion::decode(&mut d4);
}
