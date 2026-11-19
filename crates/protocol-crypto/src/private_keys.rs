use protocol_types::codec::{Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{
    EncryptedLocalRecordV1, LocalPrivateKeyId, LocalRecordBinding, LocalRecordPurpose,
};
use zeroize::Zeroizing;

use crate::{CryptoError, EntropySource, LocalStoreKey, open_local_record, seal_local_record};

/// Software-only persistence through authenticated encryption. Implementations
/// never expose a naked seed or implement plaintext WireValue. Possession of
/// the resulting key proves no current device or management qualification.
/// Hardware-backed keys stay behind their platform signer adapters.
///
/// ```compile_fail
/// use protocol_crypto::DeviceSigningKey;
/// use protocol_types::codec::WireValue;
/// fn plaintext(key: &DeviceSigningKey) -> Vec<u8> { key.to_canonical_bytes() }
/// ```
pub trait ProtectablePrivateKey: sealed::PrivateKey + Sized {
    fn local_key_id(&self) -> LocalPrivateKeyId;

    fn seal_local(
        &self,
        wrapping: &LocalStoreKey,
        binding: LocalRecordBinding,
        entropy: &mut impl EntropySource,
    ) -> Result<EncryptedLocalRecordV1, CryptoError>;

    fn open_local(
        wrapping: &LocalStoreKey,
        binding: LocalRecordBinding,
        expected: LocalPrivateKeyId,
        record: &EncryptedLocalRecordV1,
    ) -> Result<Self, CryptoError>;
}

mod sealed {
    pub trait PrivateKey {}
    impl PrivateKey for crate::DeviceSigningKey {}
    impl PrivateKey for crate::HpkeReceivingKey {}
    impl PrivateKey for crate::ManagementSigningKey {}
}

pub(crate) fn seal(
    wrapping: &LocalStoreKey,
    binding: LocalRecordBinding,
    id: LocalPrivateKeyId,
    secret: &[u8; 32],
    entropy: &mut impl EntropySource,
) -> Result<EncryptedLocalRecordV1, CryptoError> {
    check_purpose(binding)?;
    let mut encoder = Encoder::default();
    encoder.array(3);
    SchemaVersion.encode(&mut encoder);
    id.encode(&mut encoder);
    encoder.bytes(secret);
    let plaintext = Zeroizing::new(encoder.into_bytes());
    seal_local_record(wrapping, binding, &plaintext, entropy)
}

pub(crate) fn open(
    wrapping: &LocalStoreKey,
    binding: LocalRecordBinding,
    expected: LocalPrivateKeyId,
    record: &EncryptedLocalRecordV1,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    check_purpose(binding)?;
    let plaintext = open_local_record(wrapping, binding, record)?;
    let decode = || {
        let mut decoder = Decoder::new(plaintext.as_bytes());
        decoder.array(3)?;
        SchemaVersion::decode(&mut decoder)?;
        if LocalPrivateKeyId::decode(&mut decoder)? != expected {
            return Err(protocol_types::codec::DecodeError::InvalidValue);
        }
        let secret = Zeroizing::new(decoder.fixed_bytes()?);
        decoder.finish()?;
        Ok(secret)
    };
    decode().map_err(|_| CryptoError::InvalidPrivateKey)
}

fn check_purpose(binding: LocalRecordBinding) -> Result<(), CryptoError> {
    if binding.purpose != LocalRecordPurpose::SoftwarePrivateKey {
        return Err(CryptoError::InvalidPrivateKey);
    }
    Ok(())
}
