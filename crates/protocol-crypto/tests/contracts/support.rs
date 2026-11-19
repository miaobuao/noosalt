use protocol_crypto::{EntropySource, EntropyUnavailable, ObjectBinding};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::*;

pub struct TestEntropy(pub u8);

impl EntropySource for TestEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        self.0 += 1;
        Ok(())
    }
}

pub struct FailingEntropy(pub usize);

impl EntropySource for FailingEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(0xaa);
        self.0 -= 1;
        if self.0 == 0 {
            Err(EntropyUnavailable)
        } else {
            Ok(())
        }
    }
}

pub fn object_id(byte: u8) -> ObjectId {
    ObjectId::from_bytes([byte; 32])
}

pub fn binding(object: &CipherObjectV1) -> ObjectBinding {
    ObjectBinding {
        object_id: object.id(),
        domain_id: object.header.domain_id,
        kind: object.header.kind,
        plaintext_length: object.header.plaintext_length,
    }
}
