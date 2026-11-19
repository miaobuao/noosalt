use protocol_crypto::{EntropySource, EntropyUnavailable};

/// Synchronous OS / Web CSPRNG entropy source backed by `getrandom`.
#[derive(Default)]
pub struct OsEntropy;

impl OsEntropy {
    pub fn open() -> Result<Self, std::io::Error> {
        Ok(Self)
    }
}

impl EntropySource for OsEntropy {
    fn fill_256_bits(&mut self, dest: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        getrandom::fill(dest).map_err(|_| EntropyUnavailable)
    }
}
