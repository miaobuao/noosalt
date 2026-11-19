/// The host could not obtain cryptographically secure entropy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntropyUnavailable;

/// A host-owned CSPRNG. Cryptographic operations never fall back to timestamps,
/// passwords, deterministic seeds, or a rule-layer platform implementation.
pub trait EntropySource {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable>;
}
