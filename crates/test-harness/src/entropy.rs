use protocol_crypto::{EntropySource, EntropyUnavailable};

/// Deterministic seeded PRNG based on BLAKE3-XOF/counter mode.
/// Suitable for reproducible property tests, unit tests, and DST chaos simulations.
#[derive(Clone, Debug)]
pub struct DeterministicEntropy {
    key: [u8; 32],
    counter: u64,
    fail_after: Option<u64>,
}

impl DeterministicEntropy {
    pub fn from_seed(seed: u64) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"noosalt-test-harness-entropy-v1");
        hasher.update(&seed.to_le_bytes());
        Self {
            key: *hasher.finalize().as_bytes(),
            counter: 0,
            fail_after: None,
        }
    }

    pub fn from_bytes(seed: [u8; 32]) -> Self {
        Self {
            key: seed,
            counter: 0,
            fail_after: None,
        }
    }

    pub fn fail_after(mut self, calls: u64) -> Self {
        self.fail_after = Some(calls);
        self
    }

    pub fn fork(&self, label: &str) -> Self {
        let mut hasher = blake3::Hasher::new_keyed(&self.key);
        hasher.update(b"fork:");
        hasher.update(&self.counter.to_le_bytes());
        hasher.update(label.as_bytes());
        Self {
            key: *hasher.finalize().as_bytes(),
            counter: 0,
            fail_after: None,
        }
    }

    fn next_block(&mut self) -> Result<[u8; 32], EntropyUnavailable> {
        if let Some(limit) = self.fail_after
            && self.counter >= limit
        {
            return Err(EntropyUnavailable);
        }
        let mut hasher = blake3::Hasher::new_keyed(&self.key);
        hasher.update(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        Ok(*hasher.finalize().as_bytes())
    }

    pub fn next_u64(&mut self) -> u64 {
        let block = self.next_block().unwrap_or([0_u8; 32]);
        u64::from_le_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ])
    }

    pub fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            return 0;
        }
        let Ok(bound) = u64::try_from(upper_exclusive) else {
            return 0;
        };
        usize::try_from(self.next_u64() % bound).unwrap_or(0)
    }

    pub fn next_bool_pct(&mut self, percent: u8) -> bool {
        if percent == 0 {
            return false;
        }
        if percent >= 100 {
            return true;
        }
        (self.next_u64() % 100) < u64::from(percent)
    }

    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(32) {
            let block = self.next_block().unwrap_or([0_u8; 32]);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }

    pub fn next_32(&mut self) -> [u8; 32] {
        self.next_block().unwrap_or([0_u8; 32])
    }
}

impl EntropySource for DeterministicEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        *output = self.next_block()?;
        Ok(())
    }
}
