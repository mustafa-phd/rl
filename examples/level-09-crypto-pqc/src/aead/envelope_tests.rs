use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};

struct SyncCounter(AtomicUsize);

impl SyncCounter {
    fn new(v: usize) -> Self {
        Self(AtomicUsize::new(v))
    }

    fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct MockKms {
    wrap_calls: SyncCounter,
    unwrap_calls: SyncCounter,
}

impl MockKms {
    fn new() -> Self {
        Self {
            wrap_calls: SyncCounter::new(0),
            unwrap_calls: SyncCounter::new(0),
        }
    }

    fn mask_byte(kek: &KekHandle, idx: usize) -> u8 {
        ((kek.slot_id as u8).wrapping_mul(31))
            ^ ((kek.key_version as u8).wrapping_mul(17))
            ^ (idx as u8)
    }
}

impl KekProvider for MockKms {
    fn wrap_dek_into(
        &self,
        kek: &KekHandle,
        dek: &SecretKey,
        out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
    ) -> Result<(), KmsError> {
        self.wrap_calls.inc();
        out.clear();
        for (i, &b) in dek.as_bytes().iter().enumerate() {
            out.push_byte(b ^ Self::mask_byte(kek, i))
                .map_err(|_| KmsError::BufferTooSmall {
                    capacity: out.capacity(),
                })?;
        }
        Ok(())
    }

    fn unwrap_dek(&self, kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError> {
        self.unwrap_calls.inc();
        if wrapped.len() != 32 {
            return Err(KmsError::InvalidWrappedDek);
        }
        Ok(SecretKey::from_writer(|dek| {
            for (i, dst) in dek.iter_mut().enumerate() {
                *dst = wrapped[i] ^ Self::mask_byte(kek, i);
            }
        }))
    }
}

#[path = "envelope_tests/tests_cmt4.rs"]
mod tests_cmt4;
#[path = "envelope_tests/tests_core.rs"]
mod tests_core;
