//! مخزن إعادة تجميع تدفقات `QUIC` (`QuicStreamBuffer`) بسقوف صارمة لمنع استنزاف الذاكرة.

use super::TransportError;
use std::collections::BTreeMap;

pub(super) const DEFAULT_QUIC_STREAM_PENDING_BYTES: usize = 64 * 1024;
pub(super) const DEFAULT_QUIC_STREAM_PENDING_FRAMES: usize = 256;
pub(super) const DEFAULT_QUIC_STREAM_DELIVERED_BYTES: usize = 256 * 1024;

/// حالة تدفق `QUIC` مستقل بسقوف صارمة لعدد الإطارات والبايتات المعلّقة والمسلَّمة لمنع استنزاف الذاكرة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicStreamBuffer {
    next_offset: u64,
    pending: BTreeMap<u64, Vec<u8>>,
    pending_bytes: usize,
    max_pending_bytes: usize,
    max_pending_frames: usize,
    delivered: Vec<u8>,
    max_delivered_bytes: usize,
}

impl Default for QuicStreamBuffer {
    fn default() -> Self {
        Self::with_frame_limits(
            DEFAULT_QUIC_STREAM_PENDING_BYTES,
            DEFAULT_QUIC_STREAM_DELIVERED_BYTES,
            DEFAULT_QUIC_STREAM_PENDING_FRAMES,
        )
    }
}

impl QuicStreamBuffer {
    pub const fn with_limits(max_pending_bytes: usize, max_delivered_bytes: usize) -> Self {
        Self::with_frame_limits(
            max_pending_bytes,
            max_delivered_bytes,
            DEFAULT_QUIC_STREAM_PENDING_FRAMES,
        )
    }

    pub const fn with_frame_limits(
        max_pending_bytes: usize,
        max_delivered_bytes: usize,
        max_pending_frames: usize,
    ) -> Self {
        Self {
            next_offset: 0,
            pending: BTreeMap::new(),
            pending_bytes: 0,
            max_pending_bytes,
            max_pending_frames: if max_pending_frames == 0 {
                1
            } else {
                max_pending_frames
            },
            delivered: Vec::new(),
            max_delivered_bytes,
        }
    }

    /// يدخل قطعة بيانات عند إزاحة `offset` مع تشذيب التداخل، ودمج النطاقات المتداخلة، ورفض الإطارات
    /// الفارغة والمتعارضة، والتحقق الذري من جميع السقوف قبل أي تعديل للحالة.
    pub fn push_frame(&mut self, offset: u64, data: &[u8]) -> Result<(), TransportError> {
        self.push_frame_for_stream(0, offset, data, self.max_pending_bytes)
    }

    pub(super) fn push_frame_for_stream(
        &mut self,
        stream_id: u64,
        offset: u64,
        data: &[u8],
        effective_max_pending: usize,
    ) -> Result<(), TransportError> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(data.len() as u64).ok_or(
            TransportError::StreamBufferLimitExceeded {
                stream_id,
                max_bytes: effective_max_pending,
            },
        )?;
        if end <= self.next_offset {
            return Ok(());
        }
        let (eff_offset, eff_data) = if offset < self.next_offset {
            let skip = (self.next_offset - offset) as usize;
            (self.next_offset, &data[skip..])
        } else {
            (offset, data)
        };
        let eff_end = eff_offset + eff_data.len() as u64;

        let mut merged_start = eff_offset;
        let mut merged_end = eff_end;
        let mut overlapping_keys: Vec<u64> = Vec::new();
        let mut removed_bytes = 0usize;

        if let Some((&k, v)) = self.pending.range(..=eff_offset).next_back() {
            let v_end = k.saturating_add(v.len() as u64);
            if v_end > eff_offset {
                Self::verify_overlap(stream_id, k, v, eff_offset, eff_data)?;
                merged_start = merged_start.min(k);
                merged_end = merged_end.max(v_end);
                overlapping_keys.push(k);
                removed_bytes += v.len();
            }
        }
        for (&k, v) in self.pending.range(eff_offset..eff_end) {
            if overlapping_keys.last().copied() == Some(k) {
                continue;
            }
            Self::verify_overlap(stream_id, k, v, eff_offset, eff_data)?;
            let v_end = k.saturating_add(v.len() as u64);
            merged_end = merged_end.max(v_end);
            overlapping_keys.push(k);
            removed_bytes += v.len();
        }

        let merged_len = usize::try_from(merged_end - merged_start).map_err(|_| {
            TransportError::StreamBufferLimitExceeded {
                stream_id,
                max_bytes: effective_max_pending,
            }
        })?;

        // حساب حجم التسليم الفوري المحتمل قبل تعديل أي حالة لضمان الذرية
        if merged_start == self.next_offset {
            let mut immediate_deliver = merged_len;
            let mut cursor = merged_end;
            while let Some(next_chunk) = self.pending.get(&cursor) {
                immediate_deliver = immediate_deliver.saturating_add(next_chunk.len());
                cursor = cursor.saturating_add(next_chunk.len() as u64);
            }
            if self.delivered.len().saturating_add(immediate_deliver) > self.max_delivered_bytes {
                return Err(TransportError::StreamBufferLimitExceeded {
                    stream_id,
                    max_bytes: self.max_delivered_bytes,
                });
            }
        } else {
            let next_pending_frames = self
                .pending
                .len()
                .saturating_sub(overlapping_keys.len())
                .saturating_add(1);
            if next_pending_frames > self.max_pending_frames {
                return Err(TransportError::StreamFrameLimitExceeded {
                    stream_id,
                    max_frames: self.max_pending_frames,
                });
            }
            let next_pending_bytes = self
                .pending_bytes
                .saturating_sub(removed_bytes)
                .saturating_add(merged_len);
            if next_pending_bytes > effective_max_pending {
                return Err(TransportError::StreamBufferLimitExceeded {
                    stream_id,
                    max_bytes: effective_max_pending,
                });
            }
        }

        let mut merged = vec![0u8; merged_len];
        for k in overlapping_keys {
            if let Some(old) = self.pending.remove(&k) {
                self.pending_bytes = self.pending_bytes.saturating_sub(old.len());
                let dst_off = (k - merged_start) as usize;
                merged[dst_off..dst_off + old.len()].copy_from_slice(&old);
            }
        }
        let in_off = (eff_offset - merged_start) as usize;
        merged[in_off..in_off + eff_data.len()].copy_from_slice(eff_data);

        if merged_start == self.next_offset {
            self.next_offset = self.next_offset.saturating_add(merged.len() as u64);
            self.delivered.extend_from_slice(&merged);
            while let Some(chunk) = self.pending.remove(&self.next_offset) {
                self.pending_bytes = self.pending_bytes.saturating_sub(chunk.len());
                self.next_offset = self.next_offset.saturating_add(chunk.len() as u64);
                self.delivered.extend_from_slice(&chunk);
            }
        } else {
            self.pending_bytes = self.pending_bytes.saturating_add(merged.len());
            self.pending.insert(merged_start, merged);
        }
        Ok(())
    }

    fn verify_overlap(
        stream_id: u64,
        existing_off: u64,
        existing: &[u8],
        new_off: u64,
        new_data: &[u8],
    ) -> Result<(), TransportError> {
        let ov_start = existing_off.max(new_off);
        let ov_end = existing_off
            .saturating_add(existing.len() as u64)
            .min(new_off.saturating_add(new_data.len() as u64));
        if ov_start < ov_end {
            let e_idx = (ov_start - existing_off) as usize;
            let n_idx = (ov_start - new_off) as usize;
            let len = (ov_end - ov_start) as usize;
            if existing[e_idx..e_idx + len] != new_data[n_idx..n_idx + len] {
                return Err(TransportError::StreamFrameConflict {
                    stream_id,
                    offset: ov_start,
                });
            }
        }
        Ok(())
    }

    pub fn delivered(&self) -> &[u8] {
        &self.delivered
    }

    pub const fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    pub fn pending_frames(&self) -> usize {
        self.pending.len()
    }
}
