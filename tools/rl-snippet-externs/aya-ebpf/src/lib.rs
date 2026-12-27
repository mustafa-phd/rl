#![no_std]

//! Minimal host-compilable Rust 2024 shim for `aya_ebpf`.
//!
//! Exposes the subset of `aya_ebpf` types, constants, traits, and attribute
//! macros used in Level 10.4 (`04-ebpf-kernel-observability-aya.md`) so eBPF
//! lesson snippets type-check and compile cleanly on host targets.

/// Kernel eBPF bindings subset used by XDP snippets.
pub mod bindings {
    /// Linux `xdp_action` verdict constants.
    pub mod xdp_action {
        pub const XDP_ABORTED: u32 = 0;
        pub const XDP_DROP: u32 = 1;
        pub const XDP_PASS: u32 = 2;
        pub const XDP_TX: u32 = 3;
        pub const XDP_REDIRECT: u32 = 4;
    }
}

/// Attribute macro re-exports (`#[map]`, `#[xdp]`, `#[tracepoint]`).
pub mod macros {
    pub use aya_ebpf_macros::{map, tracepoint, xdp};
}

/// Common context interface implemented by eBPF program contexts.
pub trait EbpfContext {
    /// Current thread ID (`bpf_get_current_pid_tgid() as u32`).
    fn pid(&self) -> u32 {
        0
    }

    /// Current process ID / thread group ID (`(bpf_get_current_pid_tgid() >> 32) as u32`).
    fn tgid(&self) -> u32 {
        0
    }
}

/// Host shims for eBPF map types (`HashMap`, `RingBuf`).
pub mod maps {
    use core::marker::PhantomData;

    /// Host shim for `aya_ebpf::maps::HashMap<K, V>`.
    pub struct HashMap<K, V> {
        _marker: PhantomData<(K, V)>,
    }

    impl<K, V> HashMap<K, V> {
        /// Declares a BPF hash map with `max_entries` capacity and `flags`.
        #[must_use]
        pub const fn with_max_entries(_max_entries: u32, _flags: u32) -> Self {
            Self {
                _marker: PhantomData,
            }
        }

        /// Looks up a key and returns a raw pointer to the stored value if present.
        ///
        /// Mirrors `aya_ebpf::maps::HashMap::get_ptr` in `aya-ebpf` 0.1, which is a
        /// safe method returning `Option<*const V>` (dereferencing the returned raw
        /// pointer remains `unsafe`).
        #[must_use]
        pub fn get_ptr(&self, _key: &K) -> Option<*const V> {
            None
        }
    }

    /// Reserved entry handle returned by [`RingBuf::reserve`].
    pub struct RingBufEntry<T> {
        _marker: PhantomData<T>,
    }

    impl<T> RingBufEntry<T> {
        /// Writes `value` into the reserved ring-buffer slot.
        ///
        /// Host-shim scope: accepts `value` and discards it without touching kernel memory.
        pub fn write(&mut self, _value: T) {}

        /// Submits the written entry to user space with `flags`.
        pub fn submit(self, _flags: u64) {}

        /// Discards the reserved entry without submitting it to user space.
        pub fn discard(self, _flags: u64) {}
    }

    /// Host shim for `aya_ebpf::maps::RingBuf`.
    pub struct RingBuf {
        _private: (),
    }

    impl RingBuf {
        /// Declares a BPF ring buffer with `byte_size` (power-of-two page multiple) and `flags`.
        #[must_use]
        pub const fn with_byte_size(_byte_size: u32, _flags: u32) -> Self {
            Self { _private: () }
        }

        /// Reserves space for an entry of type `T` in the ring buffer.
        #[must_use]
        pub fn reserve<T>(&self, _flags: u64) -> Option<RingBufEntry<T>> {
            Some(RingBufEntry {
                _marker: PhantomData,
            })
        }
    }
}

/// Host shims for eBPF program contexts (`XdpContext`, `TracePointContext`).
pub mod programs {
    use crate::EbpfContext;

    /// Host shim for `aya_ebpf::programs::XdpContext`.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct XdpContext {
        data: usize,
        data_end: usize,
    }

    impl XdpContext {
        /// Constructs a synthetic `XdpContext` backed by `[data, data_end)`.
        #[must_use]
        pub const fn new(data: usize, data_end: usize) -> Self {
            Self { data, data_end }
        }

        /// Returns the packet start address (`xdp_md.data`).
        #[must_use]
        pub const fn data(&self) -> usize {
            self.data
        }

        /// Returns the packet end address (`xdp_md.data_end`).
        #[must_use]
        pub const fn data_end(&self) -> usize {
            self.data_end
        }
    }

    impl EbpfContext for XdpContext {}

    /// Host shim for `aya_ebpf::programs::TracePointContext`.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct TracePointContext {
        pid: u32,
        tgid: u32,
    }

    impl TracePointContext {
        /// Constructs a synthetic `TracePointContext` with the given `pid` and `tgid`.
        #[must_use]
        pub const fn new(pid: u32, tgid: u32) -> Self {
            Self { pid, tgid }
        }
    }

    impl EbpfContext for TracePointContext {
        fn pid(&self) -> u32 {
            self.pid
        }

        fn tgid(&self) -> u32 {
            self.tgid
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::EbpfContext;
    use crate::bindings::xdp_action;
    use crate::macros::{map, tracepoint, xdp};
    use crate::maps::{HashMap, RingBuf};
    use crate::programs::{TracePointContext, XdpContext};

    #[repr(C)]
    struct Event {
        port: u16,
    }

    #[map]
    static PORTS: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);

    #[map]
    static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

    #[xdp]
    fn sample_xdp(ctx: XdpContext) -> u32 {
        if ctx.data_end() > ctx.data() {
            if PORTS.get_ptr(&23).is_some() {
                return xdp_action::XDP_DROP;
            }
            xdp_action::XDP_PASS
        } else {
            xdp_action::XDP_DROP
        }
    }

    #[tracepoint]
    fn sample_tp(ctx: TracePointContext) -> u32 {
        if let Some(mut entry) = EVENTS.reserve::<Event>(0) {
            entry.write(Event { port: 80 });
            entry.submit(0);
        }
        if let Some(entry) = EVENTS.reserve::<Event>(0) {
            entry.discard(0);
        }
        ctx.tgid().wrapping_add(ctx.pid())
    }

    #[test]
    fn shim_xdp_and_tracepoint_behave_cleanly() {
        let xdp_ctx = XdpContext::new(0x1000, 0x1040);
        assert_eq!(sample_xdp(xdp_ctx), xdp_action::XDP_PASS);
        assert_eq!(sample_xdp(XdpContext::new(0, 0)), xdp_action::XDP_DROP);

        let tp_ctx = TracePointContext::new(42, 100);
        assert_eq!(sample_tp(tp_ctx), 142);
    }
}
