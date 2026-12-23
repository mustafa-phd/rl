use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use level_05_web_db::grpc_web::{
    GrpcWebContentType, GrpcWebCorsPolicy, GrpcWebDecodeLimits, GrpcWebFrame,
    decode_grpc_web_frames, encode_grpc_web_frames, validate_grpc_web_cors,
};

struct CountingAllocator {
    allocs: AtomicUsize,
    reallocs: AtomicUsize,
}

impl CountingAllocator {
    const fn new() -> Self {
        Self {
            allocs: AtomicUsize::new(0),
            reallocs: AtomicUsize::new(0),
        }
    }

    fn snapshot(&self) -> (usize, usize) {
        (
            self.allocs.load(Ordering::SeqCst),
            self.reallocs.load(Ordering::SeqCst),
        )
    }
}

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

// SAFETY: Delegates directly to `std::alloc::System` with identical layouts and pointers,
// using only lock-free atomic counters to avoid re-entrancy or internal heap allocations.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller guarantees valid non-zero `layout`; delegated directly to `System`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.allocs.fetch_add(1, Ordering::SeqCst);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller guarantees valid non-zero `layout`; delegated directly to `System`.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.allocs.fetch_add(1, Ordering::SeqCst);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Caller upholds `GlobalAlloc::realloc` preconditions; delegated directly to `System`.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            self.reallocs.fetch_add(1, Ordering::SeqCst);
        }
        new_ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Caller guarantees `ptr` was allocated by this allocator with `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AllocDelta {
    allocs: usize,
    reallocs: usize,
}

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    let (allocs_before, reallocs_before) = ALLOC.snapshot();
    let result = f();
    let (allocs_after, reallocs_after) = ALLOC.snapshot();
    (
        result,
        AllocDelta {
            allocs: allocs_after - allocs_before,
            reallocs: reallocs_after - reallocs_before,
        },
    )
}

fn assert_content_type_parse_zero_allocs() {
    let cases = [
        ("application/grpc-web", GrpcWebContentType::Proto),
        (
            "  Application/gRPC-Web+Proto ; charset=utf-8",
            GrpcWebContentType::Proto,
        ),
        ("application/grpc-web-text", GrpcWebContentType::Text),
        (
            "APPLICATION/GRPC-WEB-TEXT+PROTO; charset=utf-8",
            GrpcWebContentType::Text,
        ),
    ];

    for (header, expected) in cases {
        let (res, delta) = measure_allocs(|| GrpcWebContentType::parse(header));
        assert_eq!(res, Ok(expected));
        assert_eq!(
            delta,
            AllocDelta {
                allocs: 0,
                reallocs: 0
            },
            "GrpcWebContentType::parse allocated for valid header {header:?}: {delta:?}"
        );
    }
}

fn assert_cors_validation_zero_allocs() {
    let policy = GrpcWebCorsPolicy {
        allow_origin: "https://app.example.com".into(),
        allow_credentials: true,
        allow_methods: vec![" options ".into(), " post ".into()],
        allow_headers: vec![
            " X-GRPC-WEB ".into(),
            "Content-Type".into(),
            "X-User-Agent".into(),
            "Grpc-Timeout".into(),
        ],
        expose_headers: vec![
            "Grpc-Status".into(),
            "GRPC-MESSAGE".into(),
            "grpc-status-details-bin".into(),
        ],
    };

    let (res, delta) = measure_allocs(|| validate_grpc_web_cors(&policy));
    assert_eq!(res, Ok(()));
    assert_eq!(
        delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        },
        "validate_grpc_web_cors allocated on valid policy: {delta:?}"
    );
}

fn assert_encode_grpc_web_frames_single_buffer() {
    let small_frames = vec![
        GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
        GrpcWebFrame::Trailers(vec![
            ("Grpc-Status".into(), "0".into()),
            ("GRPC-MESSAGE".into(), "ok".into()),
        ]),
    ];

    let (small_wire, small_delta) = measure_allocs(|| encode_grpc_web_frames(&small_frames));
    let small_wire = small_wire.expect("small frames should encode");
    assert_eq!(
        small_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "encode_grpc_web_frames should perform exactly one pre-sized allocation: {small_delta:?}"
    );

    let many_trailers: Vec<(String, String)> = (0..12)
        .map(|i| (format!("X-Custom-Trailer-{i}"), format!("value-{i}")))
        .chain([
            ("Grpc-Status".into(), "0".into()),
            ("Grpc-Message".into(), "all-good".into()),
        ])
        .collect();
    let large_frames = vec![
        GrpcWebFrame::Data(vec![0xaa; 64]),
        GrpcWebFrame::Data(vec![0xbb; 32]),
        GrpcWebFrame::Trailers(many_trailers),
    ];

    let (large_wire, large_delta) = measure_allocs(|| encode_grpc_web_frames(&large_frames));
    let large_wire = large_wire.expect("large frames should encode");
    assert_eq!(
        large_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "encode_grpc_web_frames allocation count must stay constant (1) with 14 trailers: {large_delta:?}"
    );

    let decoded = decode_grpc_web_frames(&small_wire, GrpcWebDecodeLimits::default())
        .expect("encoded small frames should decode");
    assert_eq!(
        decoded,
        vec![
            GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
            GrpcWebFrame::Trailers(vec![
                ("grpc-status".into(), "0".into()),
                ("grpc-message".into(), "ok".into()),
            ]),
        ]
    );
    assert!(!large_wire.is_empty());
}

/// Runs all gRPC-Web allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn grpc_web_allocation_budgets() {
    assert_content_type_parse_zero_allocs();
    assert_cors_validation_zero_allocs();
    assert_encode_grpc_web_frames_single_buffer();
}
