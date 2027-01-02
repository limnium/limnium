//! Global allocator shim for bounded-memory snapshot writes.
//!
//! The engine writes each snapshot through ordinary `Vec<u8>`
//! allocations (chunk plaintexts, compressed drop bytes, packed slab
//! bytes). On macOS the system allocator retains freed large blocks in
//! process RSS until memory pressure, so a process that commits many
//! bounded batch snapshots would see RSS accumulate toward the total
//! source size even though every batch's live working set is small.
//! This allocator sends large, page-aligned allocations (`>= 32 KiB`)
//! directly to `mmap` (Unix) or `VirtualAlloc` (Windows) and returns
//! them to the OS with `munmap` / `VirtualFree` on free, while small
//! allocations stay with the platform `System` allocator for speed.
//! Peak RSS then tracks the live snapshot working set rather than the
//! cumulative source size.
//!
//! Install it with `#[global_allocator]` in the product binaries
//! (`limnium`, `limniumd`):
//!
//! ```ignore
//! #[global_allocator]
//! static GLOBAL: limnium_core::MmapLargeAllocator = limnium_core::MmapLargeAllocator;
//! ```

use std::alloc::{GlobalAlloc, Layout, System};

/// Allocations at or above this size bypass the system allocator.
pub const MMAP_ALLOC_THRESHOLD_BYTES: usize = 32 * 1024;
/// Page-rounding granule accepted by both 4 KiB and 16 KiB page hosts.
const MMAP_GRANULE_BYTES: usize = 16 * 1024;
/// Largest alignment served directly; unusual over-aligned allocations
/// fall back to `System`.
const MAX_DIRECT_ALIGN: usize = 4096;

/// Allocator that returns large blocks to the operating system on free.
#[derive(Clone, Copy, Debug, Default)]
pub struct MmapLargeAllocator;

impl MmapLargeAllocator {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

fn uses_direct(layout: &Layout) -> bool {
    cfg!(any(unix, windows))
        && layout.size() >= MMAP_ALLOC_THRESHOLD_BYTES
        && layout.align() <= MAX_DIRECT_ALIGN
}

fn rounded_len(size: usize) -> Option<usize> {
    size.checked_add(MMAP_GRANULE_BYTES - 1)
        .map(|value| value & !(MMAP_GRANULE_BYTES - 1))
}

#[cfg(unix)]
#[allow(unsafe_code)]
unsafe fn map_pages(layout: &Layout) -> *mut u8 {
    let Some(len) = rounded_len(layout.size()) else {
        return std::ptr::null_mut();
    };
    // SAFETY: anonymous private mapping of a page-rounded length with
    // read/write access; no file descriptor or address hint is needed.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        std::ptr::null_mut()
    } else {
        ptr.cast::<u8>()
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
unsafe fn unmap_pages(ptr: *mut u8, layout: &Layout) {
    let Some(len) = rounded_len(layout.size()) else {
        return;
    };
    // SAFETY: `ptr` was returned by `map_pages` for a layout whose
    // rounded length is `len`; munmap releases exactly that mapping.
    unsafe {
        libc::munmap(ptr.cast(), len);
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
unsafe fn map_pages(layout: &Layout) -> *mut u8 {
    const MEM_COMMIT: u32 = 0x0000_1000;
    const MEM_RESERVE: u32 = 0x0000_2000;
    const PAGE_READWRITE: u32 = 0x04;
    unsafe extern "system" {
        fn VirtualAlloc(
            lp_address: *mut std::ffi::c_void,
            size: usize,
            allocation_type: u32,
            protect: u32,
        ) -> *mut std::ffi::c_void;
    }
    // SAFETY: reserve+commit a private zeroed region; null on failure.
    let ptr = unsafe {
        VirtualAlloc(
            std::ptr::null_mut(),
            layout.size(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    ptr.cast::<u8>()
}

#[cfg(windows)]
#[allow(unsafe_code)]
unsafe fn unmap_pages(ptr: *mut u8, layout: &Layout) {
    const MEM_RELEASE: u32 = 0x0000_8000;
    unsafe extern "system" {
        fn VirtualFree(lp_address: *mut std::ffi::c_void, size: usize, free_type: u32) -> i32;
    }
    let _ = layout;
    // SAFETY: `ptr` came from `VirtualAlloc`; MEM_RELEASE frees the
    // whole reservation (size must be 0).
    unsafe {
        VirtualFree(ptr.cast::<std::ffi::c_void>(), 0, MEM_RELEASE);
    }
}

#[cfg(not(any(unix, windows)))]
#[allow(unsafe_code)]
unsafe fn map_pages(_layout: &Layout) -> *mut u8 {
    std::ptr::null_mut()
}

#[cfg(not(any(unix, windows)))]
#[allow(unsafe_code)]
unsafe fn unmap_pages(_ptr: *mut u8, _layout: &Layout) {}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for MmapLargeAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if uses_direct(&layout) {
            // SAFETY: layout size/align were validated by `uses_direct`.
            return unsafe { map_pages(&layout) };
        }
        // SAFETY: delegate to the platform allocator with the same layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if uses_direct(&layout) {
            // Direct mappings are zero-filled by the OS.
            // SAFETY: layout size/align were validated by `uses_direct`.
            return unsafe { map_pages(&layout) };
        }
        // SAFETY: delegate to the platform allocator with the same layout.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if uses_direct(&layout) {
            // SAFETY: `ptr` was allocated by `alloc`/`realloc` with the
            // same layout (GlobalAlloc contract).
            unsafe { unmap_pages(ptr, &layout) };
            return;
        }
        // SAFETY: delegate with the original layout.
        unsafe { System.dealloc(ptr, layout) };
    }

    #[allow(unsafe_code)]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let old_direct = uses_direct(&layout);
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return std::ptr::null_mut();
        };
        let new_direct = uses_direct(&new_layout);
        if old_direct && new_direct {
            if rounded_len(layout.size()) == rounded_len(new_size) {
                return ptr;
            }
            // SAFETY: direct-to-direct resize allocates a fresh mapping,
            // copies the old bytes, and unmaps the old block.
            unsafe {
                let new_ptr = map_pages(&new_layout);
                if new_ptr.is_null() {
                    return std::ptr::null_mut();
                }
                std::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
                unmap_pages(ptr, &layout);
                return new_ptr;
            }
        }
        if !old_direct && !new_direct {
            // SAFETY: both layouts are served by the system allocator.
            return unsafe { System.realloc(ptr, layout, new_size) };
        }
        // Crossing the direct/system boundary: allocate under the new
        // strategy, copy the common prefix, free under the old one.
        // SAFETY: `alloc` and `dealloc` follow the same layout rules.
        unsafe {
            let new_ptr = if new_direct {
                map_pages(&new_layout)
            } else {
                System.alloc(new_layout)
            };
            if new_ptr.is_null() {
                return std::ptr::null_mut();
            }
            std::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
            if old_direct {
                unmap_pages(ptr, &layout);
            } else {
                System.dealloc(ptr, layout);
            }
            new_ptr
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(unsafe_code)]
    fn direct_large_alloc_roundtrip_and_crossing_realloc() {
        let alloc = MmapLargeAllocator::new();
        let large = Layout::from_size_align(MMAP_ALLOC_THRESHOLD_BYTES * 3, 8).expect("layout");
        // SAFETY: test calls the allocator API directly and frees each block.
        unsafe {
            let ptr = alloc.alloc_zeroed(large);
            assert!(!ptr.is_null());
            assert_eq!(*ptr, 0);
            *ptr = 0x5A;
            assert_eq!(*ptr, 0x5A);
            let grown = alloc.realloc(ptr, large, MMAP_ALLOC_THRESHOLD_BYTES * 5);
            assert!(!grown.is_null());
            assert_eq!(*grown, 0x5A);
            let shrunk = alloc.realloc(
                grown,
                Layout::from_size_align(MMAP_ALLOC_THRESHOLD_BYTES * 5, 8).expect("layout"),
                16,
            );
            assert!(!shrunk.is_null());
            assert_eq!(*shrunk, 0x5A);
            alloc.dealloc(shrunk, Layout::from_size_align(16, 8).expect("layout"));
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn small_and_same_granule_realloc_stay_valid() {
        let alloc = MmapLargeAllocator::new();
        let small = Layout::from_size_align(64, 8).expect("layout");
        // 33 KiB and 40 KiB both round up to the same 48 KiB granule.
        let large = Layout::from_size_align(33_000, 8).expect("layout");
        let expanded = Layout::from_size_align(40_000, 8).expect("layout");
        // SAFETY: test calls the allocator API directly and frees each block.
        unsafe {
            let ptr = alloc.alloc(small);
            assert!(!ptr.is_null());
            *ptr = 7;
            let bigger = alloc.realloc(ptr, small, 33_000);
            assert!(!bigger.is_null());
            assert_eq!(*bigger, 7);
            let same_granule = alloc.realloc(bigger, large, 40_000);
            assert_eq!(
                same_granule, bigger,
                "same 16 KiB granule keeps the mapping"
            );
            alloc.dealloc(same_granule, expanded);
        }
    }
}
