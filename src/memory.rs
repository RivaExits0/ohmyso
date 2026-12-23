//! Virtual address-space layout and the deterministic guest heap allocator.
//!
//! The layout is intentionally boring and fixed: a reverse engineer who has
//! seen one `ohmyso` crash dump can read the next one without a map file.

/// Where `.so` `PT_LOAD` segments are mapped (load bias is applied here).
pub const BINARY_BASE: u64 = 0x0000_0000_0040_0000;
/// Start of the guest heap managed by [`HeapAllocator`].
pub const HEAP_BASE: u64 = 0x0000_0000_1000_0000;
/// Size of the guest heap region.
pub const HEAP_SIZE: u64 = 0x0400_0000; // 64 MiB
/// Start of the guest stack region.
pub const STACK_BASE: u64 = 0x0000_0000_7000_0000;
/// 8 MiB stack, per spec.
pub const STACK_SIZE: u64 = 0x0080_0000;
/// Initial `SP` (grows down from here, 16-byte aligned per AAPCS64).
pub const STACK_TOP: u64 = STACK_BASE + STACK_SIZE;
/// Trampoline/trap page region: executing here dispatches to a Rust handler.
pub const HOOK_BASE: u64 = 0x0000_0000_9000_0000;
/// Size of the trap region.
pub const HOOK_SIZE: u64 = 0x0010_0000; // 1 MiB
/// Sentinel return address placed in `LR`/`X30`; `emu_start` stops here.
pub const STOP_ADDR: u64 = 0x0000_0000_FFFF_0000;
/// Unicorn/host page size used everywhere for alignment.
pub const PAGE_SIZE: u64 = 0x1000;

/// Align `v` up to `align` (align must be a power of two).
pub const fn align_up(v: u64, align: u64) -> u64 {
    if align <= 1 {
        return v;
    }
    (v + align - 1) & !(align - 1)
}

/// Align `v` down to `align` (align must be a power of two).
pub const fn align_down(v: u64, align: u64) -> u64 {
    if align <= 1 {
        return v;
    }
    v & !(align - 1)
}

/// Round `v` up to a power of two (minimum 1).
pub const fn next_pow2(v: u64) -> u64 {
    if v <= 1 {
        return 1;
    }
    let mut p = 1u64;
    while p < v {
        p <<= 1;
    }
    p
}

/// Deterministic bump allocator with a simple free list.
///
/// Pure address arithmetic (no Unicorn dependency) so it is unit-testable and
/// behaves identically on every run — important when a solver diffs two runs.
/// `free`d blocks are reused best-fit-ish (first fit, split remainder).
#[derive(Debug, Clone)]
pub struct HeapAllocator {
    base: u64,
    size: u64,
    bump: u64,
    allocations: std::collections::HashMap<u64, usize>,
    freelist: Vec<(u64, usize)>,
}

impl HeapAllocator {
    /// Create an allocator over `[HEAP_BASE, HEAP_BASE + HEAP_SIZE)`.
    pub fn new() -> Self {
        Self {
            base: HEAP_BASE,
            size: HEAP_SIZE,
            bump: HEAP_BASE,
            allocations: std::collections::HashMap::new(),
            freelist: Vec::new(),
        }
    }

    /// Create an allocator over a custom region (used by unit tests).
    pub fn with_region(base: u64, size: u64) -> Self {
        Self {
            base,
            size,
            bump: base,
            allocations: std::collections::HashMap::new(),
            freelist: Vec::new(),
        }
    }

    /// Allocate `size` bytes with at least `align` alignment.
    /// Returns 0 on exhaustion (callers turn that into a guest `NULL`).
    pub fn alloc(&mut self, size: usize, align: usize) -> u64 {
        let align = next_pow2(align.max(1) as u64) as usize;
        let want = size.max(1);
        // First-fit in the free list.
        for i in 0..self.freelist.len() {
            let (addr, block_size) = self.freelist[i];
            let aligned = align_up(addr, align as u64);
            // Only reuse a block when alignment does not waste too much and
            // the block still fits; otherwise keep scanning so behaviour
            // stays deterministic.
            if aligned == addr && block_size >= want {
                self.freelist.remove(i);
                let alloc_size = align_up(want as u64, 8) as usize;
                if block_size > alloc_size + 16 {
                    let rem_addr = addr + alloc_size as u64;
                    let rem_size = block_size - alloc_size;
                    self.freelist.push((rem_addr, rem_size));
                }
                self.allocations.insert(addr, alloc_size);
                return addr;
            }
        }
        let addr = align_up(self.bump, align as u64);
        let alloc_size = align_up(want as u64, 8) as usize;
        let end = addr.checked_add(alloc_size as u64).unwrap_or(u64::MAX);
        if end > self.base.saturating_add(self.size) {
            return 0;
        }
        self.bump = end;
        self.allocations.insert(addr, alloc_size);
        addr
    }

    /// Release a previously allocated block. Unknown/double frees are ignored
    /// (guest code does this all the time; a solver should not crash on it).
    pub fn free(&mut self, addr: u64) {
        if addr == 0 {
            return;
        }
        if let Some(size) = self.allocations.remove(&addr) {
            self.freelist.push((addr, size));
        }
    }

    /// Size of a live allocation, if known.
    pub fn size_of(&self, addr: u64) -> Option<usize> {
        self.allocations.get(&addr).copied()
    }

    /// Bytes consumed from the bump pointer so far.
    pub fn used(&self) -> u64 {
        self.bump - self.base
    }

    /// Whether `addr` belongs to a live allocation.
    pub fn contains(&self, addr: u64) -> bool {
        self.allocations.contains_key(&addr)
    }
}

impl Default for HeapAllocator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_helpers() {
        assert_eq!(align_up(0x1001, PAGE_SIZE), 0x2000);
        assert_eq!(align_up(0x2000, PAGE_SIZE), 0x2000);
        assert_eq!(align_down(0x2fff, PAGE_SIZE), 0x2000);
        assert_eq!(align_up(17, 16), 32);
        assert_eq!(next_pow2(1), 1);
        assert_eq!(next_pow2(3), 4);
        assert_eq!(next_pow2(16), 16);
        assert_eq!(next_pow2(17), 32);
    }

    #[test]
    fn layout_invariants() {
        assert_eq!(STACK_TOP % 16, 0);
        assert!(BINARY_BASE < HEAP_BASE && HEAP_BASE < STACK_BASE && STACK_BASE < HOOK_BASE);
        assert!(HOOK_BASE < STOP_ADDR);
        assert_eq!(STACK_SIZE, 8 * 1024 * 1024);
    }

    #[test]
    fn bump_allocates_aligned_unique_blocks() {
        let mut h = HeapAllocator::with_region(0x1_0000, 0x1_0000);
        let a = h.alloc(24, 8);
        let b = h.alloc(24, 16);
        assert_ne!(a, 0);
        assert_ne!(b, 0);
        assert_ne!(a, b);
        assert_eq!(a % 8, 0);
        assert_eq!(b % 16, 0);
        assert!(h.contains(a));
        assert_eq!(h.size_of(a), Some(24));
    }

    #[test]
    fn free_then_realloc_reuses_block() {
        let mut h = HeapAllocator::with_region(0x1_0000, 0x1_0000);
        let a = h.alloc(64, 8);
        h.free(a);
        assert!(!h.contains(a));
        let b = h.alloc(32, 8);
        assert_eq!(a, b, "freed block should be reused first-fit");
        // Double free / free of unknown pointer must not panic.
        h.free(b);
        h.free(b);
        h.free(0);
        h.free(0xdead_0000);
    }

    #[test]
    fn exhaustion_returns_null() {
        let mut h = HeapAllocator::with_region(0x1_0000, 0x100);
        assert_ne!(h.alloc(0x80, 8), 0);
        assert_eq!(h.alloc(0x1000, 8), 0);
    }

    #[test]
    fn zero_size_alloc_still_unique() {
        let mut h = HeapAllocator::with_region(0x1_0000, 0x1_0000);
        let a = h.alloc(0, 8);
        let b = h.alloc(0, 8);
        assert_ne!(a, 0);
        assert_ne!(a, b);
    }
}
