//! The stack of the caller's thread on Windows, made ready before a call
//! uses it.
//!
//! Windows gives a thread its stack a page at a time: the page below those
//! it has is a *guard page*, and touching it makes Windows give it, put the
//! guard one page lower and write the new end in the thread's `StackLimit`.
//! A function with a large frame touches the pages from `StackLimit` down,
//! one by one (`__chkstk`). All of it rests on `StackLimit` being true and on
//! the guard being next to it.
//!
//! INTEROP 2026-12-11 -- JDK 22 to 27 on Windows (JDK-8394484, repaired in
//! JDK 28): Java code may touch its stack below the guard page, and the JVM
//! then gives itself the pages down to there without telling Windows. The
//! guard is gone and `StackLimit` is above pages in use. A native function
//! that runs past those pages ends the process without a word (0xC0000005),
//! and one with a large frame writes zeros over frames in use. The JVM leaves
//! as little as 32 KB; the calls of this library need up to some 90 KB
//! (`docs/evaluating/stack.md`). So every function of the ABI begins with
//! [`ready`], which puts the guard back below the caller and goes down from
//! there as any program does: Windows itself gives the pages and corrects
//! `StackLimit`. It is no matter of KMIP: nothing that is sent changes.

/// How much stack a call finds ready below it: more than any call uses with
/// the deepest messages the limits allow (`tests/stack.rs` measures it). The
/// code of a debug build takes several times the stack.
pub const READY: usize = if cfg!(debug_assertions) {
    640 << 10
} else {
    256 << 10
};

/// Makes the running thread have [`READY`] bytes of stack below the caller,
/// or what there is of them. Nothing to do but on Windows, and there two
/// instructions when the thread has them already.
#[inline(always)]
pub(crate) fn ready() {
    #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
    windows::ready();
}

#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
mod windows {
    use std::arch::asm;
    use std::ffi::c_void;
    use std::ptr::null_mut;

    use super::READY;

    const PAGE: usize = 4096;
    /// Left untouched above the end of the stack, and above the pages a JVM
    /// protects there to notice that its stack is over.
    const KEPT: usize = 64 << 10;

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_GUARD: u32 = 0x100;

    /// `MEMORY_BASIC_INFORMATION` of `winnt.h`, for 64 bits.
    #[repr(C)]
    struct Region {
        base: usize,
        allocation: usize,
        allocation_protect: u32,
        partition: u16,
        size: usize,
        state: u32,
        protect: u32,
        kind: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThreadStackLimits(low: *mut usize, high: *mut usize);
        fn VirtualAlloc(
            address: *mut c_void,
            size: usize,
            allocation: u32,
            protect: u32,
        ) -> *mut c_void;
        fn VirtualQuery(address: *const c_void, region: *mut Region, length: usize) -> usize;
    }

    /// `StackLimit` of the running thread: the lowest page Windows has given
    /// it (`NT_TIB`, the first fields of the block of the thread).
    #[inline(always)]
    fn limit() -> usize {
        let limit: usize;
        // SAFETY: reads a field every thread of Windows has.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            asm!("mov {}, gs:[0x10]", out(reg) limit, options(nostack, preserves_flags, readonly));
            #[cfg(target_arch = "aarch64")]
            asm!("ldr {}, [x18, #0x10]", out(reg) limit, options(nostack, preserves_flags, readonly));
        }
        limit
    }

    #[inline(always)]
    pub(super) fn ready() {
        let mark = 0u8;
        let here = &raw const mark as usize;
        // The thread has every page from its limit up, whatever the JVM did.
        if here.wrapping_sub(READY) < limit() {
            prepare(here);
        }
    }

    /// Commits `size` bytes from `address` with `protect`; whether it could.
    fn commit(address: usize, size: usize, protect: u32) -> bool {
        // SAFETY: pages of this thread's own stack, below its frames or, with
        // the protection they have, among them.
        !unsafe { VirtualAlloc(address as *mut c_void, size, MEM_COMMIT, protect) }.is_null()
    }

    #[cold]
    #[inline(never)]
    fn prepare(here: usize) {
        let (mut low, mut high) = (0, 0);
        // SAFETY: two places for two addresses.
        unsafe { GetCurrentThreadStackLimits(&mut low, &mut high) };
        if here <= low || here >= high {
            return; // a stack that is not the thread's: its owner's business
        }
        // Clear of the frame of this function and of those it calls.
        let frame = here & !(PAGE - 1);
        let clear = frame.saturating_sub(2 * PAGE);
        let top = limit().min(clear);
        let Some(first) = top.checked_sub(PAGE) else {
            return;
        };
        let wanted = (here.saturating_sub(READY) & !(PAGE - 1)).max(low);
        let target = wanted.max(lowest(first, low, wanted).saturating_add(KEPT));
        if first < target {
            return; // the stack is nearly over: the call has what is left
        }
        // The pages above `first` that Windows has not given yet, if any.
        if top == clear && limit() > clear && !commit(clear, frame - clear, PAGE_READWRITE) {
            return;
        }
        // The guard that the JVM may have removed: touched, it is Windows
        // that gives the page, sets the next guard and corrects the limit.
        if !commit(first, PAGE, PAGE_READWRITE | PAGE_GUARD) {
            return;
        }
        touch(first);
        let mut reached = limit();
        while reached > target {
            let next = reached - PAGE;
            touch(next);
            if limit() >= reached {
                // Not a guard: a page that the JVM had given itself.
                if !commit(next, PAGE, PAGE_READWRITE | PAGE_GUARD) {
                    return;
                }
                touch(next);
                if limit() >= reached {
                    return;
                }
            }
            reached = limit();
        }
    }

    fn touch(page: usize) {
        // SAFETY: a page of this thread's stack that is committed, or the
        // guard below those.
        unsafe { (page as *const u8).read_volatile() };
    }

    /// The lowest address of the stack that can be used, going down from
    /// `first` and no further than it takes to reach `wanted`: pages the
    /// thread has, or that nobody has asked for. The pages a JVM protects at
    /// the end of its stack are neither.
    fn lowest(first: usize, low: usize, wanted: usize) -> usize {
        let mut lowest = first + PAGE;
        let mut at = first;
        loop {
            let mut region = Region {
                base: 0,
                allocation: 0,
                allocation_protect: 0,
                partition: 0,
                size: 0,
                state: 0,
                protect: 0,
                kind: 0,
            };
            // SAFETY: a place for the answer and its size.
            let told =
                unsafe { VirtualQuery(at as *const c_void, &mut region, size_of::<Region>()) };
            if told == 0 || region.allocation != low {
                return lowest;
            }
            match (region.state, region.protect) {
                (MEM_RESERVE, _) | (MEM_COMMIT, PAGE_READWRITE) => lowest = region.base,
                // The guard of Windows has pages nobody asked for below; that
                // of a JVM does not, and is not passed.
                (MEM_COMMIT, protect) if protect == PAGE_READWRITE | PAGE_GUARD => {}
                _ => return lowest,
            }
            if region.base <= low || region.base.saturating_add(KEPT) <= wanted {
                return lowest;
            }
            at = region.base - PAGE;
        }
    }

    #[cfg(test)]
    mod tests {
        use std::mem::MaybeUninit;
        use std::thread;

        use super::*;

        fn protection(address: usize) -> (u32, u32) {
            let mut region = MaybeUninit::<Region>::zeroed();
            // SAFETY: as in `lowest`; zero is a valid region.
            let region = unsafe {
                VirtualQuery(
                    address as *const c_void,
                    region.as_mut_ptr(),
                    size_of::<Region>(),
                );
                region.assume_init()
            };
            (region.state, region.protect)
        }

        /// Uses `SIZE` bytes of stack, every page of it.
        #[inline(never)]
        fn use_stack<const SIZE: usize>() -> usize {
            let mut bytes = [1u8; SIZE];
            std::hint::black_box(&mut bytes);
            bytes
                .iter()
                .step_by(1024)
                .map(|byte| usize::from(*byte))
                .sum()
        }

        /// What a JVM does when Java code touches `below` bytes under its
        /// frame and the guard page is nearer than that.
        fn as_the_jvm_does(below: usize) {
            let mark = 0u8;
            let here = std::hint::black_box(&raw const mark) as usize;
            let (mut low, mut high) = (0, 0);
            // SAFETY: as in `prepare`.
            unsafe { GetCurrentThreadStackLimits(&mut low, &mut high) };
            let address = (here - below) & !(PAGE - 1);
            assert!(address < limit(), "the thread has that stack already");
            assert!(commit(address, high - address, PAGE_READWRITE));
            assert!(limit() > address, "Windows was told");
        }

        fn in_a_thread(size: usize, work: impl FnOnce() + Send + 'static) {
            let thread = thread::Builder::new().stack_size(size).spawn(work);
            thread.unwrap().join().unwrap();
        }

        #[test]
        fn a_healthy_thread_has_its_stack() {
            in_a_thread(2 << 20, || {
                ready();
                let here = here();
                assert!(limit() <= here - READY);
                assert_eq!(
                    use_stack::<{ READY - (64 << 10) }>(),
                    (READY - (64 << 10)) / 1024
                );
                // Nothing to do the second time.
                let before = limit();
                ready();
                assert_eq!(limit(), before);
            });
        }

        #[test]
        fn a_thread_the_jvm_left_without_its_guard_gets_it_back() {
            for below in [32 << 10, 48 << 10, 96 << 10, 200 << 10] {
                in_a_thread(2 << 20, move || {
                    as_the_jvm_does(below);
                    ready();
                    let limit = limit();
                    assert!(limit <= here() - READY);
                    let (state, protect) = protection(limit);
                    assert_eq!((state, protect), (MEM_COMMIT, PAGE_READWRITE));
                    let guard = protection(limit - PAGE);
                    assert_eq!(guard, (MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD));
                    assert_eq!(
                        use_stack::<{ READY - (64 << 10) }>(),
                        (READY - (64 << 10)) / 1024
                    );
                    // And past what was made ready, as in any thread.
                    assert_eq!(use_stack::<{ 1 << 20 }>(), 1024);
                });
            }
        }

        #[test]
        fn a_stack_that_is_nearly_over_is_left_as_it_is() {
            in_a_thread(128 << 10, || {
                let (mut low, mut high) = (0, 0);
                // SAFETY: as in `prepare`.
                unsafe { GetCurrentThreadStackLimits(&mut low, &mut high) };
                ready();
                assert!(limit() >= low + KEPT);
                assert_eq!(use_stack::<{ 16 << 10 }>(), 16);
            });
        }

        #[test]
        fn the_pages_a_jvm_protects_are_not_touched() {
            in_a_thread(512 << 10, || {
                let (mut low, mut high) = (0, 0);
                // SAFETY: as in `prepare`.
                unsafe { GetCurrentThreadStackLimits(&mut low, &mut high) };
                let guarded = PAGE_READWRITE | PAGE_GUARD;
                // Nearer than what is made ready in a debug build too.
                let zone = high - (256 << 10);
                assert!(commit(zone, 4 * PAGE, guarded));
                ready();
                assert_eq!(protection(zone), (MEM_COMMIT, guarded));
                assert!(limit() >= zone + KEPT);
            });
        }

        #[inline(never)]
        fn here() -> usize {
            let mark = 0u8;
            std::hint::black_box(&raw const mark) as usize
        }
    }
}
