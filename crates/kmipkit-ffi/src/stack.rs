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
//! as little as 32 KB; the calls of this library need up to some 110 KB
//! (`docs/evaluating/stack.md`). So every function of the ABI begins with
//! `ready`. In a healthy thread it touches the pages the call may need, one
//! by one, and Windows gives them, as whenever a stack grows. Where the guard
//! is missing it commits them itself and puts a guard at the last one:
//! touched, Windows puts the next one below and corrects `StackLimit`. It is
//! no matter of KMIP: nothing that is sent changes.

/// How much stack a call finds ready below it: more than any call uses with
/// the deepest messages the limits allow (`tests/stack.rs` measures it). The
/// code of a debug build takes several times the stack.
pub const READY: usize = if cfg!(debug_assertions) {
    640 << 10
} else {
    320 << 10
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

    use super::READY;

    const PAGE: usize = 4096;
    /// Left untouched above the end of the stack, and above any page that is
    /// neither the thread's nor free: those a JVM protects to notice that its
    /// stack is over, or the guard of another runtime.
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
        fn SetThreadStackGuarantee(bytes: *mut u32) -> i32;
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
        if here.saturating_sub(READY) < limit() {
            prepare();
        }
    }

    /// Commits `size` bytes from `address` with `protect`; whether it could.
    fn commit(address: usize, size: usize, protect: u32) -> bool {
        // SAFETY: pages of this thread's own stack, below its frames or, with
        // the protection they have, among them.
        !unsafe { VirtualAlloc(address as *mut c_void, size, MEM_COMMIT, protect) }.is_null()
    }

    /// The pages that begin at `address` and are alike, up to where they end.
    /// `None` if Windows does not say.
    fn region(address: usize) -> Option<Region> {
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
            unsafe { VirtualQuery(address as *const c_void, &mut region, size_of::<Region>()) };
        (told != 0 && region.size != 0).then_some(region)
    }

    /// The stack a program asked Windows to keep for the handler of a stack
    /// overflow (`SetThreadStackGuarantee`): Windows ends a thread that
    /// touches its guard with less than this below.
    fn guaranteed() -> usize {
        let mut bytes = 0;
        // SAFETY: a place for a number; 0 asks and changes nothing.
        match unsafe { SetThreadStackGuarantee(&mut bytes) } {
            0 => 0,
            _ => bytes as usize,
        }
    }

    #[cold]
    #[inline(never)]
    fn prepare() {
        let mark = 0u8;
        let here = &raw const mark as usize;
        let (mut low, mut high) = (0, 0);
        // SAFETY: two places for two addresses.
        unsafe { GetCurrentThreadStackLimits(&mut low, &mut high) };
        if here <= low || here >= high {
            return; // a stack that is not the thread's: its owner's business
        }
        let guard = PAGE + guaranteed().next_multiple_of(PAGE);
        let kept = KEPT.max(guard + 2 * PAGE);
        let limit = limit();
        // Below the limit a healthy thread has the guard of Windows: a page,
        // and those of the guarantee.
        let mut below = limit;
        while below > low
            && limit - below < guard
            && region(below - PAGE).is_some_and(|page| {
                page.state == MEM_COMMIT && page.protect == PAGE_READWRITE | PAGE_GUARD
            })
        {
            below -= PAGE;
        }
        let wanted = (here.saturating_sub(READY) & !(PAGE - 1)).max(low);
        let floor = free_down_to(wanted.saturating_sub(kept).max(low), below, low);
        let target = wanted.max(floor.saturating_add(kept));
        if target >= limit {
            return; // the stack is nearly over: the call has what is left
        }
        if below < limit {
            grow(target);
        } else if target < here.saturating_sub(4 * PAGE) {
            // Clear of the frames of this function and of those it calls.
            repair(target, guard);
        }
    }

    /// Grows the stack of a healthy thread as any function does that uses it:
    /// touches the guard, and Windows gives the page, puts the guard below
    /// and corrects the limit.
    fn grow(target: usize) {
        let mut limit = self::limit();
        while limit > target {
            // SAFETY: the guard page of this thread's stack, which Windows
            // gives to whoever touches it.
            unsafe { ((limit - PAGE) as *const u8).read_volatile() };
            let now = self::limit();
            if now >= limit {
                return;
            }
            limit = now;
        }
    }

    /// Gives a thread that has no guard the pages down to `target` and a
    /// guard there.
    fn repair(target: usize, guard: usize) {
        let Some(size) = limit().checked_sub(target) else {
            return;
        };
        // With the pages that will be the next guard, so that nothing is
        // left to fail when this one is touched. If the second step fails
        // the thread is as it was, without a guard, and has more stack.
        if commit(target - guard, guard + size, PAGE_READWRITE)
            && target < limit()
            && commit(target, PAGE, PAGE_READWRITE | PAGE_GUARD)
        {
            // SAFETY: a page of this thread's stack, committed just now.
            unsafe { (target as *const u8).read_volatile() };
        }
    }

    /// How far down from `top`, and no further than `floor`, every page of the
    /// stack is the thread's or one that nobody has asked for. A guard is
    /// neither, whoever put it: that of Windows is above `top`.
    fn free_down_to(floor: usize, top: usize, low: usize) -> usize {
        let mut free = floor;
        let mut at = floor;
        while at < top {
            let Some(region) = region(at) else {
                return top;
            };
            at = region.base + region.size;
            let usable = region.allocation == low
                && matches!(
                    (region.state, region.protect),
                    (MEM_RESERVE, _) | (MEM_COMMIT, PAGE_READWRITE)
                );
            if !usable {
                free = at;
            }
        }
        free.min(top)
    }

    #[cfg(test)]
    mod tests {
        use std::thread;

        use super::*;

        const GUARDED: (u32, u32) = (MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);

        fn protection(address: usize) -> (u32, u32) {
            let region = region(address).unwrap();
            (region.state, region.protect)
        }

        /// The two ends of the stack.
        fn ends() -> (usize, usize) {
            let (mut low, mut high) = (0, 0);
            // SAFETY: as in `prepare`.
            unsafe { GetCurrentThreadStackLimits(&mut low, &mut high) };
            (low, high)
        }

        /// Makes the stack ready at every depth, a kilobyte at a time, down
        /// to `end`.
        #[inline(never)]
        fn ready_all_the_way_down(end: usize) -> usize {
            let mut bytes = [1u8; 1024];
            std::hint::black_box(&mut bytes);
            ready();
            let below = match here() > end {
                true => ready_all_the_way_down(end),
                false => 0,
            };
            below + usize::from(std::hint::black_box(&bytes)[7])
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
            let (_, high) = ends();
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
                // As Windows leaves it: its guard, and nothing asked for
                // below.
                assert_eq!(protection(limit() - PAGE), GUARDED);
                assert_eq!(protection(limit() - 2 * PAGE).0, MEM_RESERVE);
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
                    assert_eq!(protection(limit - PAGE), GUARDED);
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
                let (low, _) = ends();
                ready();
                assert!(limit() >= low + KEPT);
                assert_eq!(use_stack::<{ 16 << 10 }>(), 16);
            });
        }

        /// At every depth of a stack, down to where little of it is left, in
        /// a healthy thread and in one without its guard.
        #[test]
        fn a_stack_can_be_made_ready_until_it_is_over() {
            for size in [128 << 10, 256 << 10, READY + (64 << 10)] {
                for damaged in [false, true] {
                    in_a_thread(size, move || {
                        let (low, _) = ends();
                        if damaged {
                            as_the_jvm_does(48 << 10);
                        }
                        assert!(ready_all_the_way_down(low + (40 << 10)) > 40);
                        assert!(limit() > low);
                    });
                }
            }
        }

        /// Windows ends a thread that touches its guard with less stack below
        /// than the program asked it to keep.
        #[test]
        fn the_stack_a_program_asked_windows_to_keep_is_left() {
            for kept in [16 << 10, 64 << 10, 128 << 10, 200 << 10] {
                for size in [384 << 10, READY, 2 << 20] {
                    for damaged in [false, true] {
                        in_a_thread(size, move || {
                            let (low, _) = ends();
                            let mut bytes = kept;
                            // SAFETY: a place for a number.
                            assert_ne!(unsafe { SetThreadStackGuarantee(&mut bytes) }, 0);
                            assert!(guaranteed() >= kept as usize);
                            if damaged {
                                as_the_jvm_does(48 << 10);
                            }
                            ready();
                            assert!(limit() >= low + kept as usize);
                            assert!(limit() <= (here() - READY).max(low + (300 << 10)));
                            assert_eq!(protection(limit() - PAGE), GUARDED);
                            assert_eq!(use_stack::<{ 16 << 10 }>(), 16);
                        });
                    }
                }
            }
        }

        /// A guard somewhere in the stack, with pages nobody asked for below:
        /// that of a runtime that gives its code less than the whole stack.
        #[test]
        fn the_guard_of_another_runtime_is_not_passed() {
            for pages in [1, 4] {
                for damaged in [false, true] {
                    in_a_thread(READY + (64 << 10), move || {
                        let (low, _) = ends();
                        let (zone, end) = (low + (128 << 10), low + (128 << 10) + pages * PAGE);
                        assert!(commit(zone, end - zone, PAGE_READWRITE | PAGE_GUARD));
                        if damaged {
                            as_the_jvm_does(48 << 10);
                        }
                        let before = limit();
                        ready();
                        for page in (zone..end).step_by(PAGE) {
                            assert_eq!(protection(page), GUARDED);
                        }
                        assert_eq!(protection(zone - PAGE).0, MEM_RESERVE);
                        assert!(limit() >= end + KEPT);
                        assert!(limit() < before);
                    });
                }
            }
        }

        #[test]
        fn the_pages_a_jvm_protects_are_not_touched() {
            in_a_thread(256 << 10, || {
                let (low, _) = ends();
                // As a JVM does, at the very end of the stack.
                let zone = 4 * PAGE;
                assert!(commit(low, zone, PAGE_READWRITE | PAGE_GUARD));
                as_the_jvm_does(32 << 10);
                let before = limit();
                ready();
                assert_eq!(protection(low), GUARDED);
                assert!(limit() >= low + zone + KEPT);
                assert!(limit() < before);
            });
        }

        #[inline(never)]
        fn here() -> usize {
            let mark = 0u8;
            std::hint::black_box(&raw const mark) as usize
        }
    }
}
