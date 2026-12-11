# 0034. The stack of the caller's thread is made ready, on Windows

**Status:** Accepted · 2026-12-11. Adds to
[0033](0033-the-profile-probe.md), which solved it for the probe alone, and
to [0019](0019-the-c-abi.md)

## Context

On Windows, with the JDKs that have the defect JDK-8394484, an answer of a
server could end the Java process: no exception, no report, the exit code
0xC0000005. A server, hostile or not, could do it with an answer the library
says it accepts (64 levels of structures, the default `max_depth`).

What OpenJDK says of the defect, in the change that repairs it
([openjdk/jdk, pull request 33729](https://github.com/openjdk/jdk/pull/33729),
commit `eb4e83bddc`, in JDK 28): when Java code touches its stack below what
Windows has given it, the JVM commits the pages with `VirtualAlloc()`, "but
doing so does not update the `StackLimit` field" of the thread, and what uses
the stack afterwards "breaks the invariant expected by the Win32 API functions
like `__chkstk()`". Its author also says there that it "can cause stack memory
(including return addresses) to get corrupted". The change for JDK 27
([openjdk/jdk27u, 206](https://github.com/openjdk/jdk27u/pull/206)) was open
on 2026-12-11; that page adds that it is the same on x64 and ARM64. The page
of the issue itself refuses programs and was not read: nothing here is quoted
from it.

What we read in the source of the JVM and measured with a debugger: the pages
the JVM commits are those down to 32 KB below the Java frame, the guard page
Windows grows the stack with is lost among them, and a native function that
goes past the last one ends the process. It happens when compiled Java code
touches its stack past a page nobody has used yet, which a function of the
program that the library calls (a trace, a log) does.

What was measured on Windows Server with JDK 22 and 25, without this
decision and with it. Each number is how many runs the defect ended:

| Library | Program | Before | After |
|---|---|---|---|
| Debug | `DeepAnswersTest`: a trace function and the logs on, answers of 64 levels | 10 of 10 | 0 of 10 |
| Release | The same | 0 of 20 | 0 of 10 |
| Release | One JSON document of 64 levels, read just after Java code touched the stack of the thread 72 KB below its start | 20 of 20 | 0 of 10 |

The release library uses a quarter of the stack of the debug one. The last
row damages the thread on purpose: it is the defect at its plainest. So the
release library could be ended too, though no program was found that meets
the defect without help.

What the calls of the library need is in
[evaluating/stack.md](../evaluating/stack.md): on Windows, up to 28 KB for an
ordinary call and 106 KB for an answer in JSON 64 levels deep.

## Decision

- **Every function of the C ABI begins by making the stack below it ready**,
  on Windows (`crates/kmipkit-ffi/src/stack.rs`): 320 KB, 640 KB in a debug
  build. If the thread has them already, which it says itself (`StackLimit`),
  that is a comparison.
- **A healthy stack grows as any stack grows.** If the thread has its guard
  pages, the library touches the pages from the guard down, one by one, as
  the compiler's own `__chkstk` does: Windows gives each, moves the guard and
  corrects `StackLimit`. Nothing is asked of `VirtualAlloc`, and there is no
  moment without a guard. The repair of JDK 28 rests on the same.
- **Only a stack without its guard is repaired.** The library commits the
  pages down to the last one and, with them, those that will be the next
  guard, so that nothing is left to fail; then it puts a guard at the last
  one and touches it, and Windows does the rest.
- **It knows the guard of Windows from any other.** That of Windows is just
  below `StackLimit`: three pages, or one more than what a program asked
  Windows to keep for the handler of a stack overflow
  (`SetThreadStackGuarantee`; Rust asks for 20 KB in its threads). Its
  first pages may have been given already, in a new thread or by a JVM: what
  is left of it still makes the stack grow. Any other guard, or page that is
  neither the thread's nor free, is of somebody else, and the library stops
  above it.
- **It asks nothing of the program.** The option of the JVM that avoids the
  defect is no longer needed for this library.
- **It stops above the end of the stack**: 64 KB over it, or over the pages
  of somebody else (those a JVM protects to notice that its stack is over),
  and more if the program asked Windows to keep more. A call made with less
  stack than that left has what is left, as before.
- **A test holds every call to three quarters of what is made ready**, in
  each build and system of CI, and another reads answers 64 levels deep from
  Java, in the three encodings, in threads that the defect has reached.
- **The probe keeps its own thread.** It must not be cut, and it costs
  nothing to keep both.

The first version, never released, used `VirtualAlloc` in every thread. Two
reviews from outside found what was wrong in it, and the tests that show it
were written on Windows: it ended a healthy process (0xC00000FD, a stack
overflow) whose program had asked Windows to keep part of a small stack, and it passed over a guard of another runtime.

Measured again with the design above (Windows Server, 2026-12-11), with the
thread damaged on purpose and answers of 64 levels: without the repair the
process ended in 20 of 20 runs (JDK 22 and 25, debug and release), with it in
0 of 20.

## Why not

- **Less than 32 KB for every call.** The calls that connect are at 21 to
  28 KB, without counting what another version of OpenSSL or of Windows
  takes, and it would not be enough: with `StackLimit` wrong, a function of OpenSSL or of
  Windows with a frame of a page or more writes over frames in use, at any
  depth.
- **Deep answers, or every call, in a thread of the library's own.** The
  first leaves what is above. The second costs two switches of threads in
  each call and moves the functions of the program to another thread, or
  costs two more for each of them.
- **A decoder that does not recurse.** It is one of the uses of the stack,
  not all of them.
- **An option of the JVM in the documentation.** A library cannot rest on it.

## Consequences

- On Windows, each thread that calls the library has 320 KB of its stack
  committed, in any language: memory that counts for the process, of the
  stack the thread had reserved already. The first call of a thread takes
  some 120 microseconds more (page by page; it was some 50 with
  `VirtualAlloc`, and the safer way is worth the difference once in each
  thread); the others, 4 to 6 nanoseconds in all for
  the cheapest function, show no difference that repeats (measured on
  machines of GitHub).
- It holds for any program whose thread arrives in that state, not only Java.
- The stack a program gives its threads is its own business: with less than
  some 384 KB, the deepest messages may not fit, as in any system.
- The code that does it can go when no JDK in use has the defect.
