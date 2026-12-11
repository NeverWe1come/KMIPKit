# Installing and running

Part of the [Java guide](../java.md). What the binding needs, how to get it
into a project, and how the JVM must be started.

Two things make up the binding, and a program needs both:

| | What | Where it comes from |
|---|---|---|
| `kmipkit-0.2.0.jar` | The Java classes. No dependency: the module `java.base` only. | Maven Central, as `io.github.kmipkit:kmipkit:0.2.0` ([in a Maven or Gradle project](#in-a-maven-or-gradle-project)); or built with `mvn install` in `bindings/java` ([building from source](#building-from-source)) |
| `libkmipkit_c.so` (Linux), `libkmipkit_c.dylib` (macOS), `kmipkit_c.dll` (Windows) | The library itself, in Rust, behind its C ABI. Built for one system and processor. | The archive of the C release for the platform, `kmipkit_c-0.2.0-<platform>.tar.gz` (`.zip` on Windows) ([from a release's files](#from-a-releases-files)); or built with `cargo build -p kmipkit-ffi` |

The jar does not carry the native library. They are two files, and the JVM
is told where the second one is. They are released apart, each with its
own version: the jar needs a library of the binary interface it was
generated for (its ABI, `Kmip.abiVersion()`), see
[the library and the jar](#the-library-and-the-jar). The first release of
each was 0.1.0, the latest is 0.2.0: the jar is tagged `java-v0.2.0`, the
library `c-v0.2.0`, both of ABI 1.

## Requirements

Where the program runs:

| | Version | For |
|---|---|---|
| A Java runtime | 22 or later | The Foreign Function & Memory API (`java.lang.foreign`) is final from Java 22. Java 21 and earlier cannot load the classes: they are compiled for 22. |
| OpenSSL | 3.0 or later | The shared libraries (`libssl.so.3`, `libcrypto.so.3`), for a library built from source or from a Linux archive of a C release. The macOS and Windows archives carry OpenSSL built in ([OpenSSL in the prebuilt libraries](../releases.md#openssl-in-the-prebuilt-libraries)). |

To build the jar and the library from source, also:

| | Version | For |
|---|---|---|
| Maven | 3.9 or later | Building the jar. The build refuses older ones. |
| Rust | 1.94 or later | Building the native library ([platforms.md](../platforms.md#what-every-language-needs)). |
| OpenSSL's headers | 3.0 or later | Building the native library. |
| A C compiler | | The Rust build of OpenSSL's bindings needs one. The binding itself has no C code. |

On Windows with a JDK before 28, start Java with `-XX:StackShadowPages=38`: it
avoids [a defect of those JDKs](troubleshooting.md#on-windows-without-a-report)
that can end a program in any native library.

TLS is done by the native library, not by the JDK: `javax.net.ssl`,
`KeyStore` and the JDK's trust store play no part
([Connecting](connecting.md#openssl-not-the-jdks-tls)).

## In a Maven or Gradle project

The coordinates are **`io.github.kmipkit:kmipkit:<version>`**, published to
Maven Central by the release workflow with the release `java-vX.Y.Z`
([releases](../releases.md#maven-central)): the jar, its sources and its
Javadoc, each with a GPG signature (`.asc`) made with the project's
release key ([a signature from Maven
Central](../releases.md#a-signature-from-maven-central)). The jar of Maven
Central is the jar of the GitHub release, with no native library in it: the
library comes from a C release or a build
([from a release's files](#from-a-releases-files)). The group id is
expected to move to a domain of the project's own in a future MAJOR
version ([stability](stability.md#the-maven-coordinates)).

Maven:

```xml
<dependency>
  <groupId>io.github.kmipkit</groupId>
  <artifactId>kmipkit</artifactId>
  <version>0.2.0</version>
</dependency>
```

with `<maven.compiler.release>22</maven.compiler.release>` or later, and for
the tests, the two flags of [the next sections](#native-access) in the
`argLine` of the Surefire plugin:

```xml
<plugin>
  <artifactId>maven-surefire-plugin</artifactId>
  <configuration>
    <argLine>--enable-native-access=ALL-UNNAMED -Dkmipkit.library.path=/path/to/libkmipkit_c.so</argLine>
  </configuration>
</plugin>
```

Gradle (Kotlin DSL):

```kotlin
plugins { application }

repositories { mavenCentral() }

dependencies { implementation("io.github.kmipkit:kmipkit:0.2.0") }

val kmipkitFlags = listOf(
    "--enable-native-access=ALL-UNNAMED",
    "-Dkmipkit.library.path=/path/to/libkmipkit_c.so",
)
application {
    mainClass = "app.Main"
    applicationDefaultJvmArgs = kmipkitFlags
}
tasks.withType<Test> { jvmArgs(kmipkitFlags) }
```

The Maven dependency and the Gradle file were tried by hand against the test
server of the repository (Maven 3.9, Gradle 9, Java 25), before the first
release, with the jar taken from the local Maven repository (`mavenLocal()`
in Gradle) where `mvn install` had put it; the Surefire lines are those of
the binding's own `pom.xml`. No job of the continuous integration builds a
project that depends on the jar.

To use a version of the binding that is not released (a commit of `main`),
build it from source: `mvn install` puts it in the local Maven repository
under the version of its `pom.xml`, and Gradle reads that repository with
`repositories { mavenLocal() }`. Services and plugins that build a
dependency from its Git address (JitPack, Gradle's source dependencies) were
not tried; one that did would build only the jar, not the native library.

For a team, the same three jars can be put in the organisation's own
repository manager (as a proxy of Maven Central, or with its usual `deploy`
step); the native library is then distributed by whatever distributes
native code there (a system package, a container image layer). The project
has no recipe for the second ([stability](stability.md#known-gaps)).

## From a release's files

A release is two GitHub releases of the repository: the jar's, tagged
`java-vX.Y.Z`, and the native library's, tagged `c-vA.B.C`, each with its
own version ([what a release contains](../releases.md#what-a-release-contains)).
Check what you download against the release's `SHA256SUMS` and its
attestations first ([checking a download](../releases.md#checking-a-download)).

**The native library.** The jar has none: it comes from the archive of a
`c-vA.B.C` release for the platform the program runs on,
`kmipkit_c-A.B.C-<platform>.tar.gz` (`.zip` on Windows), of the ABI the jar
was generated for, the release it was generated against or a newer one
([the library and the jar](#the-library-and-the-jar)). The platforms are
`linux-x86_64`, `linux-aarch64`, `macos-arm64`, `macos-x86_64` and
`windows-x86_64` ([which systems each runs on](../releases.md#what-a-release-contains)).
Unpack it anywhere: the library is one file of it, and the JVM is given
that **file**:

| Platform | The file, in the unpacked archive | |
|---|---|---|
| Linux | `lib/libkmipkit_c.so` | Links to the system's OpenSSL 3. |
| macOS | `lib/libkmipkit_c.dylib` | OpenSSL inside. |
| Windows | `bin/kmipkit_c.dll` | OpenSSL inside. |

```bash
curl -LO https://github.com/NeverWe1come/KMIPKit/releases/download/c-v0.2.0/kmipkit_c-0.2.0-linux-x86_64.tar.gz
tar -xzf kmipkit_c-0.2.0-linux-x86_64.tar.gz
java --enable-native-access=ALL-UNNAMED \
     -Dkmipkit.library.path=$PWD/kmipkit_c-0.2.0-linux-x86_64/lib/libkmipkit_c.so \
     -cp kmipkit-0.2.0.jar:app.jar app.Main
```

`-Dkmipkit.library.path` names the file, not its directory
([finding the native library](#finding-the-native-library)). The headers,
the static library and `kmipkit.pc` of the archive are for C programs:
Java needs none of them. [What to ship](#what-to-ship) is the same as for
a build.

**The jar, without Maven Central.** The `java-vX.Y.Z` release has
`kmipkit-X.Y.Z.jar`, `kmipkit-X.Y.Z-sources.jar`,
`kmipkit-X.Y.Z-javadoc.jar` and `kmipkit-X.Y.Z.pom`: the files Maven
Central serves, without their signatures. A program run by hand needs only
the jar, on the class path; the jar has no dependency. To use them from
Maven or Gradle without Maven Central, put them in the local Maven
repository:

```bash
mvn install:install-file -Dfile=kmipkit-0.2.0.jar -DpomFile=kmipkit-0.2.0.pom \
    -Dsources=kmipkit-0.2.0-sources.jar -Djavadoc=kmipkit-0.2.0-javadoc.jar
```

The project then depends on `io.github.kmipkit:kmipkit` as in
[the section above](#in-a-maven-or-gradle-project), reading `mavenLocal()`.

## Building from source

For a platform no C release has an archive for, a library that links to
the system's OpenSSL everywhere, or a commit that is not released:

```bash
git clone https://github.com/NeverWe1come/KMIPKit
cd KMIPKit
cargo build -p kmipkit-ffi --release                     # target/release/libkmipkit_c.so
mvn -q -f bindings/java/pom.xml install -DskipTests
```

`--release` is the build to deploy: about 11 MB on Linux, against nearly
100 MB for the debug build that `cargo build -p kmipkit-ffi` leaves in
`target/debug/`. Both behave the same.

`mvn install` compiles the classes, makes three jars in
`bindings/java/target/` and copies them to the local Maven repository
(`~/.m2/repository/io/github/kmipkit/kmipkit/0.2.0/`):

| File | What |
|---|---|
| `kmipkit-0.2.0.jar` | The library. |
| `kmipkit-0.2.0-sources.jar` | Its sources, for the IDE. |
| `kmipkit-0.2.0-javadoc.jar` | Its Javadoc, for the IDE. |

`-DskipTests` skips the tests of the binding, which need the debug build of
the native library and of the test server
(`cargo build -p kmipkit-ffi -p kmipkit-test-server`); without the flag,
`mvn install` runs them ([how it is tested](internals.md#how-it-is-tested)).
A jar built at a commit after a release still says the version of its
`pom.xml`, which is the last release's until the next one is prepared: in
the local Maven repository it takes the place of the released jar of that
version.

**Kotlin and Scala** call the same classes: there is nothing Java-only in
the interface (no annotation processor, no reflection asked of the caller).
The classes carry no nullability annotations, so Kotlin sees platform types;
the Javadoc of each method says when it returns null. Neither language is
tested by this project.

## Native access

The binding calls native code, which Java treats as a *restricted*
operation: the JVM wants to be told that the program allows it.

```bash
java --enable-native-access=ALL-UNNAMED -cp kmipkit-0.2.0.jar:app.jar app.Main
```

| The jar is on | Flag |
|---|---|
| The class path (`-cp`, the usual case) | `--enable-native-access=ALL-UNNAMED` |
| The module path (`--module-path`) | `--enable-native-access=io.github.kmipkit` |

`ALL-UNNAMED` allows native calls to everything on the class path, not only
to this jar: the class path has no finer grain. The module path has, and
names this library alone.

**Without the flag** Java 22 to 25 still run the program, and print this on
standard error the first time the library is used:

```text
WARNING: A restricted method in java.lang.foreign.SymbolLookup has been called
WARNING: java.lang.foreign.SymbolLookup::libraryLookup has been called by io.github.kmipkit.Library in an unnamed module (file:/app/lib/kmipkit-0.2.0.jar)
WARNING: Use --enable-native-access=ALL-UNNAMED to avoid a warning for callers in this module
WARNING: Restricted methods will be blocked in a future release unless native access is enabled
```

As the last line says, a later Java will refuse instead of warning. Java 24
and later can be told to refuse already, which is what that future looks
like:

```text
$ java --illegal-native-access=deny -cp kmipkit-0.2.0.jar:app.jar app.Main
Exception in thread "main" java.lang.UnsatisfiedLinkError: native access is denied to KMIPKit: start Java with --enable-native-access=ALL-UNNAMED, or =io.github.kmipkit for a jar on the module path (docs/java/install.md#native-access)
Caused by: java.lang.IllegalCallerException: Illegal native access from an unnamed module (file:/app/lib/kmipkit-0.2.0.jar)
```

So: give the flag now, wherever the JVM is started.

| Started by | Where the flag goes |
|---|---|
| `java` on a command line or in a script | On the command line, before `-cp` or `-jar`. |
| `java -jar app.jar` | The same; or the line `Enable-Native-Access: ALL-UNNAMED` in the manifest of `app.jar` itself. |
| Something that hides the command line | The environment variable `JDK_JAVA_OPTIONS`, which the `java` launcher reads. |
| Maven Surefire, Gradle | `argLine`, `jvmArgs`: [above](#in-a-maven-or-gradle-project). |

The manifest of `kmipkit-0.2.0.jar` has `Enable-Native-Access: ALL-UNNAMED`
too, but Java reads that attribute only from the jar given to `java -jar`:
it serves the command of the jar ([the probe](probe.md#the-command)), and for
a library on the class path it changes nothing.

## Finding the native library

The library is loaded the first time a class of the binding needs it, once
per JVM. It is looked for in this order:

| | Where | Meant for |
|---|---|---|
| 1 | The file named by the system property `kmipkit.library.path` | A deployment that knows where it put the file: `-Dkmipkit.library.path=/opt/app/lib/libkmipkit_c.so` |
| 2 | The file named by the environment variable `KMIPKIT_LIBRARY` | The same, when the command line is not yours. |
| 3 | Where the system's loader looks for a library called `kmipkit_c` | A library installed on the system: `LD_LIBRARY_PATH` and the system's directories on Linux, `DYLD_LIBRARY_PATH` on macOS, the directory of the program and `PATH` on Windows. |
| 4 | The directories of `java.library.path` | `-Djava.library.path=/opt/app/lib` |

The first two name the **file**, not its directory. A file named and not
found is an error at once; the search does not go on to the next row.

The file's own dependencies are found by the system, not by Java: OpenSSL 3
must be where the system's loader finds it, unless the library carries it
(the macOS and Windows archives of a C release do). For a library built from
source on Windows, that means the directory of OpenSSL's DLLs in `PATH`
(`C:\Program Files\OpenSSL\bin` in the project's tests).

Only 64-bit systems are supported: the binding refuses to load on a 32-bit
JVM.

A library that cannot be used fails no class of the binding: every use of
it throws the same `UnsatisfiedLinkError`, which names the file and why.

When it is not found, see
[troubleshooting](troubleshooting.md#unsatisfiedlinkerror-the-library-is-not-found).

### The library and the jar

The jar is generated for one binary interface of the C library, its ABI
(`Abi.ABI_VERSION`, `1` today). When the library is loaded, the jar asks
it its ABI (`kmip_abi_version()`) and refuses one of another, unless the
system property `kmipkit.library.checkAbi` is `false`
([troubleshooting](troubleshooting.md#the-library-has-another-abi)).
`Kmip.abiVersion()` gives the ABI of the library loaded, and
`Kmip.libraryVersion()` its version, for information.

A jar and a library work together when they have the same ABI and the
library is the release the jar was generated against, or a newer one
([releases](../releases.md#the-abi-of-the-c-library)). The jar of
`java-v0.2.0` and the library of `c-v0.2.0` are such a pair, and so are a
jar and a library built from the same commit. An older
library of the same ABI may lack a function the jar has: calling it
throws `UnsupportedOperationException`.

## The module path

The jar has no `module-info`: it is an automatic module named
`io.github.kmipkit` (the `Automatic-Module-Name` of its manifest). A modular
program writes `requires io.github.kmipkit;` and is started like this:

```bash
java --module-path kmipkit-0.2.0.jar:app.jar \
     --enable-native-access=io.github.kmipkit \
     -Dkmipkit.library.path=/opt/app/lib/libkmipkit_c.so \
     --module app/app.Main
```

Loading the automatic module this way, with the flag naming it, was run by
hand on Java 22 and 25. The tests of the project use the class path. A
runtime image made with `jlink` was not tried: `jlink` does not take
automatic modules.

## What to ship

| | |
|---|---|
| `kmipkit-0.2.0.jar` | With the program's other jars. |
| The native library | One build per system and processor the program runs on, of the jar's ABI: from the same commit as the jar, or a release of `kmipkit_c` of that ABI, the one the jar was generated against or newer ([the library and the jar](#the-library-and-the-jar)). |
| OpenSSL 3 | Installed on the machine or in the image; it is not inside a library built from source or a Linux archive of a release. The macOS and Windows archives carry it. |
| The two flags | `--enable-native-access` and, unless the library is on the system's path, `-Dkmipkit.library.path`. |

On Linux the native library also links to the C library it was built
against (glibc): build it on a system no newer than the oldest it runs on.
A build for musl (Alpine) is not tested.

## Where it is tested

On every change, and every week, `.github/workflows/java.yml` builds the
native library and runs the whole test suite of the binding (`mvn install`)
on six combinations:

| | Java 22 | Java 25 |
|---|:---:|:---:|
| Linux x86-64 (`ubuntu-latest`) | yes | yes |
| macOS arm64 (`macos-latest`) | yes | yes |
| Windows x86-64 (`windows-latest`) | yes | yes |

The JDK is Eclipse Temurin. 22 is the oldest Java the binding runs on; 25 is
the long-term-support release current when this was written. Other JDK
builds and the versions between are not tested. What no job covers (Linux on
arm64, musl, 32-bit systems) is in
[platforms.md](../platforms.md#what-is-not-tested).
