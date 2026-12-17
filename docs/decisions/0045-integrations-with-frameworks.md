# 0045. Integrations with Spring Boot and ASP.NET Core: thin packages of their own

**Status:** Accepted · 2026-12-17. Adds to
[0025](0025-publishing-to-registries.md) (a seventeenth and an eighteenth
package), [0036](0036-crypto-agility-a-package-of-its-own.md) (agility stays
optional) and [0043](0043-envelope-encryption.md) (the envelope seals the key
ring of Data Protection)

## Context

Most Java services are Spring Boot applications and most C# services are
ASP.NET Core ones. Each wrote the same code around KMIPKit: read the
settings, open a pool, close it at the end, check the server for the
health endpoint. ASP.NET Core's Data Protection keeps its key ring in the
clear unless something encrypts it, and the usual answers (a certificate,
a cloud KMS) do not reach a KMIP server.

## Decision

1. **A package of its own for each framework**, `kmipkit-spring-boot-starter`
   (`bindings/java-spring-boot`, for Spring Boot 4.0 and later) and
   `KmipKit.AspNetCore` (`bindings/csharp-aspnetcore`, for .NET 8), each with
   its version, tag, changelog and release, first 1.1.0. A program that does
   not use the framework does not get it.
2. **Thin**: they read settings, make the objects of the binding and give
   them to the framework; everything goes through the binding's public API.
   The settings have the names of the command line `kmipkit` (0044), in each
   framework's own form (`kmipkit.server-name`, `KmipKit:ServerName`).
3. **The program's own wins**: each object (options, pool, envelope) is made
   only when the program has none of its own; a customizer (Java) or a
   delegate (C#) changes the options in code.
4. **Nothing connects at the start** unless asked (`connect-at-start`): an
   application starts when its KMS is down, and its health says so. The
   settings are checked at the start, and a wrong one is named.
5. **Health**: a Discover Versions with a timeout, through the pool; its
   details hold the versions or the error, never a secret.
6. **Agility stays optional**: in Java the starter uses `kmipkit-agility`
   when it is on the class path (an optional dependency, which costs
   nothing to a program without it). In C# a reference would force its
   native library on every program, so the guard is given through the
   delegate, as the guide shows.
7. **Data Protection**: an `IXmlEncryptor` and `IXmlDecryptor` seal each key
   of the ring with the envelope, under a context of their own, so that
   another sealed value cannot be put in the ring; the decryptor reaches the
   pool through the services, and former KMS keys open through
   `Envelope:Accept`.

## Consequences

- Two more packages to release, after the core of their language and at
  the version that has the envelope (docs/releases.md).
- The starter follows Spring Boot's lines: a new major line of Spring Boot
  may move classes (Boot 4 moved those of health), and the starter then
  needs a release.
- Spring's SSL bundles are not read: the library takes files, and turning a
  bundle's key stores back into PEM is not worth its code.
