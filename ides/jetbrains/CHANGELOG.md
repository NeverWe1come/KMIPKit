# Changelog: KMIPKit for JetBrains IDEs

All notable changes to the plugin `io.github.kmipkit` (`ides/jetbrains`) are
written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: of its settings and its actions.

A change to the plugin adds a line under **Unreleased** in the same commit.

## [Unreleased]

The first release will be 1.1.0.

### Added

- The plugin (docs/editors.md), for IntelliJ IDEA, PyCharm, GoLand, Rider,
  CLion and RustRover 2025.3 and later: the JSON Schemas of policies, server
  profiles and the configuration file of `kmipkit`; live templates for Rust,
  C, C++, Java, Python, Go and YAML; the action *KMIPKit: Validate This
  Policy* and the problems of a policy in the editor, by `kmipkit policy
  validate`, with the tool's path in *Settings | Tools | KMIPKit*. Nothing
  runs in a project that is not trusted.
