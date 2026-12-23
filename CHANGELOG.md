# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initialized Git repository with `main` as the default branch and a
  cross-platform `.gitignore` covering dependencies, Wrangler state, build
  output, coverage, and environment files.
- Bootstrapped a Bun workspaces monorepo (`@vivere/config`, `@vivere/dns`,
  `@vivere/worker`) with strict shared TypeScript configuration
  (`strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, ESM,
  `bundler` module resolution).
- Added root tooling scripts for `typecheck`, `test`, `dev`, and `deploy`,
  with `trustedDependencies` configured for `workerd` and `esbuild`.
- Installed TypeScript, Vitest, Wrangler, `@cloudflare/workers-types`, and
  `@cloudflare/vitest-pool-workers`, and added a workspace smoke test.
- Initialized CodeGraph configuration and repository index.
- Added this changelog following Keep a Changelog and Semantic Versioning.
