# `@skellycode/cli` — Native npm Distribution (Zero `postinstall`)

This directory defines the zero-`postinstall` npm distribution layout for **SkellyCode** so teams can run:

```bash
npx -y --ignore-scripts @skellycode/cli overview
npx -y @skellycode/cli mcp
```

## Design
- **Zero install scripts:** Neither `@skellycode/cli` nor any `@skellycode/cli-*` platform package defines `preinstall`, `install`, or `postinstall` scripts, making them fully compatible with strict `--ignore-scripts` npm policies.
- **Native `optionalDependencies`:** npm/pnpm/yarn/bun automatically install only the matching `os`/`cpu` platform package (`linux-x64-musl`, `linux-arm64-musl`, `darwin-arm64`, `darwin-x64`, `win32-x64-msvc`, `win32-arm64-msvc`). Static musl binaries on Linux run across both glibc and musl distributions.
- **MCP Registry ownership:** `npm/cli/package.json` declares `"mcpName": "io.github.marmv-nodev/skellycode"` matching the root `server.json` manifest for `registry.modelcontextprotocol.io`.

## Release Packaging
During release CI (`.github/workflows/release.yml`), copy each release target binary into its matching `npm/platforms/<slug>/bin/skellycode[.exe]`, publish the 6 platform packages first, and then publish `npm/cli`.
