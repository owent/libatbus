# libatbus Agent Guide

This is the canonical, self-contained cross-agent guide for this repository. Keep it short: put repeatable workflows in
`.agents/skills/*/SKILL.md`, keep `CLAUDE.md` as a lightweight bridge, and avoid redundant tool-specific prompt copies.
This repository manages its own AI agent prompts and skills; it must not depend on a parent or sibling repository guide.

**libatbus** is a high-performance asynchronous, tree-structured message bus with TCP, memory/shared-memory channels,
ECDH/ML-KEM-based encryption, compression, and topology-aware routing.

- **Repository**: <https://github.com/atframework/libatbus>
- **Languages**: C++ (C++17 required, C++17/C++20/C++23 features used when available)

## Project Map

- `include/`: public APIs, protocol definitions, channel exports, and internal details.
- `src/`: node, endpoint, connection, topology, channel, protocol, crypto/compression implementations.
- `test/case/`: private unit tests and cross-language protocol/auth vectors.
- `sample/`, `docs/`, `tools/`: examples, documentation, and utilities.
- `.agents/skills/`: engineering, build, testing, protocol/crypto, and AI-agent maintenance playbooks.

## Always-On Rules

- Respect the user's dirty workspace: inspect current file contents before editing and avoid unrelated reformatting.
- Start with the current task, nearest instructions, Skill index, and capabilities actually exposed by the active agent
  harness. Load full Skill bodies or tool-specific directories only when the task routes there; do not assume or install
  absent workflows, tools, modes, or extensions.
- Before a nontrivial plan or edit, inspect the relevant code, configs, docs, generated sources, tests, and current
  official docs for mutable external behavior. Separate verified facts from assumptions, then state the smallest plan
  and verification path.
- For test work, derive cases from verified behavior and risk. Exercise a contract-valid workflow with deterministic
  controls, then cover the highest-value boundaries and failures. Do not invent interfaces, fields, environments, or
  root causes; do not shape data only to make a test pass or add redundant cases for counts. When a check fails, fix
  the implementation or the case design; never weaken, skip, or loosen an existing assertion, add a retry, or widen a
  timeout merely to force green. If scope or prerequisites remain unclear, state assumptions and coverage gaps instead
  of claiming completeness.
- Match process to risk: use the shortest verified path for small changes; read `change-workflow` for defects and for
  cross-module behavior, public API/ABI, data model/migration, security, or deployment changes. Keep their scope and
  acceptance in one existing authoritative artifact or active task plan; do not initialize a methodology for ceremony.
- Never unconditionally `touch` or same-content overwrite code/resources consumed by `add_custom_command`,
  `add_custom_target`, `add_executable`, `add_library`, `target_sources`, or another dependency edge, whether generated,
  copied, or non-handwritten. Use content-stable writes and accurate `OUTPUT`/`BYPRODUCTS`/`DEPENDS`/`DEPFILE`; only
  dedicated non-consumed stamp files may be touched.
- Resolve `<BUILD_DIR>` before creating build trees or temporary files: read the nearest `.vscode/settings.json` for
  `cmake.buildDirectory`; if absent, infer from clangd `--compile-commands-dir=...` or an existing configured build
  tree; if no user setting is readable, use `build`.
- Put all CMake build trees, AI scratch files, script output/logs, and temporary data under `<BUILD_DIR>/...`; for agent
  scratch use `<BUILD_DIR>/_agent_tmp/...`. Never create ad-hoc temp files in the repository root.
- Read the matching `.agents/skills/*/SKILL.md` before C++ edit/review, build, test, protocol, crypto, or compression work.
- `include/libatbus_protocol.proto` is the wire-protocol source of truth; generated outputs should normally be
  regenerated, not edited by hand.
- After C++ edits, run `clang-format -i <file>` and verify with `clang-format --dry-run --Werror <file>` when practical.

## Terminal and Tooling

- On Windows use PowerShell 7+ (`pwsh.exe`); never use the legacy Windows PowerShell 5.1 (`powershell.exe`). Launch
  independent processes with `pwsh.exe -NoLogo -NoProfile`, and do not nest `cmd.exe`, Git Bash, WSL, or other shells
  unless the task explicitly requires it.
- Probe before use (`Get-Command <name>`): prefer an installed modern CLI tool (`rg`, `fd`, `sd`, `bat`, `jq`, ...)
  and fall back to PowerShell cmdlets or the traditional tool when it is absent.
- Write PowerShell defensively: single quotes unless expansion is needed, `${name}` for ambiguous boundaries,
  here-strings instead of heredocs, `& { ... } | ...` to pipe statement blocks, and full cmdlet names instead of
  ambiguous Unix aliases (`cat`, `find`, `where`).
- Read the `shell-tooling` skill for the full modern-tool inventory, install channels, agent practices, and
  PowerShell authoring rules before shell-heavy work or command-failure debugging.

## C++ Conventions

1. **C++ standard**: C++17 required.
2. **Include guards**: use `#pragma once`.
3. **Header/API visibility**: public non-template APIs must use `ATBUS_MACRO_API` (or the matching `*_API` macro) or
   `ATFW_UTIL_FORCEINLINE`; public template functions defined in headers may use `ATFW_UTIL_SYMBOL_VISIBLE`. Read
   `engineering-guidelines` for the ODR and internal-only rules.
4. **Exported ABI**: keep non-template implementations covered by `ATBUS_MACRO_API` or another `*_API` macro in `.cpp`
   files so ABI stays stable across compilers and build options.
5. **Naming**: follow existing `snake_case` APIs and `EN_ATBUS_ERR_*` error names.
6. **Error handling**: return `ATBUS_ERROR_TYPE` / negative error codes as existing code does.
7. **Protocol stability**: avoid renaming public protocol fields, enum values, or error codes unless migration is planned.
8. **Anonymous namespace + static**: in `.cpp` files, file-local functions should be inside an anonymous namespace **and**
   keep the `static` keyword.

   ```cpp
   namespace {
   static void my_helper() { /* ... */ }
   }  // namespace
   ```

## Skill Routing

Read the matching `.agents/skills/*/SKILL.md` before specialized work:

| Skill | Use when |
| --- | --- |
| `engineering-guidelines` | Writing/reviewing C++, header template visibility, or exported API ABI |
| `change-workflow` | Diagnosing defects or delivering nontrivial/high-risk changes with a reviewable contract |
| `build` | Configuring or building with CMake |
| `testing` | Running or writing private test-framework cases |
| `libatbus-protocol-crypto` | Working on protocol transport, ECDH/ML-KEM, ciphers, compression, framing, or auth |
| `ai-agent-maintenance` | Auditing or optimizing AI agent prompts, bridge files, and skills |
| `shell-tooling` | Running terminal commands, choosing modern CLI tools, or writing/debugging PowerShell |

## Agent File Compatibility

- `AGENTS.md` is canonical for tools that support hierarchical agent instructions.
- `.agents/skills/` is the portable project skill location; keep each `SKILL.md` focused and self-contained.
- Do not maintain `.github/copilot-instructions.md` copies when `AGENTS.md` and `.agents/skills/` cover the same rules.
- `CLAUDE.md` exists only to point Claude-compatible tools at this guide and `.agents/skills/`.
- Do not make this repository depend on root, sibling, or vendored-submodule prompt files.
- Keep skill folder names and frontmatter `name` values identical; descriptions are the discovery surface.
