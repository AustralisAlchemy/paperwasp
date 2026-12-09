# Paperwasp

A polite, resumable, lossless archiver for **SMF 2.1.7** forums written in **C# / .NET 10** for Windows and Linux.

Paperwasp authenticates with a member account, stores a redacted and Zstd-compressed immutable copy of every HTTP response in `raw.sqlite`, extracts structured versioned tables into `archive.sqlite`, keeps archives current with a weekly sync, builds a script-free static offline mirror, and serves a hardened localhost web reader with full-text search.

---

## Documentation

Full, publication-grade PDF documentation is included in [`docs/`](docs/):

- **[User & Technical Documentation (`docs/Paperwasp-Documentation.pdf`)](docs/Paperwasp-Documentation.pdf)** — Installation, first-run setup, credentials, full crawl & weekly sync workflows, offline mirror, local web reader, interactive DOS menu & Settings UI, complete CLI command reference, and `config.toml` guide.
- **[Codebase Architecture & Module Reference (`docs/Paperwasp-Codebase-Documentation.pdf`)](docs/Paperwasp-Codebase-Documentation.pdf)** — Complete developer reference covering all 4 projects, 96 C# files, security invariants, networking stack, SMF 2.1.7 parsers, SQLite schemas, terminal UI engine, and test harness.

---

## Key Features

- **Compiled Politeness & Safety Boundaries**
  - Strict single-flight crawl pacing (3–5 s default, compiled 2.0 s floor), adaptive server-latency slowdown, quiet hours, and exponential backoff.
  - Typed request factories + strict URL allowlist (HTTPS, exact forum host, no logout/PM/admin/redirect boards, manual redirect cap of 3 hops, 25 MB response cap).
  - IL-bytecode network isolation verified on every test run (`NetworkIsolationTests`): only `Fetcher` and `AssetFetcher` may reference networking APIs.
  - Two-tier secret redaction (`LogRedactor` and `PageRedactor`) plus OS-backed credential and cookie encryption (Windows Credential Manager + DPAPI, Linux `secret-tool` + AES-256-GCM, or POSIX `0600` file store).
- **Lossless Raw Store & Deterministic Extraction**
  - Every HTTP exchange is committed to `raw.sqlite` (SHA-256 content-addressed, Zstd level 12 with optional dictionary training) before any structured table is updated.
  - `archive.sqlite` tracks post edit history (`post_versions`), topic moves, quotes, links, media, mentions, attachments, member observations, and missing-content transitions (`suspected` → `confirmed` → `reappeared`) with a mass-deletion circuit breaker.
  - `paperwasp reparse --twice` deterministically rebuilds all 23 content tables from `raw.sqlite` and verifies identical SHA-256 digests.
- **Weekly Sync & Windows Task Scheduler**
  - Incremental board/topic discovery, recent-posts feed cross-check, rolling 1/26th re-verification, `VACUUM INTO` backups, and self-contained headless scheduling (`paperwasp schedule install`).
- **Offline Mirror & Localhost Web Reader**
  - `paperwasp mirror` builds a zero-script static HTML mirror with local assets and attachments (also runs incrementally during crawls when `[mirror] live = true`).
  - `paperwasp serve` launches an offline Kestrel reader at `http://127.0.0.1:8642/` with SQLite FTS5 whole-word and trigram substring search, strict `script-src 'none'` CSP, HTML sanitization, and DNS-rebinding protection.
- **Interactive Terminal UI & Full CLI**
  - Run `paperwasp` with no arguments for the double-buffered DOS-style menu, live Settings editor, rainbow plasma desktop (`PAPERWASP_CALM=1` for classic blue), and 13-line live run panel.

---

## Requirements

- **.NET 10 SDK** (for building from source or publishing)
- **Windows x64** or **Linux x64** (macOS is excluded because `RunLock` relies on OS byte-range file locking)
- On Linux: `libsecret-tools` (`secret-tool`) for keyring credential storage, or `[credentials] store = "file"`

---

## Build, Test & Publish

```powershell
# Restore, build, and run all 326 offline tests
dotnet build Paperwasp.slnx
dotnet test Paperwasp.slnx
```

### Publish a Single-File Executable

**Windows x64:**

```powershell
dotnet publish src\Paperwasp.Cli -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o dist
```

**Linux x64:**

```bash
dotnet publish src/Paperwasp.Cli -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true -o dist
```

---

## Quick Start

1. **Create your configuration:**
   - Launch `paperwasp` interactively in a terminal to run the guided first-run setup wizard, **or**
   - Copy `config.example.toml` to `config.toml` and fill in `[forum]` (`base_url`, `member_id`, `display_name`) and `[paths]` (`data_dir`, `backup_dir`).
2. **Store credentials (never saved in `config.toml`):**
   ```powershell
   paperwasp credentials set
   paperwasp doctor
   ```
3. **Verify login & inspect forum layout:**
   ```powershell
   paperwasp login-test --dry-run
   paperwasp login-test
   paperwasp recon
   paperwasp recon --report
   ```
4. **Crawl, browse, and keep current:**
   ```powershell
   paperwasp crawl --listings
   paperwasp crawl --topics
   paperwasp crawl --members
   paperwasp serve          # Browse & search at http://127.0.0.1:8642/
   paperwasp sync           # Weekly incremental update
   ```

Every networked command prints its request plan and requires typing `yes` before sending traffic (use `--dry-run` to preview without connecting).

---

## Repository Layout

```text
Paperwasp.slnx                 Solution file
Directory.Build.props          Shared .NET 10, nullable, warning-as-error & lock-file rules
config.example.toml            Annotated starter configuration template
assets/                        Application icon (ICO/PNG)
docs/
  Paperwasp-Documentation.pdf           User & Technical Documentation
  Paperwasp-Codebase-Documentation.pdf  Codebase Architecture & Module Reference
src/
  Paperwasp.Core/              Networking, SMF 2.1.7 parsers, SQLite storage, crawl/extract/sync/mirror
  Paperwasp.App/               Hardened localhost ASP.NET Core reader & FTS5 search index
  Paperwasp.Cli/               CLI commands, Settings editor, interactive DOS menu & live panel
tests/
  Paperwasp.Tests/             326 offline xUnit tests (in-memory FakeForum + IL network isolation)
```
