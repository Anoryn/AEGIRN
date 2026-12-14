# Cargo build workflow

- `backend` and `src-tauri` are separate Cargo workspaces with independent lockfiles and default target directories.
- The Windows desktop launcher prepares `src-tauri/target` as an NTFS junction to a repository-specific sibling cache. Cargo and Tauri keep their existing target path. The migration renames that target directory on the same volume, so it does not copy, clean, or rebuild its contents.
- `backend/target` stays in place. Its `debug/aegirn-service.exe` and `debug/deps/aegirn_service.exe` are NTFS hard links, and service scripts rely on the existing executable path.
- `scripts/check-rust.ps1` runs a locked development check for the service package. Pass a crate name to check a narrower area, for example `scripts/check-rust.ps1 -Package aegirn-event-model`.
- Both workspaces use Thin LTO for Release builds. Development incremental compilation and the first-party crate debug information remain enabled. No symbols are stripped.
- Prefer the focused service check and crate-local tests during development. Run the Tauri development launcher for desktop UI work. Produce release installers only for an explicit release verification.

Inspect `backend/target/debug`, the external desktop cache, and the overall checkout separately when tracking disk usage. The external target cache remains on the same NTFS volume as the checkout.
