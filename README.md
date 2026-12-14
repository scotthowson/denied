# denied

Explains why Linux said `Permission denied`.

A permission check on Linux passes through several independent layers, and
the kernel reports the same error whichever one refuses. `denied` walks those
layers in turn, shows the evidence it read, and names the first one that says
no. It is read-only: it never changes your system.

```console
$ denied --user jellyfin /mnt/media/movies/film.mkv
Can jellyfin read /mnt/media/movies/film.mkv?

  ✗ Ownership, mode and ACLs  jellyfin cannot pass through /mnt/media: that needs x, but the other class grants ---
  ✓ Mount options             /mnt/media does not restrict this access
  – File attributes           only affects write access
  – SELinux                   not enabled on this system
  – AppArmor                  not enabled on this system

Root cause:
  jellyfin cannot pass through /mnt/media: that needs x, but the other class grants ---

Evidence:
  dr-xr-xr-x root:root /  (the other class grants r-x)
  drwxr-xr-x root:root /mnt  (the other class grants r-x)
  drwxr-x--- root:media /mnt/media  (the other class grants ---)

Suggested fix:
  Group media already has the access. Add jellyfin to it (applies at next login):
  sudo usermod -aG media jellyfin
  Or grant only this user:
  sudo setfacl -m u:jellyfin:x /mnt/media

No system changes have been made.
```

## Usage

```
denied [--user NAME|UID] [--access rwx] [--verbose] PATH
```

| Option | Meaning |
| --- | --- |
| `--user` | Whose access to diagnose. Defaults to you. |
| `--access` | Any of `r`, `w`, `x`. Defaults to `r`. |
| `--verbose` | Show the evidence for every layer, not only the failing one. |

Exit status is `0` when access is allowed, `1` when a cause was found and `2`
when `denied` could not determine the answer.

When you diagnose your own access, `denied` also asks the kernel for the real
answer and compares. If the kernel refuses and no layer explains it, the
report says "Unexplained" rather than guessing.

## What it checks today

| Layer | Status |
| --- | --- |
| Owner, group and mode bits on every directory in the path | Evaluated |
| POSIX ACLs, including the mask | Evaluated |
| Root's bypass of permission bits | Evaluated, assuming full capabilities |
| Read-only and `noexec` mounts | Evaluated |
| FUSE mounts without `allow_other` | Evaluated |
| Immutable and append-only attributes | Evaluated |
| Group membership not yet picked up by the session | Reported as a note |
| SELinux | Detected, label shown, policy not evaluated |
| AppArmor | Detected, policy not evaluated |

## Known limits

- Diagnosing another user reads the user database, so it cannot see that
  user's live session or any dropped capabilities.
- Inspecting directories you cannot enter yourself needs `sudo`.
- A symlink in the middle of a path is followed, but the directories leading
  to its target are only checked when `denied` can resolve the whole path.

## Roadmap

1. Containers: `--container NAME` for Docker and Podman, covering bind
   mounts, the container's user, user-namespace ID mapping and volume labels.
2. SELinux and AppArmor policy evaluation, using the audit log as evidence.
3. `--process PID` to diagnose a running program with its real credentials,
   capabilities, seccomp filter and systemd sandboxing.
4. Network filesystems: NFS root squash and ID mapping.
5. JSON output, then a TUI.
6. Packages for Fedora, Ubuntu and Arch.

## Building

```
cargo build --release
cargo test --workspace
```

The workspace has two crates: `denied-core` is the diagnostic engine, where
each layer is one implementation of the `Check` trait, and `denied` is the
command-line front end.

## Licence

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT](LICENSE-MIT), at your option.
