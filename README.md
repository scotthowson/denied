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
denied --container NAME [--user UID[:GID]] [--access rwx] PATH
```

| Option | Meaning |
| --- | --- |
| `--user` | Whose access to diagnose. Defaults to you. |
| `--container` | Treat `PATH` as a path inside this Docker or Podman container. |
| `--engine` | `docker` or `podman`. Defaults to trying both, in that order. |
| `--access` | Any of `r`, `w`, `x`. Defaults to `r`. |
| `--verbose` | Show the evidence for every layer, not only the failing one. |

Exit status is `0` when access is allowed, `1` when a cause was found and `2`
when `denied` could not determine the answer.

When you diagnose your own access, `denied` also asks the kernel for the real
answer and compares. If the kernel refuses and no layer explains it, the
report says "Unexplained" rather than guessing.

## Containers

```console
$ denied --container jellyfin /media/movies/film.mkv
Can uid 1234 in container jellyfin read /media/movies/film.mkv?

  ✓ Container mount           maps to host path /mnt/media/movies/film.mkv
  ✗ Ownership, mode and ACLs  uid 1234 cannot pass through /mnt/media: that needs x, but the other class grants ---
  ...

Suggested fix:
  Group media (gid 990) already has the access. Give it to the container with --group-add 990 (compose: group_add: ["990"]) and recreate it.
  Or grant only the container's user on the host:
  sudo setfacl -m u:1234:x /mnt/media
```

`denied` asks the engine to `inspect` the container, finds the bind mount or
volume the path lives on, and translates it to the host path. It never runs
anything inside the container.

The identity comes from the container's real processes in `/proc`, so it
reflects the user, groups and capabilities actually in effect, including
user-namespace remapping. By default that is the main process. Images that
start as root and then drop privileges run their application as a different
user; `denied` lists those and `--user UID` selects one.

Only the mount source and what lies below it are checked, because a
container enters the tree at the mount and never walks the host directories
above it.

## What it checks today

| Layer | Status |
| --- | --- |
| Owner, group and mode bits on every directory in the path | Evaluated |
| POSIX ACLs, including the mask | Evaluated |
| Capabilities that bypass permission bits (`CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`) | Evaluated, including their limits inside a user namespace |
| Container bind mounts and volumes, including read-only mounts | Evaluated |
| Container user, groups and user-namespace ID mapping | Evaluated from live processes |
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
- Container paths that are not on a host mount (the image's own filesystem
  and tmpfs mounts) are not inspected.
- Container users must be numeric; names from the container's `/etc/passwd`
  are not resolved.
- Container verdicts are not confirmed against the kernel, since `denied`
  does not run as the container's user.
- User-namespace remapping is covered by unit tests only, and Podman has not
  been tested at all yet.
- A symlink in the middle of a path is followed, but the directories leading
  to its target are only checked when `denied` can resolve the whole path.

## Roadmap

1. Container image filesystems and tmpfs mounts, and container user names.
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
