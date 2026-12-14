//! Container mode: turn "this path inside this container" into a question
//! about a host path and a host identity, which the ordinary checks answer.
//!
//! Everything here is read-only. The engine is only asked to `inspect` the
//! container; process identities come from `/proc`.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

use crate::idmap::IdMap;
use crate::procfs::{self, ProcStatus};
use crate::subject::Privilege;
use crate::{Access, Request, Subject};

/// What to diagnose inside a container.
#[derive(Debug, Clone)]
pub struct ContainerQuery {
    /// `docker` or `podman`; tried in that order when not given.
    pub engine: Option<String>,
    /// Container name or ID.
    pub name: String,
    /// Absolute path as the container sees it.
    pub path: PathBuf,
    pub access: Access,
    /// `UID` or `UID:GID` inside the container; defaults to the main process.
    pub user: Option<String>,
}

/// Where a container request came from, kept for checks and for display.
#[derive(Debug, Clone)]
pub struct ContainerContext {
    pub name: String,
    pub engine: String,
    /// The path as the container sees it.
    pub path: PathBuf,
    pub running: bool,
    /// The host mount the path lives on, if any.
    pub mount: Option<ContainerMount>,
    pub readonly_rootfs: bool,
    pub privileged: bool,
    /// SELinux label separation is switched off for this container.
    pub label_disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerMount {
    /// `bind` or `volume`.
    pub kind: String,
    pub source: PathBuf,
    pub destination: PathBuf,
    /// The engine's mode string, such as `ro`, `z` or `Z`.
    pub mode: String,
    pub rw: bool,
}

#[derive(Debug)]
pub enum ContainerError {
    EngineNotFound,
    Engine(String),
    Parse(String),
    RelativePath,
    NamedUser(String),
    Unmapped(u32),
}

impl fmt::Display for ContainerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EngineNotFound => write!(f, "neither docker nor podman could be run"),
            Self::Engine(message) => write!(f, "{message}"),
            Self::Parse(message) => write!(f, "could not read the engine's output: {message}"),
            Self::RelativePath => write!(f, "a path inside a container must be absolute"),
            Self::NamedUser(spec) => write!(
                f,
                "cannot resolve container user '{spec}' without reading the container's \
                 /etc/passwd; pass --user with a numeric UID or UID:GID"
            ),
            Self::Unmapped(id) => write!(
                f,
                "ID {id} is not mapped in this container's user namespace"
            ),
        }
    }
}

impl std::error::Error for ContainerError {}

/// Inspect the container and build the equivalent host-side request.
pub fn resolve(query: &ContainerQuery) -> Result<Request, ContainerError> {
    let (engine, inspect) = inspect(query.engine.as_deref(), &query.name)?;
    let live = Live::read(&inspect);
    build(&engine, &inspect, live.as_ref(), query)
}

// ---- engine output -------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Inspect {
    state: State,
    config: Config,
    host_config: HostConfig,
    mounts: Option<Vec<MountEntry>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct State {
    running: bool,
    pid: u32,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Config {
    user: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct HostConfig {
    privileged: bool,
    readonly_rootfs: bool,
    cap_add: Option<Vec<String>>,
    cap_drop: Option<Vec<String>>,
    group_add: Option<Vec<String>>,
    security_opt: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct MountEntry {
    r#type: Option<String>,
    source: Option<String>,
    destination: Option<String>,
    mode: Option<String>,
    #[serde(rename = "RW")]
    rw: bool,
}

fn inspect(engine: Option<&str>, name: &str) -> Result<(String, Inspect), ContainerError> {
    let candidates: Vec<&str> = match engine {
        Some(engine) => vec![engine],
        None => vec!["docker", "podman"],
    };
    let mut first_error = None;
    for engine in candidates {
        let Ok(output) = Command::new(engine)
            .args(["inspect", "--type", "container", "--", name])
            .output()
        else {
            continue; // not installed
        };
        if output.status.success() {
            let inspect = parse_inspect(&output.stdout)?;
            return Ok((engine.to_string(), inspect));
        }
        let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
        first_error.get_or_insert(format!("{engine}: {message}"));
    }
    Err(first_error.map_or(ContainerError::EngineNotFound, ContainerError::Engine))
}

fn parse_inspect(json: &[u8]) -> Result<Inspect, ContainerError> {
    let mut all: Vec<Inspect> =
        serde_json::from_slice(json).map_err(|e| ContainerError::Parse(e.to_string()))?;
    if all.is_empty() {
        return Err(ContainerError::Parse("no container in the output".into()));
    }
    Ok(all.swap_remove(0))
}

// ---- live process state --------------------------------------------------

/// What `/proc` says about a running container.
struct Live {
    /// The main process first, then its descendants.
    processes: Vec<ProcStatus>,
    uids: IdMap,
    gids: IdMap,
}

impl Live {
    fn read(inspect: &Inspect) -> Option<Self> {
        let pid = inspect.state.pid;
        if !inspect.state.running || pid == 0 {
            return None;
        }
        let processes = procfs::process_tree(pid);
        let (uids, gids) = procfs::id_maps(pid)?;
        (!processes.is_empty()).then_some(Self {
            processes,
            uids,
            gids,
        })
    }
}

// ---- building the request ------------------------------------------------

fn build(
    engine: &str,
    inspect: &Inspect,
    live: Option<&Live>,
    query: &ContainerQuery,
) -> Result<Request, ContainerError> {
    if !query.path.is_absolute() {
        return Err(ContainerError::RelativePath);
    }
    let mount = find_mount(inspect.mounts.as_deref().unwrap_or(&[]), &query.path);
    let (path, boundary) = match &mount {
        Some(mount) => {
            let rest = query
                .path
                .strip_prefix(&mount.destination)
                .unwrap_or(Path::new(""));
            let host = if rest.as_os_str().is_empty() {
                mount.source.clone()
            } else {
                mount.source.join(rest)
            };
            (host, mount.source.clone())
        }
        None => (query.path.clone(), PathBuf::from("/")),
    };

    let host_config = &inspect.host_config;
    let label_disabled = host_config
        .security_opt
        .iter()
        .flatten()
        .any(|o| matches!(o.as_str(), "label=disable" | "label:disable"));

    Ok(Request {
        path,
        boundary,
        access: query.access,
        subject: subject(inspect, live, query.user.as_deref())?,
        container: Some(ContainerContext {
            name: query.name.clone(),
            engine: engine.to_string(),
            path: query.path.clone(),
            running: inspect.state.running,
            mount,
            readonly_rootfs: host_config.readonly_rootfs,
            privileged: host_config.privileged,
            label_disabled,
        }),
    })
}

/// The deepest host-backed mount containing a container path.
fn find_mount(mounts: &[MountEntry], path: &Path) -> Option<ContainerMount> {
    mounts
        .iter()
        .filter_map(|m| {
            let source = m.source.as_deref().filter(|s| !s.is_empty())?;
            let destination = PathBuf::from(m.destination.as_deref()?);
            path.starts_with(&destination).then(|| ContainerMount {
                kind: m.r#type.clone().unwrap_or_else(|| "bind".into()),
                source: PathBuf::from(source),
                destination,
                mode: m.mode.clone().unwrap_or_default(),
                rw: m.rw,
            })
        })
        .max_by_key(|m| m.destination.components().count())
}

fn subject(
    inspect: &Inspect,
    live: Option<&Live>,
    user: Option<&str>,
) -> Result<Subject, ContainerError> {
    let Some(live) = live else {
        let spec = user
            .or(inspect.config.user.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or("0:0");
        let mut subject = declared(inspect, spec, &IdMap::identity(), &IdMap::identity())?;
        subject.notes.push(if inspect.state.running {
            "This container's processes are not visible from this host, so the user comes \
             from its configuration and any user-namespace mapping is unknown."
                .to_string()
        } else {
            "The container is not running, so the user comes from its configuration and \
             any user-namespace mapping is unknown."
                .to_string()
        });
        return Ok(subject);
    };

    match user {
        // No user asked for: diagnose the container's main process.
        None => {
            let main = &live.processes[0];
            let mut subject = from_process(main, live);
            let mut others: Vec<String> = Vec::new();
            for p in &live.processes {
                if p.uid == main.uid {
                    continue;
                }
                let Some(inside) = live.uids.to_inside(p.uid) else {
                    continue;
                };
                let entry = format!("uid {inside} ({})", p.name);
                if !others
                    .iter()
                    .any(|o| o.starts_with(&format!("uid {inside} ")))
                {
                    others.push(entry);
                }
            }
            if !others.is_empty() {
                subject.notes.push(format!(
                    "This is the container's main process ({}). Other processes in it run as \
                     {}; diagnose one of those with --user UID.",
                    main.name,
                    others.join(", ")
                ));
            }
            Ok(subject)
        }
        // A user was named: prefer a real process running as that user, since
        // it carries the groups and capabilities actually in effect.
        Some(spec) => {
            let (uid, gid) = parse_user(spec)?;
            let host_uid = live
                .uids
                .to_host(uid)
                .ok_or(ContainerError::Unmapped(uid))?;
            let host_gid = match gid {
                Some(gid) => Some(
                    live.gids
                        .to_host(gid)
                        .ok_or(ContainerError::Unmapped(gid))?,
                ),
                None => None,
            };
            let running = live
                .processes
                .iter()
                .find(|p| p.uid == host_uid && host_gid.is_none_or(|g| p.gid == g));
            match running {
                Some(process) => Ok(from_process(process, live)),
                None => {
                    let mut subject = declared(inspect, spec, &live.uids, &live.gids)?;
                    subject.notes.push(format!(
                        "No process in the container currently runs as {spec}, so its groups \
                         and capabilities come from the container's configuration."
                    ));
                    Ok(subject)
                }
            }
        }
    }
}

/// Identity of a running process, read from `/proc`.
fn from_process(process: &ProcStatus, live: &Live) -> Subject {
    let inside_uid = live.uids.to_inside(process.uid);
    let privilege = Privilege {
        dac_override: process.dac_override(),
        dac_read_search: process.dac_read_search(),
        scope: scope(&live.uids, &live.gids),
    };
    let mut subject = Subject {
        uid: process.uid,
        gid: process.gid,
        groups: process
            .groups
            .iter()
            .copied()
            .filter(|g| *g != process.gid)
            .collect(),
        name: display_name(inside_uid, process.uid),
        privilege,
        is_current: false,
        in_container: true,
        notes: Vec::new(),
    };
    privilege_notes(&mut subject, inside_uid == Some(0));
    subject
}

/// Identity taken from configuration, for a user with no running process.
fn declared(
    inspect: &Inspect,
    spec: &str,
    uids: &IdMap,
    gids: &IdMap,
) -> Result<Subject, ContainerError> {
    let (uid, gid) = parse_user(spec)?;
    let host_uid = uids.to_host(uid).ok_or(ContainerError::Unmapped(uid))?;
    let inside_gid = gid.unwrap_or(0);
    let host_gid = gids
        .to_host(inside_gid)
        .ok_or(ContainerError::Unmapped(inside_gid))?;

    let host_config = &inspect.host_config;
    let groups = host_config
        .group_add
        .iter()
        .flatten()
        .filter_map(|g| gids.to_host(g.parse().ok()?))
        .filter(|g| *g != host_gid)
        .collect();

    let privilege = if uid == 0 {
        let has = |list: &Option<Vec<String>>, cap: &str| {
            list.iter().flatten().any(|c| {
                let c = c.to_ascii_uppercase();
                c == "ALL" || c.trim_start_matches("CAP_") == cap
            })
        };
        let granted = |cap: &str, default: bool| {
            host_config.privileged
                || has(&host_config.cap_add, cap)
                || (default && !has(&host_config.cap_drop, cap))
        };
        Privilege {
            dac_override: granted("DAC_OVERRIDE", true),
            dac_read_search: granted("DAC_READ_SEARCH", false),
            scope: scope(uids, gids),
        }
    } else {
        Privilege::default()
    };

    let mut subject = Subject {
        uid: host_uid,
        gid: host_gid,
        groups,
        name: display_name(Some(uid), host_uid),
        privilege,
        is_current: false,
        in_container: true,
        notes: Vec::new(),
    };
    if gid.is_none() && uid != 0 {
        subject.notes.push(
            "No group was given, so primary group 0 is assumed, as the engine does for a UID \
             with no passwd entry. Pass --user UID:GID to be exact."
                .to_string(),
        );
    }
    privilege_notes(&mut subject, uid == 0);
    Ok(subject)
}

fn privilege_notes(subject: &mut Subject, is_container_root: bool) {
    if !is_container_root {
        return;
    }
    if !subject.privilege.dac_override {
        subject.notes.push(
            "Root in this container does not hold CAP_DAC_OVERRIDE, so ordinary permission \
             bits apply to it."
                .to_string(),
        );
    } else if subject.privilege.scope.is_some() {
        subject.notes.push(format!(
            "This container uses a user namespace: its root is host uid {} and only bypasses \
             permission bits on files owned by IDs mapped into the container.",
            subject.uid
        ));
    }
}

fn scope(uids: &IdMap, gids: &IdMap) -> Option<(IdMap, IdMap)> {
    (!(uids.is_identity() && gids.is_identity())).then(|| (uids.clone(), gids.clone()))
}

fn display_name(inside_uid: Option<u32>, host_uid: u32) -> String {
    let base = match inside_uid {
        Some(0) => "root".to_string(),
        Some(uid) => format!("uid {uid}"),
        None => "an unmapped uid".to_string(),
    };
    if inside_uid == Some(host_uid) {
        base
    } else {
        format!("{base} (host uid {host_uid})")
    }
}

/// `UID` or `UID:GID`, numeric only.
fn parse_user(spec: &str) -> Result<(u32, Option<u32>), ContainerError> {
    let named = || ContainerError::NamedUser(spec.to_string());
    let (uid, gid) = match spec.split_once(':') {
        Some((uid, gid)) => (uid, Some(gid)),
        None => (spec, None),
    };
    let uid = uid.parse().map_err(|_| named())?;
    let gid = gid.map(|g| g.parse().map_err(|_| named())).transpose()?;
    Ok((uid, gid))
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSPECT: &str = r#"[{
        "Name": "/jellyfin",
        "State": {"Running": true, "Pid": 4242},
        "Config": {"User": "1000:1000"},
        "HostConfig": {
            "Privileged": false, "ReadonlyRootfs": false,
            "CapAdd": null, "CapDrop": ["ALL"], "GroupAdd": ["44"],
            "SecurityOpt": ["label=disable"]
        },
        "Mounts": [
            {"Type": "bind", "Source": "/mnt/media", "Destination": "/media", "Mode": "ro", "RW": false},
            {"Type": "bind", "Source": "/srv/cache", "Destination": "/media/cache", "Mode": "", "RW": true},
            {"Type": "tmpfs", "Source": "", "Destination": "/tmp", "Mode": "", "RW": true}
        ]
    }]"#;

    fn query(path: &str, user: Option<&str>) -> ContainerQuery {
        ContainerQuery {
            engine: None,
            name: "jellyfin".into(),
            path: path.into(),
            access: Access::parse("r").unwrap(),
            user: user.map(str::to_string),
        }
    }

    fn process(pid: u32, ppid: u32, uid: u32, cap_eff: u64) -> ProcStatus {
        ProcStatus {
            pid,
            name: format!("proc{pid}"),
            ppid,
            uid,
            gid: uid,
            groups: vec![uid, 44],
            cap_eff,
        }
    }

    fn remapped() -> Live {
        Live {
            processes: vec![
                process(10, 1, 100000, 0xa80425fb),
                process(11, 10, 101000, 0),
            ],
            uids: IdMap::parse("0 100000 65536").unwrap(),
            gids: IdMap::parse("0 100000 65536").unwrap(),
        }
    }

    #[test]
    fn translates_container_path_through_the_deepest_mount() {
        let inspect = parse_inspect(INSPECT.as_bytes()).unwrap();
        let r = build(
            "docker",
            &inspect,
            None,
            &query("/media/movies/a.mkv", None),
        )
        .unwrap();
        assert_eq!(r.path, Path::new("/mnt/media/movies/a.mkv"));
        assert_eq!(r.boundary, Path::new("/mnt/media"));
        assert!(!r.container.as_ref().unwrap().mount.as_ref().unwrap().rw);

        let r = build("docker", &inspect, None, &query("/media/cache", None)).unwrap();
        assert_eq!(r.path, Path::new("/srv/cache"));
        assert!(r.container.unwrap().label_disabled);
    }

    #[test]
    fn path_off_any_host_mount_has_no_mount() {
        let inspect = parse_inspect(INSPECT.as_bytes()).unwrap();
        for path in ["/etc/passwd", "/tmp/x"] {
            let r = build("docker", &inspect, None, &query(path, None)).unwrap();
            assert!(r.container.unwrap().mount.is_none());
        }
        assert!(matches!(
            build("docker", &inspect, None, &query("relative", None)),
            Err(ContainerError::RelativePath)
        ));
    }

    #[test]
    fn stopped_container_uses_configured_user_and_groups() {
        let inspect = parse_inspect(INSPECT.as_bytes()).unwrap();
        let s = build("docker", &inspect, None, &query("/media", None))
            .unwrap()
            .subject;
        assert_eq!((s.uid, s.gid), (1000, 1000));
        assert_eq!(s.groups, vec![44]);
        assert!(s.in_container && !s.privilege.dac_override);
    }

    #[test]
    fn configured_root_loses_bypass_when_capabilities_are_dropped() {
        let inspect = parse_inspect(INSPECT.as_bytes()).unwrap();
        let s = build("docker", &inspect, None, &query("/media", Some("0")))
            .unwrap()
            .subject;
        assert!(!s.privilege.dac_override);
        assert!(s.notes.iter().any(|n| n.contains("CAP_DAC_OVERRIDE")));

        let default = parse_inspect(br#"[{"Config": {"User": ""}}]"#).unwrap();
        let s = build("docker", &default, None, &query("/x", None))
            .unwrap()
            .subject;
        assert_eq!(s.uid, 0);
        assert!(s.privilege.dac_override && !s.privilege.dac_read_search);
    }

    #[test]
    fn live_main_process_gives_host_ids_and_namespace_scope() {
        let inspect = parse_inspect(INSPECT.as_bytes()).unwrap();
        let live = remapped();
        let s = build("docker", &inspect, Some(&live), &query("/media", None))
            .unwrap()
            .subject;
        assert_eq!(s.uid, 100000);
        assert_eq!(s.name, "root (host uid 100000)");
        assert!(s.privilege.dac_override);
        // Bypass applies to mapped owners only.
        assert!(s.privilege.covers(100500, 100500));
        assert!(!s.privilege.covers(1000, 1000));
        assert!(s.notes.iter().any(|n| n.contains("uid 1000 (proc11)")));
    }

    #[test]
    fn named_user_matches_a_running_process() {
        let inspect = parse_inspect(INSPECT.as_bytes()).unwrap();
        let live = remapped();
        let s = build(
            "docker",
            &inspect,
            Some(&live),
            &query("/media", Some("1000")),
        )
        .unwrap()
        .subject;
        assert_eq!(s.uid, 101000);
        assert_eq!(s.groups, vec![44]);
        assert_eq!(s.name, "uid 1000 (host uid 101000)");

        assert!(matches!(
            build(
                "docker",
                &inspect,
                Some(&live),
                &query("/media", Some("abc"))
            ),
            Err(ContainerError::NamedUser(_))
        ));
        assert!(matches!(
            build(
                "docker",
                &inspect,
                Some(&live),
                &query("/media", Some("70000"))
            ),
            Err(ContainerError::Unmapped(70000))
        ));
    }
}
