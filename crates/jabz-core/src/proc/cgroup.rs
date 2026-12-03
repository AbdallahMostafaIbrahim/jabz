//! `/proc/<pid>/cgroup` parser and systemd unit derivation.
//!
//! Control groups (cgroups) organise processes into a hierarchy that the
//! kernel uses for resource accounting and limits. Each line of the file is
//! `hierarchy-id:controllers:path`. On a cgroup v2 ("unified") system there is
//! a single line `0::/path`. systemd places every service in its own cgroup
//! named after the unit, e.g. `/system.slice/ssh.service`, and every user
//! session or app in a `*.scope`, which is how Jabz maps a process to its unit.

/// One line of `/proc/<pid>/cgroup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupEntry {
    /// Hierarchy ID (0 for the unified v2 hierarchy).
    pub hierarchy: u32,
    /// Controllers bound to the hierarchy (empty for v2).
    pub controllers: Vec<String>,
    /// Path of the cgroup relative to the hierarchy root.
    pub path: String,
}

/// Parses the content of `/proc/<pid>/cgroup`. Malformed lines are skipped.
pub fn parse_cgroup(s: &str) -> Vec<CgroupEntry> {
    s.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, ':');
            let hierarchy = parts.next()?.parse().ok()?;
            let controllers = parts.next()?;
            let path = parts.next()?;
            Some(CgroupEntry {
                hierarchy,
                controllers: controllers
                    .split(',')
                    .filter(|c| !c.is_empty())
                    .map(str::to_owned)
                    .collect(),
                path: path.to_owned(),
            })
        })
        .collect()
}

/// The cgroup v2 path (`0::<path>` line), if present.
pub fn unified_path(entries: &[CgroupEntry]) -> Option<&str> {
    entries
        .iter()
        .find(|e| e.hierarchy == 0 && e.controllers.is_empty())
        .map(|e| e.path.as_str())
}

/// The systemd unit owning a cgroup path: the last path component ending in
/// `.service` or `.scope`. For `/user.slice/user-1000.slice/user@1000.service/
/// app.slice/firefox.scope` this is `firefox.scope`.
pub fn unit_from_cgroup(path: &str) -> Option<String> {
    path.rsplit('/')
        .find(|c| c.ends_with(".service") || c.ends_with(".scope"))
        .map(str::to_owned)
}

/// If the unit lives under a per-user systemd manager (`user@<uid>.service`),
/// that user's UID. Such units are managed by `systemctl --user`.
pub fn user_manager_uid(path: &str) -> Option<u32> {
    let unit = unit_from_cgroup(path)?;
    let mut components = path.split('/');
    let manager = components.find(|c| c.starts_with("user@") && c.ends_with(".service"))?;
    if manager == unit {
        return None; // the manager itself is a system unit
    }
    manager
        .strip_prefix("user@")?
        .strip_suffix(".service")?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_v1_and_v2_lines() {
        let e = parse_cgroup("12:cpu,cpuacct:/system.slice\n0::/system.slice/ssh.service\nbad\n");
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].controllers, vec!["cpu", "cpuacct"]);
        assert_eq!(unified_path(&e), Some("/system.slice/ssh.service"));
    }

    #[test]
    fn path_may_contain_colons() {
        let e = parse_cgroup("0::/weird:name.scope\n");
        assert_eq!(e[0].path, "/weird:name.scope");
    }

    #[test]
    fn derives_units() {
        assert_eq!(
            unit_from_cgroup("/system.slice/ssh.service").as_deref(),
            Some("ssh.service")
        );
        let user = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-1.scope";
        assert_eq!(
            unit_from_cgroup(user).as_deref(),
            Some("app-firefox-1.scope")
        );
        assert_eq!(user_manager_uid(user), Some(1000));
        let manager = "/user.slice/user-1000.slice/user@1000.service/init.scope";
        assert_eq!(user_manager_uid(manager), Some(1000));
        assert_eq!(
            user_manager_uid("/user.slice/user-1000.slice/user@1000.service"),
            None
        );
        assert_eq!(user_manager_uid("/system.slice/ssh.service"), None);
        assert_eq!(unit_from_cgroup("/"), None);
        assert_eq!(unit_from_cgroup("/user.slice"), None);
    }
}
