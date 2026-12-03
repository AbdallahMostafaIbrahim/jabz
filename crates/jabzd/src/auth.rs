//! Who is on the other end of the socket.
//!
//! `SO_PEERCRED` gives the UID, GID and PID of the process that connected,
//! as recorded by the kernel at `connect(2)` time, so a client cannot lie
//! about who it is. Administrators are root and members of the `jabz-admin`
//! group. Supplementary groups are not part of `SO_PEERCRED`, so they are read
//! from `/proc/<pid>/status` (`Groups:`) after checking that the PID still
//! belongs to a process with the same UID (it could have exited and the PID
//! been reused by now; in that case the caller is simply not an admin).

use jabz_core::proc::ProcFs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

/// Kernel-reported credentials of a socket peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// UID.
    pub uid: u32,
    /// Primary GID.
    pub gid: u32,
    /// PID at connect time.
    pub pid: i32,
}

/// Reads `SO_PEERCRED` of a connected Unix socket.
pub fn peer_cred(stream: &UnixStream) -> io::Result<Peer> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `cred`, a properly
    // sized and aligned ucred, and updates `len`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Peer {
        uid: cred.uid,
        gid: cred.gid,
        pid: cred.pid,
    })
}

/// GID of group `name` in group-file text (`name:x:gid:members`).
pub fn parse_group_gid(text: &str, name: &str) -> Option<u32> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|line| {
            let mut f = line.split(':');
            let (n, _, gid) = (f.next()?, f.next()?, f.next()?);
            (n == name).then(|| gid.trim().parse().ok()).flatten()
        })
}

/// GID of `name` from `/etc/group`, if the group exists.
pub fn lookup_group(name: &str) -> Option<u32> {
    let text = std::fs::read_to_string("/etc/group").ok()?;
    parse_group_gid(&text, name)
}

/// True if `peer` is root or belongs to `admin_gid` (primary or
/// supplementary group).
pub fn is_admin(fs: &ProcFs, peer: &Peer, admin_gid: Option<u32>) -> bool {
    if peer.uid == 0 {
        return true;
    }
    let Some(gid) = admin_gid else {
        return false;
    };
    if peer.gid == gid {
        return true;
    }
    match fs.status(peer.pid) {
        Ok(st) if st.real_uid() == Some(peer.uid) => {
            st.groups.is_some_and(|groups| groups.contains(&gid))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_file_parsing() {
        let text = "# comment\nroot:x:0:\nsudo:x:27:alice\njabz-admin:x:998:alice,bob\n";
        assert_eq!(parse_group_gid(text, "jabz-admin"), Some(998));
        assert_eq!(parse_group_gid(text, "sudo"), Some(27));
        assert_eq!(parse_group_gid(text, "jabz"), None);
        assert_eq!(
            parse_group_gid("broken\njabz-admin:x\n", "jabz-admin"),
            None
        );
    }

    #[test]
    fn peer_cred_of_socketpair_is_self() {
        let (a, _b) = UnixStream::pair().unwrap();
        let p = peer_cred(&a).unwrap();
        assert_eq!(p.pid, std::process::id() as i32);
        // SAFETY: getuid has no preconditions.
        assert_eq!(p.uid, unsafe { libc::getuid() });
    }

    #[test]
    fn root_is_admin_and_others_need_the_group() {
        let fs = ProcFs::default();
        let me = std::process::id() as i32;
        let root = Peer {
            uid: 0,
            gid: 0,
            pid: me,
        };
        assert!(is_admin(&fs, &root, None));
        // SAFETY: getuid/getgid have no preconditions.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        if uid == 0 {
            return;
        }
        let user = Peer { uid, gid, pid: me };
        assert!(!is_admin(&fs, &user, None));
        assert!(is_admin(&fs, &user, Some(gid)));
        assert!(!is_admin(&fs, &user, Some(4_000_000)));
        // A PID that now belongs to another user is not trusted.
        let wrong = Peer {
            uid: uid + 1,
            gid: 4_000_001,
            pid: me,
        };
        assert!(!is_admin(&fs, &wrong, Some(gid)));
    }
}
