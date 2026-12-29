//! Operator-provided additional IPv4 routes for github mode.
use anyhow::{bail, Context};
use serde::Deserialize;
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const LIMIT: u64 = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    routes: Vec<String>,
}

fn parse(content: &[u8]) -> anyhow::Result<Vec<(Ipv4Addr, u8)>> {
    let config: Config = serde_json::from_slice(content).context("invalid selected routes JSON")?;
    if config.routes.len() > 256 {
        bail!("at most 256 selected routes are allowed");
    }
    let mut routes = Vec::new();
    for entry in config.routes {
        let (ip, prefix) = match entry.split_once('/') {
            Some((ip, prefix)) => {
                if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                    bail!("invalid selected IPv4 prefix");
                }
                let prefix: u8 = prefix.parse().context("invalid selected IPv4 prefix")?;
                if prefix == 0 || prefix > 32 {
                    bail!("selected IPv4 prefix must be between 1 and 32");
                }
                (ip, prefix)
            }
            None => (entry.as_str(), 32),
        };
        let ip: Ipv4Addr = ip.parse().context("invalid selected IPv4 address")?;
        let mask = u32::from(crate::ovpn::prefix_to_mask(prefix));
        routes.push((Ipv4Addr::from(u32::from(ip) & mask), prefix));
    }
    routes.sort();
    routes.dedup();
    Ok(routes)
}

fn home_for_uid(uid: u32) -> anyhow::Result<PathBuf> {
    let mut size = 1024;
    loop {
        let mut buffer = vec![0u8; size];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut pwd,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && size < 1024 * 1024 {
            size *= 2;
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc).into());
        }
        if result.is_null() || pwd.pw_dir.is_null() {
            bail!("operator has no OS home directory");
        }
        let home = unsafe { CStr::from_ptr(pwd.pw_dir) }.to_bytes().to_vec();
        return Ok(PathBuf::from(std::ffi::OsString::from_vec(home)));
    }
}

fn open_at(dir: &File, name: &OsStr, flags: i32) -> io::Result<File> {
    let name =
        CString::new(name.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

fn load_from_home(home: &Path, uid: u32) -> anyhow::Result<Vec<(Ipv4Addr, u8)>> {
    if !home.is_absolute() {
        bail!("operator home must be absolute");
    }
    let mut dir = File::open("/")?;
    for component in home.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                dir = open_at(&dir, name, libc::O_RDONLY | libc::O_DIRECTORY)
                    .context("opening operator home without symlinks")?
            }
            _ => bail!("invalid operator home path"),
        }
    }
    let private = match open_at(
        &dir,
        OsStr::new(".sophos"),
        libc::O_RDONLY | libc::O_DIRECTORY,
    ) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).context("opening selected routes directory"),
    };
    let meta = private.metadata()?;
    if meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        bail!("selected routes directory must be operator-owned and mode 0700");
    }
    let file = match open_at(
        &private,
        OsStr::new("config"),
        libc::O_RDONLY | libc::O_NONBLOCK,
    ) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).context("opening selected routes file"),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o7777 != 0o600 {
        bail!("selected routes file must be regular, operator-owned and mode 0600");
    }
    let mut content = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut content)?;
    if content.len() as u64 > LIMIT {
        bail!("selected routes file is too large");
    }
    parse(&content)
}

pub(crate) fn load(uid: u32) -> anyhow::Result<Vec<(Ipv4Addr, u8)>> {
    load_from_home(&home_for_uid(uid)?, uid).context("loading ~/.sophos/config")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn strict_routes() {
        assert_eq!(
            parse(br#"{"routes":["141.95.97.58/32","10.1.2.3/8","141.95.97.58"]}"#).unwrap(),
            vec![
                (Ipv4Addr::new(10, 0, 0, 0), 8),
                (Ipv4Addr::new(141, 95, 97, 58), 32)
            ]
        );
        for bad in [
            r#"{"routes":["example.com"]}"#,
            r#"{"routes":["::1"]}"#,
            r#"{"routes":["1.2.3.4/33"]}"#,
            r#"{"routes":["0.0.0.0/0"]}"#,
            "{\"routes\":[\"1.2.3.4\\nscript\"]}",
            r#"{"routes":["1.2.3.4/24 route"]}"#,
            r#"{"routes":[],"other":1}"#,
            "{}",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_excess_routes() {
        let input = serde_json::json!({"routes": vec!["192.0.2.1"; 257]}).to_string();
        assert!(parse(input.as_bytes()).is_err());
    }

    #[test]
    fn private_file_and_directory() {
        let base = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("sophos-routes-test-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let uid = unsafe { libc::geteuid() };
        assert!(load_from_home(&base, uid).unwrap().is_empty());
        let dir = base.join(".sophos");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(load_from_home(&base, uid).unwrap().is_empty());
        let path = dir.join("config");
        fs::write(&path, br#"{"routes":["141.95.97.58/32"]}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_from_home(&base, uid).unwrap().len(), 1);
        assert!(load_from_home(&base, uid.wrapping_add(1)).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_from_home(&base, uid).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, vec![b' '; LIMIT as usize + 1]).unwrap();
        assert!(load_from_home(&base, uid).is_err());
        fs::remove_file(&path).unwrap();
        symlink("/etc/passwd", &path).unwrap();
        assert!(load_from_home(&base, uid).is_err());
        fs::remove_file(&path).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(load_from_home(&base, uid).is_err());
        fs::remove_dir(&dir).unwrap();
        symlink("/tmp", &dir).unwrap();
        assert!(load_from_home(&base, uid).is_err());
        fs::remove_file(&dir).unwrap();
        fs::remove_dir(&base).unwrap();
    }
}
