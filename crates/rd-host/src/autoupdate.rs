//! Automatic updates for the host service.
//!
//! A while after it starts, and then every six hours, the service asks GitHub for the
//! latest release. When that is newer than this program, the release's download for
//! this system is fetched, checked against the SHA-256 GitHub publishes for it,
//! unpacked into the data folder (readable only by SYSTEM / root) and asked for its
//! version. Once nobody is connected, the new rd-host runs `install --update` - what the
//! app's "Update now" button runs - which stops this service, replaces the programs
//! (service and app), keeps every setting, account and the certificate, and starts the
//! new service. It runs in a process of its own outside the service (Windows: detached;
//! Linux: its own systemd unit), so stopping the service doesn't stop the installer.
//!
//! Each version is attempted once: if the service starts again still on the old
//! version, that version is skipped from then on (a newer release is tried as usual),
//! so a release that can't install on this computer never loops.
//!
//! `rd-host auto-update off` turns this off; `rd-host auto-update now` updates at once.
//! The app's own update check (`rd-client`'s update.rs) uses the same releases.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::daemon::Shared;
use crate::db::Db;

/// Where new versions are published.
const RELEASES_API: &str = "https://api.github.com/repos/loguefx/RemoteDesktop_Windows_Linux/releases/latest";

/// The download for this system in a release (the plain programs, not the installer).
const ASSET: &str = if cfg!(windows) { "rd-remote-desktop-windows-x64.zip" } else { "rd-remote-desktop-linux-x86_64.tar.gz" };
const HOST_EXE: &str = if cfg!(windows) { "rd-host.exe" } else { "rd-host" };
const APP_EXE: &str = if cfg!(windows) { "rd-client.exe" } else { "rd-client" };

/// Biggest download accepted.
const MAX_DOWNLOAD: usize = 200 * 1024 * 1024;

/// First check after the service starts (plus up to half an hour, so computers that
/// start together don't all ask at once), then every six hours (plus up to an hour).
const FIRST_CHECK: Duration = Duration::from_secs(10 * 60);
const EVERY: Duration = Duration::from_secs(6 * 3600);
/// While someone is connected, look again this often.
const BUSY_RETRY: Duration = Duration::from_secs(5 * 60);

/// Setting: "off" turns automatic updates off (anything else, or unset, is on).
pub const SETTING: &str = "auto_update";
/// Setting: the version last handed to the installer.
const ATTEMPT: &str = "update_attempt";

#[derive(Debug, Clone)]
pub struct Release {
    pub version: String,
    url: String,
    sha256: String,
}

/// `1.2.10` > `1.2.9`; non-numeric parts count as 0.
pub fn newer(candidate: &str, current: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> { v.trim_start_matches('v').split(['.', '-']).take(3).map(|p| p.parse().unwrap_or(0)).collect() };
    parse(candidate) > parse(current)
}

pub fn enabled(db: &Db) -> bool {
    db.setting(SETTING).ok().flatten().as_deref() != Some("off")
}

/// The latest release, if it's newer than this program and has a checked download for
/// this system.
pub async fn latest_newer() -> Result<Option<Release>> {
    let r = rd_core::http::get(RELEASES_API, &[("Accept", "application/vnd.github+json")]).await?;
    if r.status != 200 {
        return Ok(None); // no release yet, or the repository is private
    }
    let v: serde_json::Value = serde_json::from_str(&r.body).context("read the release list")?;
    Ok(parse_release(&v).filter(|r| newer(&r.version, env!("CARGO_PKG_VERSION"))))
}

fn parse_release(v: &serde_json::Value) -> Option<Release> {
    let tag = v["tag_name"].as_str()?;
    let asset = v["assets"].as_array()?.iter().find(|a| a["name"].as_str() == Some(ASSET))?;
    let url = asset["browser_download_url"].as_str()?;
    let sha = asset["digest"].as_str()?.strip_prefix("sha256:")?;
    if !url.starts_with("https://github.com/") || sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(Release { version: tag.trim_start_matches('v').to_string(), url: url.to_string(), sha256: sha.to_ascii_lowercase() })
}

fn jitter(max: Duration) -> Duration {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().subsec_nanos() as u64;
    Duration::from_secs(n % max.as_secs().max(1))
}

fn staging_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("update")
}

/// At service start: log how the last update went, and remember a version that didn't
/// install so it isn't tried again.
fn note_start(data_dir: &Path) {
    let current = env!("CARGO_PKG_VERSION");
    let staging = staging_dir(data_dir);
    if let Ok(text) = std::fs::read_to_string(staging.join("result.txt")) {
        log::info!("last update's installer said: {}", text.trim());
    }
    // The installer may still be finishing (Windows can't delete a running program);
    // whatever is left goes with the next update.
    let _ = std::fs::remove_dir_all(&staging);
    let Ok(db) = Db::open(data_dir) else { return };
    match db.setting(ATTEMPT).ok().flatten() {
        Some(v) if v == current => {
            log::info!("updated to version {current}");
            let _ = db.set_setting(ATTEMPT, "");
        }
        Some(v) if !v.is_empty() => log::warn!("the update to version {v} didn't install; that version will be skipped"),
        _ => {}
    }
}

/// The service's update loop.
pub(crate) async fn run(shared: Arc<Shared>, data_dir: PathBuf) {
    note_start(&data_dir);
    // RD_UPDATE_FIRST_CHECK_SECS shortens the first wait (for testing updates).
    let first = std::env::var("RD_UPDATE_FIRST_CHECK_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .map(Duration::from_secs)
        .unwrap_or_else(|| FIRST_CHECK + jitter(Duration::from_secs(30 * 60)));
    tokio::time::sleep(first).await;
    loop {
        if let Err(e) = check_once(&shared, &data_dir).await {
            log::warn!("automatic update: {e:#}");
        }
        tokio::time::sleep(EVERY + jitter(Duration::from_secs(3600))).await;
    }
}

async fn check_once(shared: &Shared, data_dir: &Path) -> Result<()> {
    let skip = {
        let db = Db::open(data_dir)?;
        if !enabled(&db) {
            return Ok(());
        }
        db.setting(ATTEMPT).ok().flatten().filter(|v| !v.is_empty())
    };
    let Some(r) = latest_newer().await? else { return Ok(()) };
    if skip.as_deref() == Some(r.version.as_str()) {
        log::debug!("version {} is available but didn't install before; waiting for a newer one", r.version);
        return Ok(());
    }
    log::info!("version {} is available; downloading it", r.version);
    let host = stage(&r, data_dir).await?;
    // Updating restarts the service, which would end everyone's session.
    while shared.in_use().await {
        tokio::time::sleep(BUSY_RETRY).await;
    }
    Db::open(data_dir)?.set_setting(ATTEMPT, &r.version)?;
    launch_installer(&host, data_dir)?;
    log::info!("installing version {}; the service restarts on it", r.version);
    Ok(())
}

/// Download, check and unpack `r`; returns its rd-host.
pub async fn stage(r: &Release, data_dir: &Path) -> Result<PathBuf> {
    let data = rd_core::http::download(&r.url, MAX_DOWNLOAD).await.context("download the update")?;
    verify(&data, &r.sha256)?;
    let (dir, version) = (staging_dir(data_dir), r.version.clone());
    tokio::task::spawn_blocking(move || unpack_and_check(&data, &dir, &version)).await?
}

fn verify(data: &[u8], sha256: &str) -> Result<()> {
    let got: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
    if got != sha256 {
        bail!("the download is damaged or was changed (checksum mismatch); nothing was installed");
    }
    Ok(())
}

fn unpack_and_check(data: &[u8], dir: &Path, version: &str) -> Result<PathBuf> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let archive = dir.join(ASSET);
    std::fs::write(&archive, data)?;
    unpack(&archive, dir)?;
    let host = find(dir, HOST_EXE).ok_or_else(|| anyhow!("the download doesn't contain {HOST_EXE}"))?;
    if !host.with_file_name(APP_EXE).exists() {
        bail!("the download doesn't contain {APP_EXE}");
    }
    // It must run here and be the version the release says.
    let out = Command::new(&host).arg("--version").stdin(Stdio::null()).output().context("run the new rd-host")?;
    let said = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || said != format!("rd-host {version}") {
        bail!("the downloaded rd-host says '{said}' instead of version {version}");
    }
    Ok(host)
}

fn unpack(archive: &Path, into: &Path) -> Result<()> {
    let ok = if cfg!(windows) {
        let ps = format!(
            "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
            archive.display().to_string().replace('\'', "''"),
            into.display().to_string().replace('\'', "''")
        );
        Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &ps]).stdin(Stdio::null()).output()
    } else {
        Command::new("tar").arg("-xzf").arg(archive).arg("-C").arg(into).stdin(Stdio::null()).output()
    }
    .context("unpack the update")?
    .status
    .success();
    if !ok {
        bail!("couldn't unpack the update");
    }
    Ok(())
}

/// `name` in `dir` or one folder down.
fn find(dir: &Path, name: &str) -> Option<PathBuf> {
    let direct = dir.join(name);
    if direct.exists() {
        return Some(direct);
    }
    std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path().join(name)).find(|p| p.exists())
}

fn installer_args(data_dir: &Path) -> Vec<OsString> {
    let result = staging_dir(data_dir).join("result.txt");
    vec!["--data-dir".into(), data_dir.into(), "install".into(), "--update".into(), "--result-file".into(), result.into()]
}

/// Start `host install --update` outside this service, which it is about to stop.
fn launch_installer(host: &Path, data_dir: &Path) -> Result<()> {
    let args = installer_args(data_dir);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        let spawn = |flags: u32| {
            Command::new(host)
                .args(&args)
                .creation_flags(flags)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
        };
        // Breaking away from a job is refused when the job doesn't allow it; the plain
        // detached process is fine then (the service isn't in a job that kills it).
        spawn(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB)
            .or_else(|_| spawn(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP))
            .context("start the installer")?;
    }
    #[cfg(not(windows))]
    {
        // A child of the service would be killed with it (systemd stops the unit's whole
        // control group), so the installer gets a transient unit of its own.
        let unit = format!("rd-host-update-{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs());
        let st = Command::new("systemd-run")
            .args(["--unit", &unit, "--collect", "--quiet", "--"])
            .arg(host)
            .args(&args)
            .stdin(Stdio::null())
            .status()
            .context("run systemd-run")?;
        if !st.success() {
            bail!("systemd-run couldn't start the installer");
        }
    }
    Ok(())
}

/// `rd-host auto-update [on|off|now]`.
pub fn command(data_dir: &Path, what: Option<&str>) -> Result<()> {
    let db = Db::open(data_dir).with_context(|| {
        if cfg!(windows) {
            "can't read the settings; run this from an Administrator terminal"
        } else {
            "can't read the settings; run this with sudo"
        }
    })?;
    match what {
        Some("on") | Some("off") => {
            db.set_setting(SETTING, what.unwrap())?;
            println!("Automatic updates are {}.", what.unwrap());
            Ok(())
        }
        None => {
            println!("Automatic updates: {}", if enabled(&db) { "on" } else { "off" });
            println!("This version:      {}", env!("CARGO_PKG_VERSION"));
            let rt = tokio::runtime::Runtime::new()?;
            match rt.block_on(latest_newer()) {
                Ok(Some(r)) => println!("Newer version:     {} (`rd-host auto-update now` installs it)", r.version),
                Ok(None) => println!("This is the latest version."),
                Err(e) => println!("Couldn't check for a newer version: {e:#}"),
            }
            Ok(())
        }
        Some("now") => {
            drop(db);
            let rt = tokio::runtime::Runtime::new()?;
            let Some(r) = rt.block_on(latest_newer())? else {
                println!("This is the latest version ({}).", env!("CARGO_PKG_VERSION"));
                return Ok(());
            };
            println!("Downloading version {}...", r.version);
            let host = rt.block_on(stage(&r, data_dir))?;
            // Run here and wait: this process isn't the service the installer stops.
            let st = Command::new(&host).args(installer_args(data_dir)).status().context("run the installer")?;
            let result = std::fs::read_to_string(staging_dir(data_dir).join("result.txt")).unwrap_or_default();
            if !st.success() || !result.trim().starts_with("ok") {
                bail!("the update didn't install: {}", result.trim());
            }
            println!("Updated to version {}.", r.version);
            Ok(())
        }
        Some(other) => bail!("auto-update takes on, off or now, not '{other}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare() {
        assert!(newer("v0.2.5", "0.2.4"));
        assert!(newer("0.10.0", "0.9.9"));
        assert!(!newer("v0.2.4", "0.2.4"));
        assert!(!newer("0.2.3", "0.2.4"));
    }

    fn release_json(name: &str, url: &str, digest: &str) -> serde_json::Value {
        serde_json::json!({
            "tag_name": "v9.9.9",
            "assets": [
                { "name": "something-else.zip", "browser_download_url": "https://github.com/x", "digest": "sha256:00" },
                { "name": name, "browser_download_url": url, "digest": digest },
            ]
        })
    }

    #[test]
    fn release_parsing_is_strict() {
        let sha = "ab".repeat(32);
        let good = release_json(ASSET, "https://github.com/o/r/releases/download/v9.9.9/a", &format!("sha256:{sha}"));
        let r = parse_release(&good).unwrap();
        assert_eq!((r.version.as_str(), r.sha256.as_str()), ("9.9.9", sha.as_str()));
        // Wrong host, no checksum, or another file: nothing to install.
        assert!(parse_release(&release_json(ASSET, "https://evil.example/a", &format!("sha256:{sha}"))).is_none());
        assert!(parse_release(&release_json(ASSET, "https://github.com/a", "")).is_none());
        assert!(parse_release(&release_json(ASSET, "https://github.com/a", "sha256:1234")).is_none());
        assert!(parse_release(&release_json("other.tar.gz", "https://github.com/a", &format!("sha256:{sha}"))).is_none());
    }

    #[test]
    fn checksum_and_attempts() {
        let data = b"hello";
        let sha: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
        assert!(verify(data, &sha).is_ok());
        assert!(verify(b"hellO", &sha).is_err());

        let dir = std::env::temp_dir().join(format!("rd-autoupdate-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir).unwrap();
        assert!(enabled(&db));
        db.set_setting(SETTING, "off").unwrap();
        assert!(!enabled(&db));
        // A finished update clears the attempt; a failed one keeps it (that version is skipped).
        db.set_setting(ATTEMPT, env!("CARGO_PKG_VERSION")).unwrap();
        drop(db);
        note_start(&dir);
        assert_eq!(Db::open(&dir).unwrap().setting(ATTEMPT).unwrap().as_deref(), Some(""));
        Db::open(&dir).unwrap().set_setting(ATTEMPT, "9.9.9").unwrap();
        note_start(&dir);
        assert_eq!(Db::open(&dir).unwrap().setting(ATTEMPT).unwrap().as_deref(), Some("9.9.9"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Everything up to the install, with the real latest release (needs the internet):
    /// `cargo test -p rd-host --release stage_latest_release -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn stage_latest_release() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let r = rt.block_on(async {
            let resp = rd_core::http::get(RELEASES_API, &[("Accept", "application/vnd.github+json")]).await.unwrap();
            parse_release(&serde_json::from_str(&resp.body).unwrap()).expect("latest release has a checked download")
        });
        let dir = std::env::temp_dir().join(format!("rd-stage-test-{}", std::process::id()));
        let host = rt.block_on(stage(&r, &dir)).unwrap();
        println!("staged version {} at {}", r.version, host.display());
        assert!(host.with_file_name(APP_EXE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn installer_runs_from_the_data_folder() {
        let args = installer_args(Path::new("/var/lib/rd-host"));
        let args: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(&args[..4], ["--data-dir", "/var/lib/rd-host", "install", "--update"]);
        assert_eq!(args[4], "--result-file");
        assert!(args[5].ends_with("result.txt"));
    }
}
