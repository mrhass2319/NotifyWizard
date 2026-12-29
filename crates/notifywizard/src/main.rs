//! `notifywizard`: one executable for every NotifyWizard role.
//!
//! ```text
//! notifywizard hub [--env-file <path>]
//! notifywizard connector [--config <path>] [--env-file <path>]
//! notifywizard genkey [kid]
//! notifywizard gentoken
//! notifywizard rekey <store-dir> [--env-file <path>]
//! notifywizard doctor [--connector <path>] [--env-file <path>]
//! notifywizard version
//! ```

use std::path::Path;
use std::process::ExitCode;

use anyhow::{bail, Context};
use base64::Engine;
use rand::RngCore;

mod doctor;

const USAGE: &str = "\
notifywizard — Rust notification hub for the *Arr stack

USAGE:
    notifywizard <COMMAND> [OPTIONS]

COMMANDS:
    hub                 Run the internet-facing hub (web UI + connector API).
                        Configured with NOTIFYWIZARD_* environment variables.
    connector           Run the LAN connector (webhooks, Apprise ingest, polling).
                        Options: --config <path> (or NOTIFYWIZARD_CONNECTOR_CONFIG)
    genkey [kid]        Print a new master key spec `kid:base64` (default kid: k1)
                        for NOTIFYWIZARD_MASTER_KEYS / *_FILE.
    gentoken            Print a random 32-byte token (e.g. NOTIFYWIZARD_SETUP_TOKEN).
    rekey <store-dir>   Re-encrypt every object under the FIRST key in
                        NOTIFYWIZARD_MASTER_KEYS(_FILE). Stop the service first.
                        Hub store: $NOTIFYWIZARD_DATA_DIR; connector: <data_dir>/store
    doctor              Read-only configuration check with a ✔/⚠/✖ checklist;
                        exits non-zero on any ✖. Checks the hub environment, or
                        a connector with --connector <path to connector.toml>.
    version             Print the version.
    help                Show this help.

COMMON OPTIONS:
    --env-file <path>   Load KEY=VALUE lines into the environment before starting
                        (existing environment variables take precedence).

See README.md / docs/LINUX_INSTALL.md for setup.";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = if args.is_empty() { "help".to_owned() } else { args.remove(0) };
    match dispatch(&cmd, args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cmd: &str, args: Vec<String>) -> anyhow::Result<()> {
    match cmd {
        "hub" => {
            let rest = take_env_file(args)?;
            if !rest.is_empty() {
                bail!("unexpected arguments for `hub`: {rest:?} (the hub is configured via environment)");
            }
            hub::run::init_tracing();
            runtime()?.block_on(hub::run::run())
        }
        "connector" => {
            let rest = take_env_file(args)?;
            connector::init_tracing();
            runtime()?.block_on(connector::run(rest))
        }
        "rekey" => {
            let rest = take_env_file(args)?;
            let [dir] = rest.as_slice() else { bail!("usage: notifywizard rekey <store-dir>") };
            let dir = std::path::PathBuf::from(dir);
            if !dir.join("store.meta").exists() {
                bail!("{} is not a NotifyWizard store (no store.meta)", dir.display());
            }
            let keys = objstore::Keyring::from_env().context("loading master keys")?;
            let n = runtime()?.block_on(async move {
                let store =
                    objstore::Store::open(&dir, keys).await.context("opening store (is the service stopped?)")?;
                store.rotate().await.context("re-encrypting")
            })?;
            println!("re-encrypted {n} objects under the primary key; you can now drop old keys from the key file");
            Ok(())
        }
        "doctor" => {
            let rest = take_env_file(args)?;
            doctor::run(rest)
        }
        "genkey" => {
            let kid = args.first().map(String::as_str).unwrap_or("k1");
            if kid.is_empty() || !kid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                bail!("kid must be alphanumeric (with - or _)");
            }
            println!("{}", objstore::Keyring::generate_spec(kid));
            Ok(())
        }
        "gentoken" => {
            let mut b = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut b);
            println!("{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b));
            Ok(())
        }
        "version" | "--version" | "-V" => {
            println!("notifywizard {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        other => bail!("unknown command `{other}`\n\n{USAGE}"),
    }
}

fn runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().context("starting async runtime")
}

/// Remove `--env-file <path>` / `--env-file=<path>` from `args` and apply it.
/// Must run before the async runtime starts (single-threaded at this point).
fn take_env_file(args: Vec<String>) -> anyhow::Result<Vec<String>> {
    let mut rest = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let path = if a == "--env-file" {
            Some(it.next().context("--env-file needs a path")?)
        } else {
            a.strip_prefix("--env-file=").map(str::to_owned)
        };
        match path {
            Some(p) => load_env_file(Path::new(&p))?,
            None => rest.push(a),
        }
    }
    Ok(rest)
}

fn load_env_file(path: &Path) -> anyhow::Result<()> {
    check_permissions(path)?;
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    for (k, v) in parse_env(&text).with_context(|| format!("in {}", path.display()))? {
        if std::env::var_os(&k).is_none() {
            std::env::set_var(k, v);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_permissions(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?.permissions().mode();
    // Group read is allowed: install.sh ships env files as root:notifywizard 0640.
    if mode & 0o037 != 0 {
        bail!(
            "{} is writable by group or accessible by others (mode {:o}); run: chmod 600 {}",
            path.display(),
            mode & 0o777,
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_: &Path) -> anyhow::Result<()> {
    Ok(())
}

/// Parse `KEY=VALUE` lines (systemd EnvironmentFile subset): blank lines and
/// `#` comments ignored, optional `export `, optional matching quotes.
fn parse_env(text: &str) -> anyhow::Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let (k, v) = line.split_once('=').with_context(|| format!("line {}: expected KEY=VALUE", i + 1))?;
        let k = k.trim();
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            bail!("line {}: invalid variable name", i + 1);
        }
        let v = v.trim();
        let v = match (v.chars().next(), v.chars().last()) {
            (Some('"'), Some('"')) | (Some('\''), Some('\'')) if v.len() >= 2 => &v[1..v.len() - 1],
            _ => v,
        };
        out.push((k.to_owned(), v.to_owned()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_file_parsing() {
        let parsed = parse_env("# c\n\nexport A=1\nB = \"two words\"\nC='x=y'\n").unwrap_or_default();
        assert_eq!(
            parsed,
            vec![("A".into(), "1".into()), ("B".into(), "two words".into()), ("C".into(), "x=y".into())]
        );
        assert!(parse_env("NOEQUALS").is_err());
        assert!(parse_env("BAD-NAME=1").is_err());
    }

    #[test]
    fn unknown_command_fails() {
        assert!(dispatch("bogus", vec![]).is_err());
        assert!(dispatch("hub", vec!["--nope".into()]).is_err());
        assert!(dispatch("doctor", vec!["--nope".into()]).is_err());
    }
}
