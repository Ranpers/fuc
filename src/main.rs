#![forbid(unsafe_code)]

#[cfg(not(target_os = "linux"))]
compile_error!("fuc requires Linux and is intended for Debian 13");

macro_rules! outln {
    ($($arg:tt)*) => {
        crate::output::line(format_args!($($arg)*))
    };
}

macro_rules! out {
    ($($arg:tt)*) => {
        crate::output::text(format_args!($($arg)*))
    };
}

macro_rules! errln {
    ($($arg:tt)*) => {
        crate::output::error(format_args!($($arg)*))
    };
}

mod check;
mod config;
mod control;
mod derived;
mod install;
mod install_plan;
mod marks;
mod output;
mod phased;
mod plan_file;
mod policy;
mod query;
mod query_shard;
mod removal_policy;
mod remove;
mod repair;
mod repo;
mod solver;
mod system;
mod transaction;
mod trust;

use std::error::Error;
use std::fs::{self, DirBuilder, File};
use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::plan_file::{Action, Operation, PlanFile};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const HELP: &str = concat!(
    "fuc ",
    env!("CARGO_PKG_VERSION"),
    "

Usage: fuc [--cache DIR] [--no-install-recommends] [--phased MODE] COMMAND

  update                         Fetch and verify configured package indexes
  search PREFIX                  List up to 100 packages with names matching PREFIX
  list [PREFIX]                  List installed packages with their marks and states
  policy PACKAGE                 Show available versions and pin priorities
  download PACKAGE[=VERSION] [DIR]
                                 Download and verify a .deb
  install PACKAGE... [--reinstall]
                                 Resolve dependencies and preview an installation
  install ./FILE.deb             Preview installation of a local Debian archive
  install PACKAGE... --plan-out FILE
                                 Save the verified installation plan
  install PACKAGE... --apply    Apply the generated plan with dpkg
  upgrade PACKAGE... [--plan-out FILE | --apply]
                                 Plan a joint upgrade of installed packages
  upgrade                        Plan upgrades for all installed packages without removals
  full-upgrade [--no-remove] [--plan-out FILE | --apply]
                                 Plan upgrades that may remove automatic packages
  upgradable                     Scan installed packages for newer versions
  mark import-apt                Seed fuc's automatic install marks from APT
  mark auto | manual | hold | unhold PACKAGE...
  mark showauto | showmanual | showhold
  apply FILE                     Validate and apply a saved transaction plan
  check                          Report unfinished packages and unmet dependencies
  repair [--with-deps] [--plan | --plan-out FILE | --apply]
                                 Resume configuration of unpacked packages
  why PACKAGE                    Show installed reverse dependencies
  depends PACKAGE                Show the relationships of an installed or available package
  show PACKAGE                   Show the control fields of an installed or available package
  orphans                        List automatically installed packages that are no longer required
  remove PACKAGE... [--purge] [--plan-out FILE | --apply]
                                 Preview, save, or apply a removal
  remove PACKAGE... [--purge] --with-new-orphans
                                 Include newly orphaned packages in the plan
  autoremove [--purge] [--plan-out FILE | --apply]
                                 Remove all packages that are no longer required

Options:
  --cache DIR                    Use DIR for the package cache
  --no-install-recommends        Do not install recommended packages
  --phased MODE                  auto (default), always, or never defer phased updates

Packages listed in /etc/fuc/keep are protected from removal.
Repository and pin configuration is read from /etc/fuc.
Use name:arch to disambiguate an installed package.
"
);

struct Scratch {
    path: PathBuf,
}

impl Scratch {
    fn new(base: &Path) -> Result<Self> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        for sequence in 0..32 {
            let path = base.join(format!(".fuc-{}-{now}-{sequence}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err("could not create staging directory".into())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn command(program: &str) -> Command {
    let mut command = Command::new(Path::new("/usr/bin").join(program));
    command
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env_remove("APT_CONFIG")
        .env_remove("DPKG_ROOT")
        .env_remove("DPKG_ADMINDIR")
        .env_remove("DPKG_FRONTEND_LOCKED");
    command
}

fn run(command: &mut Command) -> Result<()> {
    let status = command
        .status()
        .map_err(|error| launch_error(command, error))?;
    if !status.success() {
        return Err(format!(
            "{} exited with {status}",
            command.get_program().to_string_lossy()
        )
        .into());
    }
    Ok(())
}

fn capture(command: &mut Command) -> Result<String> {
    let result = command
        .output()
        .map_err(|error| launch_error(command, error))?;
    if !result.status.success() {
        return Err(format!(
            "{}: {}",
            command.get_program().to_string_lossy(),
            String::from_utf8_lossy(&result.stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8(result.stdout)?)
}

fn launch_error(command: &Command, error: std::io::Error) -> String {
    format!(
        "cannot run {}: {error}",
        command.get_program().to_string_lossy()
    )
}

fn sha256_bytes(bytes: &[u8]) -> Result<String> {
    sha256_chunks(&[bytes])
}

fn sha256_chunks(chunks: &[&[u8]]) -> Result<String> {
    use std::io::Write;

    sha256_stream(|input| {
        for bytes in chunks {
            input.write_all(bytes)?;
        }
        Ok(())
    })
    .map(|(digest, ())| digest)
}

fn sha256_stream<T>(
    write: impl FnOnce(&mut std::process::ChildStdin) -> Result<T>,
) -> Result<(String, T)> {
    use std::process::Stdio;
    let mut command = command("sha256sum");
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| launch_error(&command, error))?;
    let mut input = child.stdin.take().ok_or("missing SHA-256 input")?;
    let result = write(&mut input);
    drop(input);
    let output = child.wait_with_output();
    let value = result?;
    let output = output?;
    if !output.status.success() {
        return Err(format!("sha256sum exited with {}", output.status).into());
    }
    Ok((sha256_output(std::str::from_utf8(&output.stdout)?)?, value))
}

fn sha256_file(path: &Path) -> Result<String> {
    sha256_input(File::open(path)?.into())
}

fn sha256_input(input: std::process::Stdio) -> Result<String> {
    let output = capture(command("sha256sum").stdin(input))?;
    sha256_output(&output)
}

fn sha256_output(output: &str) -> Result<String> {
    let (digest, _) = output.split_once(' ').ok_or("missing SHA-256 output")?;
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("invalid SHA-256 output".into());
    }
    Ok(digest.to_owned())
}

fn root_required() -> Result<()> {
    if capture(command("id").arg("-u"))?.trim() != "0" {
        return Err("applying a transaction requires root; run the command with sudo".into());
    }
    Ok(())
}

fn dispatch() -> Result<()> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let mut arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
    let mut cache: Option<PathBuf> = None;
    let mut recommends = true;
    let mut phased = phased::Policy::default();
    loop {
        match arguments.as_slice() {
            ["--cache", path, rest @ ..] if cache.is_none() => {
                cache = Some(PathBuf::from(path));
                arguments = rest.to_vec();
            }
            ["--no-install-recommends", rest @ ..] if recommends => {
                recommends = false;
                arguments = rest.to_vec();
            }
            ["--phased", mode, rest @ ..] => {
                phased = phased::Policy::parse(mode)
                    .ok_or_else(|| format!("invalid --phased value: {mode}"))?;
                arguments = rest.to_vec();
            }
            _ => break,
        }
    }
    let cache = || cache.clone().map_or_else(repo::default_cache, Ok);
    let root = Path::new("/");
    match arguments.as_slice() {
        [] | ["-h" | "--help"] => out!("{HELP}")?,
        ["-V" | "--version"] => outln!("fuc {}", env!("CARGO_PKG_VERSION"))?,

        ["update"] => {
            let cache = cache()?;
            repo::update(&cache)?;
            if let Err(error) = query::warm(&cache) {
                errln!("Repository updated, but preparing the query index failed: {error}");
            }
        }
        ["search", prefix] => query::search(&cache()?, prefix)?,
        ["list"] => system::list(None, root)?,
        ["list", prefix] => system::list(Some(prefix), root)?,
        ["policy", package] => query::package_policy(&cache()?, package)?,
        ["depends", package] => query::depends(&cache()?, package)?,
        ["show", package] => query::show(&cache()?, package)?,
        ["download", package] => repo::download(&cache()?, package, Path::new("."))?,
        ["download", package, output] => repo::download(&cache()?, package, Path::new(output))?,
        ["install", arguments @ ..] => {
            let (packages, reinstall, action) = install_options(arguments)?;
            if matches!(action, Action::Apply) {
                root_required()?;
            }
            install::install(&cache()?, &packages, recommends, reinstall, phased, action)?;
        }
        ["upgradable"] | ["upgrade", "--scan"] => query::upgradable(&cache()?)?,
        ["full-upgrade" | "dist-upgrade", options @ ..] => {
            let (allow_remove, action) = full_upgrade_options(options)?;
            if matches!(action, Action::Apply) {
                root_required()?;
            }
            install::full_upgrade(&cache()?, allow_remove, recommends, phased, action)?;
        }
        ["upgrade", packages @ .., "--plan", "--plan-out", file]
        | ["upgrade", packages @ .., "--plan-out", file]
            if !file.starts_with("--") =>
        {
            let action = Action::Save(Path::new(file));
            if packages.is_empty() {
                install::full_upgrade(&cache()?, false, recommends, phased, action)?;
            } else {
                install::upgrade(&cache()?, packages, recommends, phased, action)?;
            }
        }
        ["upgrade", packages @ .., "--apply"] => {
            root_required()?;
            if packages.is_empty() {
                install::full_upgrade(&cache()?, false, recommends, phased, Action::Apply)?;
            } else {
                install::upgrade(&cache()?, packages, recommends, phased, Action::Apply)?;
            }
        }
        ["upgrade", packages @ .., "--plan"] | ["upgrade", packages @ ..] => {
            if packages.is_empty() {
                install::full_upgrade(&cache()?, false, recommends, phased, Action::Preview)?;
            } else {
                install::upgrade(&cache()?, packages, recommends, phased, Action::Preview)?;
            }
        }
        ["apply", file] => {
            root_required()?;
            let file = PlanFile::read(Path::new(file))?;
            match file.operation {
                Operation::Install
                | Operation::LocalInstall
                | Operation::Upgrade
                | Operation::FullUpgrade => install::apply(&cache()?, &file)?,
                Operation::Remove
                | Operation::Purge
                | Operation::Autoremove
                | Operation::AutoremovePurge => remove::apply(&file, root)?,
                Operation::Repair => {
                    let cache = repair::uses_repository(&file).then(cache).transpose()?;
                    repair::apply(&file, root, cache.as_deref())?;
                }
            }
        }
        ["why", package] => system::query(Some(package), root)?,
        ["check"] => check::run(root)?,
        ["repair", options @ ..] => {
            let with_deps = options
                .iter()
                .filter(|&&option| option == "--with-deps")
                .count();
            if with_deps > 1 {
                return Err("repeated repair option: --with-deps".into());
            }
            let options: Vec<_> = options
                .iter()
                .copied()
                .filter(|&option| option != "--with-deps")
                .collect();
            let action = match options.as_slice() {
                [] | ["--plan"] => Action::Preview,
                ["--plan-out", file] | ["--plan", "--plan-out", file]
                    if !file.starts_with("--") =>
                {
                    Action::Save(Path::new(file))
                }
                ["--apply"] => {
                    root_required()?;
                    Action::Apply
                }
                _ => return Err("invalid repair options; run fuc --help".into()),
            };
            let cache = (with_deps == 1).then(cache).transpose()?;
            repair::run(action, root, cache.as_deref())?;
        }
        ["mark", mode, packages @ ..] => marks::dispatch(mode, packages, root)?,
        ["orphans"] => system::query(None, root)?,
        ["remove", arguments @ ..] => remove::dispatch(arguments, root)?,
        ["autoremove", options @ ..] => remove::dispatch_autoremove(options, root)?,
        _ => return Err("invalid command; run fuc --help".into()),
    }
    Ok(())
}

fn full_upgrade_options<'a>(mut args: &'a [&str]) -> Result<(bool, Action<'a>)> {
    let mut allow_remove = true;
    let mut explicit_preview = false;
    let mut action = Action::Preview;
    while let Some((flag, rest)) = args.split_first() {
        args = rest;
        match *flag {
            "--no-remove" if allow_remove => allow_remove = false,
            "--plan" if !explicit_preview && !matches!(action, Action::Apply) => {
                explicit_preview = true
            }
            "--apply" if !explicit_preview && matches!(action, Action::Preview) => {
                action = Action::Apply
            }
            "--plan-out" if matches!(action, Action::Preview) => {
                let (file, rest) = args
                    .split_first()
                    .filter(|(file, _)| !file.starts_with("--"))
                    .ok_or("--plan-out requires a path")?;
                args = rest;
                action = Action::Save(Path::new(file));
            }
            _ => return Err(format!("invalid full-upgrade option: {flag}").into()),
        }
    }
    Ok((allow_remove, action))
}

fn install_options<'a>(mut arguments: &'a [&str]) -> Result<(Vec<&'a str>, bool, Action<'a>)> {
    let mut packages = Vec::new();
    let mut action = Action::Preview;
    let mut explicit_preview = false;
    let mut reinstall = false;
    while let Some((argument, rest)) = arguments.split_first() {
        arguments = rest;
        match *argument {
            "--plan" if !explicit_preview && !matches!(action, Action::Apply) => {
                explicit_preview = true
            }
            "--apply" if !explicit_preview && matches!(action, Action::Preview) => {
                action = Action::Apply
            }
            "--reinstall" if !reinstall => reinstall = true,
            "--plan-out" if matches!(action, Action::Preview) => {
                let (file, rest) = arguments
                    .split_first()
                    .filter(|(file, _)| !file.starts_with("--"))
                    .ok_or("--plan-out requires a path")?;
                arguments = rest;
                action = Action::Save(Path::new(file));
            }
            _ if argument.starts_with("--") => {
                return Err(format!("invalid install option: {argument}").into());
            }
            _ => packages.push(*argument),
        }
    }
    if packages.is_empty() {
        return Err("install requires one or more package names".into());
    }
    Ok((packages, reinstall, action))
}

fn main() -> ExitCode {
    match dispatch() {
        Ok(()) => ExitCode::SUCCESS,
        // A reader that stopped listening is not a failure.
        Err(error) if output::closed(&*error) => ExitCode::SUCCESS,
        Err(error) => {
            output::error(format_args!("fuc: {error}"));
            ExitCode::FAILURE
        }
    }
}
