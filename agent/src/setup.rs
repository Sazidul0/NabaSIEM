//! Installs the agent on Linux. Distributions differ in the age of systemd and of
//! the kernel, so the unit is fitted to what this machine understands.
use crate::config::Config;
use crate::{respond, sys};
use anyhow::{bail, ensure, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const PROGRAM: &str = "/usr/local/bin/nabasiem-agent";
const AGENT: &str = "nabasiem-agent";
const RESPOND: &str = "nabasiem-respond";
/// Blocks again what was blocked, before the network is up.
const WALL: &str = "nabasiem-wall";
const UNITS: &str = "/etc/systemd/system";

fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = sys::output(Command::new(cmd).args(args).env("LC_ALL", "C").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), "").with_context(|| format!("starting {cmd}"))?;
    ensure!(out.status.success(), "'{cmd} {}' failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The unit for collecting, for a machine with this systemd. `new_rights` = the
/// kernel knows CAP_BPF, which came with Linux 5.8.
fn agent_unit(systemd: u32, new_rights: bool, config: &str, token: &str) -> String {
    let unit = include_str!("../../packaging/nabasiem-agent.service").replace("/etc/nabasiem-agent/agent.yml", config).replace("token:/etc/nabasiem-agent/token", &format!("token:{token}"));
    // The first version that knows each setting. Others are left out rather than ignored with a warning.
    const SINCE: &[(&str, u32)] = &[
        ("LoadCredential=", 247), ("ProtectProc=", 247), ("ProtectClock=", 245), ("ProtectKernelLogs=", 244), ("ProtectHostname=", 242), ("RestrictSUIDSGID=", 242), ("PrivateUsers=", 232),
        ("SupplementaryGroups=", 235), ("DynamicUser=", 235), ("StateDirectory", 235), ("LockPersonality=", 235), ("RestrictNamespaces=", 233), ("SystemCallFilter=", 239), ("SystemCallErrorNumber=", 239),
        ("ProtectKernelModules=", 232), ("ProtectKernelTunables=", 232), ("ProtectControlGroups=", 232), ("MemoryDenyWriteExecute=", 231), ("RestrictRealtime=", 231), ("MemoryMax=", 231), ("AmbientCapabilities=", 229),
    ];
    let keep = |l: &&str| !l.starts_with('#') && SINCE.iter().all(|(k, v)| !l.starts_with(k) || systemd >= *v);
    let mut out: String = unit.lines().filter(keep).map(|l| l.to_string() + "\n").collect();
    if !new_rights || systemd < 246 {
        out = out.replace("CAP_BPF CAP_PERFMON", "CAP_SYS_ADMIN");
    }
    if systemd < 232 {
        out = out.replace("ProtectSystem=strict", "ProtectSystem=full");
    }
    if systemd < 231 {
        out = out.replace("CPUQuota=", "MemoryLimit=512M\nCPUQuota=");
    }
    format!("# Written by 'nabasiem-agent install' for systemd {systemd}. Installing again overwrites it.\n{}\n", out.trim_start())
}
fn respond_unit(systemd: u32, config: &str) -> String {
    let unit = include_str!("../../packaging/nabasiem-respond.service").replace("/etc/nabasiem-agent/agent.yml", config);
    let mut out: String = unit.lines().filter(|l| !(systemd < 235 && l.starts_with("LockPersonality=") || systemd < 231 && (l.starts_with("RestrictRealtime=") || l.starts_with("MemoryMax=")))).map(|l| l.to_string() + "\n").collect();
    out.insert_str(0, "# Written by 'nabasiem-agent install'. Installing again overwrites it.\n");
    out
}

fn wall_unit(config: &str, dir: &str) -> String {
    let unit = include_str!("../../packaging/nabasiem-wall.service").replace("/etc/nabasiem-agent/agent.yml", config).replace(sys::RESPOND, dir);
    format!("# Written by 'nabasiem-agent install'. Installing again overwrites it.\n{unit}")
}
/// The same for OpenRC. It only stands before the network, and nothing waits for its success.
fn wall_script(config: &str) -> String {
    format!("#!/sbin/openrc-run\n# Written by 'nabasiem-agent install'. Installing again overwrites it.\ndescription=\"Blocks again what NabaSIEM blocked before the machine restarted\"\n\ndepend() {{\n\tneed localmount\n\tafter modules firewall nftables iptables ip6tables\n\tbefore net\n}}\n\nstart() {{\n\t{PROGRAM} wall --config {config}\n\treturn 0\n}}\n")
}

/// For systems with OpenRC, such as Alpine. It cannot take rights away from root as
/// systemd does, so there the agent runs as root.
fn openrc(what: &str, command: &str, config: &str) -> String {
    format!("#!/sbin/openrc-run\n# Written by 'nabasiem-agent install'. Installing again overwrites it.\ndescription=\"NabaSIEM {what}\"\nsupervisor=supervise-daemon\ncommand={PROGRAM}\ncommand_args=\"{command} --config {config}\"\nrespawn_delay=5\nrespawn_max=0\numask=077\noutput_log=/var/log/{0}.log\nerror_log=/var/log/{0}.log\n\ndepend() {{\n\tneed net\n\tafter firewall nftables iptables\n}}\n",
        if command == "run" { AGENT } else { RESPOND })
}

fn write(path: &Path, text: &str, mode: u32) -> Result<()> {
    let tmp = path.with_extension("new");
    fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)?;
    relabel(path);
    Ok(())
}
/// SELinux lets systemd start only programs that carry the right label.
fn relabel(p: &Path) {
    if Path::new("/sys/fs/selinux/enforce").exists() {
        let _ = run("restorecon", &["-F", &p.to_string_lossy()]);
    }
}

fn systemd() -> Option<u32> {
    if !Path::new("/run/systemd/system").is_dir() {
        return None;
    }
    run("systemctl", &["--version"]).ok()?.split_whitespace().nth(1)?.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

fn copy_program() -> Result<()> {
    let me = std::env::current_exe()?;
    if fs::canonicalize(PROGRAM).is_ok_and(|p| p == me) {
        return Ok(());
    }
    // A running program cannot be written to, but its name can be given to a new file.
    let tmp = format!("{PROGRAM}.new");
    fs::create_dir_all("/usr/local/bin")?;
    fs::copy(&me, &tmp).with_context(|| format!("copying {} to {tmp}", me.display()))?;
    std::os::unix::fs::chown(&tmp, Some(0), Some(0))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
    fs::rename(&tmp, PROGRAM)?;
    relabel(Path::new(PROGRAM));
    Ok(())
}

fn start(name: &str) -> Result<()> {
    run("systemctl", &["restart", name])?;
    // "Started" says little: a wrong setting ends the program right after.
    for _ in 0..4 {
        std::thread::sleep(Duration::from_secs(1));
        if run("systemctl", &["is-active", name]).is_err() || run("systemctl", &["show", "-p", "NRestarts", name]).is_ok_and(|s| !["NRestarts=0", ""].contains(&s.trim())) {
            let log = run("journalctl", &["-u", name, "-n", "15", "--no-pager", "-o", "cat"]).unwrap_or_default();
            bail!("{name} does not stay up. Its last lines:\n{log}");
        }
    }
    Ok(())
}
fn stop(name: &str) -> Result<()> {
    let unit = Path::new(UNITS).join(format!("{name}.service"));
    if unit.exists() {
        let _ = run("systemctl", &["disable", "--now", name]);
        fs::remove_file(&unit)?;
        run("systemctl", &["daemon-reload"])?;
    }
    let script = Path::new("/etc/init.d").join(name);
    if script.exists() && Path::new("/sbin/openrc-run").exists() {
        let _ = run("rc-service", &[name, "stop"]);
        let _ = run("rc-update", &["del", name, if name == WALL { "boot" } else { "default" }]);
        fs::remove_file(script)?;
    }
    Ok(())
}

pub fn install(config: &Path) -> Result<Vec<String>> {
    // SAFETY: has no conditions.
    ensure!(unsafe { libc::geteuid() } == 0, "run this as root");
    let config = fs::canonicalize(config).with_context(|| format!("there is no {}. Copy agent.example.yml there and edit it", config.display()))?;
    let cfg = Config::load(&config)?;
    cfg.token()?;
    let config = config.to_str().context("the name of the settings file is not plain text")?;
    let dir = cfg.respond.dir.to_str().context("the name under 'respond.dir' is not plain text")?;
    let token = std::path::absolute(&cfg.token_file)?;
    let token = token.to_str().context("the name of the token file is not plain text")?;
    let acts = !cfg.respond.verbs().is_empty();
    for p in [config, token].into_iter().chain(acts.then_some(dir)) {
        ensure!(!p.contains([' ', ':', '%', '"', '\\', '$', '\n']), "{p} may not contain spaces or any of : % \" \\ $");
    }
    // Whoever can change these decides where the logs go, or what a program with every right does.
    for p in [Path::new(config), Path::new(token)].into_iter().chain(cfg.ca_file.as_deref()) {
        ensure!(sys::out_of_reach(p), "somebody besides root can change {} or a folder above it. Give them to root and take the right to write from all others", p.display());
    }
    copy_program()?;
    let mut said = Vec::new();
    if let Some(v) = systemd() {
        let new = sys::read_text("/proc/sys/kernel/cap_last_cap", 64).trim().parse::<u32>().ok().is_some_and(|n| n >= 39);
        write(&Path::new(UNITS).join(format!("{AGENT}.service")), &agent_unit(v, new, config, token), 0o644)?;
        if v < 235 {
            sys::private_dir(&cfg.state_dir)?;
            said.push(format!("systemd {v} is too old to run a service under an account of its own, so the agent runs as root here, with only the rights it needs."));
        }
        if acts {
            write(&Path::new(UNITS).join(format!("{RESPOND}.service")), &respond_unit(v, config), 0o644)?;
            write(&Path::new(UNITS).join(format!("{WALL}.service")), &wall_unit(config, dir), 0o644)?;
        }
        run("systemctl", &["daemon-reload"])?;
        // Both before the first start, or the agent would report this as a change.
        for name in [AGENT, RESPOND, WALL].into_iter().take(1 + 2 * acts as usize) {
            run("systemctl", &["enable", name])?;
        }
        for name in [AGENT, RESPOND].into_iter().take(1 + acts as usize) {
            start(name)?;
        }
    } else if Path::new("/sbin/openrc-run").exists() {
        for (name, what, command, wanted) in [(AGENT, "agent", "run", true), (RESPOND, "response", "respond", acts)] {
            if !wanted {
                continue;
            }
            write(&Path::new("/etc/init.d").join(name), &openrc(what, command, config), 0o755)?;
            run("rc-update", &["add", name, "default"])?;
            run("rc-service", &[name, "restart"])?;
        }
        if acts {
            write(&Path::new("/etc/init.d").join(WALL), &wall_script(config), 0o755)?;
            run("rc-update", &["add", WALL, "boot"])?;
        }
        said.push("OpenRC cannot limit the rights of a service, so the agent runs as root here.".into());
    } else {
        bail!("this machine has neither systemd nor OpenRC. The program is at {PROGRAM}. Have your service manager start '{PROGRAM} run'{}", if acts { format!(" and, as root, '{PROGRAM} respond'") } else { String::new() });
    }
    if !acts {
        if respond::list(&cfg)?.is_empty() {
            stop(RESPOND)?;
            stop(WALL)?;
        } else {
            said.push(format!("'respond' is empty now, but measures are still in force. See '{AGENT} measures'."));
        }
    }
    said.push(format!("The agent runs and starts with the machine.{}", if acts { " It also takes orders that people approve in the console." } else { "" }));
    Ok(said)
}

pub fn uninstall(config: &Path) -> Result<()> {
    // SAFETY: has no conditions.
    ensure!(unsafe { libc::geteuid() } == 0, "run this as root");
    let dir = Config::load(config).map_or_else(|_| sys::RESPOND.into(), |c| c.respond.dir);
    let left = respond::list_in(&dir)?;
    ensure!(left.is_empty(), "{} measure(s) are in force on this machine, and nobody could undo them later. Run '{AGENT} undo all' first. '{AGENT} forget NUMBER' takes one off the list that cannot be undone any more", left.len());
    stop(RESPOND)?;
    stop(WALL)?;
    stop(AGENT)?;
    if Path::new(PROGRAM).exists() {
        fs::remove_file(PROGRAM)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_systemd_gets_only_what_it_knows() {
        let has = |v: u32, new: bool, k: &str| agent_unit(v, new, "/etc/x.yml", "/etc/t").contains(k);
        assert!(has(255, true, "AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_SYS_PTRACE CAP_DAC_READ_SEARCH") && has(255, true, "LoadCredential=token:/etc/t\n") && has(255, true, "SystemCallFilter=bpf perf_event_open"));
        // Red Hat 8
        assert!(!has(239, true, "LoadCredential=") && !has(239, true, "ProtectProc=") && has(239, true, "DynamicUser=yes") && has(239, true, "AmbientCapabilities=CAP_SYS_ADMIN CAP_SYS_PTRACE") && !has(239, true, "CAP_BPF"));
        // Red Hat 7, Amazon Linux 2
        let old = agent_unit(219, false, "/etc/x.yml", "/etc/t");
        for no in ["DynamicUser", "Ambient", "StateDirectory", "=strict", "SystemCallFilter", "MemoryMax", "CAP_BPF"] {
            assert!(!old.contains(no), "{no} in {old}");
        }
        assert!(old.contains("CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH") && old.contains("MemoryLimit=512M") && old.contains("run --config /etc/x.yml") && old.contains("[Install]"));
        assert!(respond_unit(219, "/etc/x.yml").contains("respond --config /etc/x.yml") && openrc("agent", "run", "/e").contains("command_args=\"run --config /e\""));
    }

    /// Nothing may depend on it: a machine that cannot read the list must still have a network.
    #[test]
    fn the_wall_stands_before_the_network_and_holds_nothing_up() {
        let u = wall_unit("/etc/x.yml", "/srv/r");
        for line in ["DefaultDependencies=no", "Before=network-pre.target shutdown.target", "Wants=network-pre.target", "RequiresMountsFor=/usr/local/bin /srv/r", "ConditionPathExists=/srv/r/measures", "ExecStart=/usr/local/bin/nabasiem-agent wall --config /etc/x.yml", "Type=oneshot", "TimeoutStartSec=30"] {
            assert!(u.lines().any(|l| l == line), "{line} in {u}");
        }
        assert!(!u.contains("RequiredBy=") && !respond_unit(255, "/e").contains(WALL));
        assert!(wall_script("/e").contains("before net\n") && wall_script("/e").contains("wall --config /e\n\treturn 0"));
    }
}
