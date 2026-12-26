//! Runs the agent as a Windows service, and installs it as one.
use crate::sys::{private_dir, wide};
use crate::{config::Config, run};
use anyhow::{bail, ensure, Context, Result};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS, NO_ERROR};
use windows_sys::Win32::System::Services::*;

const NAME: &str = "NabaSIEMAgent";
const TITLE: &str = "NabaSIEM agent";

static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static CONFIG: OnceLock<PathBuf> = OnceLock::new();
static HANDLE: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());

fn tell(state: u32, code: u32) {
    let accept = if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 };
    let busy = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let s = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS, dwCurrentState: state, dwControlsAccepted: accept, dwWin32ExitCode: code, dwServiceSpecificExitCode: 0,
        dwCheckPoint: busy as u32, dwWaitHint: if busy { 20_000 } else { 0 },
    };
    // SAFETY: the handle comes from RegisterServiceCtrlHandlerExW and stays valid.
    unsafe { SetServiceStatus(HANDLE.load(Ordering::Relaxed), &s) };
}

unsafe extern "system" fn control(what: u32, _: u32, _: *mut core::ffi::c_void, _: *mut core::ffi::c_void) -> u32 {
    match what {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            tell(SERVICE_STOP_PENDING, NO_ERROR);
            if let Some(s) = STOP.get() {
                s.store(true, Ordering::Relaxed);
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn main(_: u32, _: *mut *mut u16) {
    let h = RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), Some(control), null());
    if h.is_null() {
        return;
    }
    HANDLE.store(h, Ordering::Relaxed);
    tell(SERVICE_START_PENDING, NO_ERROR);
    let stop = STOP.get_or_init(Default::default).clone();
    let r = std::panic::catch_unwind(|| {
        let path = CONFIG.get().context("no settings")?;
        let cfg = Config::load(path)?;
        private_dir(&cfg.state_dir)?;
        crate::status::write_to(&cfg.state_dir.join("agent.log"));
        tell(SERVICE_RUNNING, NO_ERROR);
        run::keep(|| Config::load(path), &stop)
    });
    let code = match r {
        Ok(Ok(())) => NO_ERROR,
        Ok(Err(e)) => {
            crate::status::say(&format!("The agent stopped: {e:#}"));
            1
        }
        Err(_) => {
            crate::status::say("The agent stopped because of an error in the program");
            2
        }
    };
    // Any other answer than zero makes Windows start it again.
    tell(SERVICE_STOPPED, code);
}

/// Called by Windows when it starts the service.
pub fn serve(config: &Path) -> Result<()> {
    let _ = CONFIG.set(config.to_path_buf());
    let mut name = wide(NAME);
    let table = [SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(main) }, SERVICE_TABLE_ENTRYW { lpServiceName: null_mut(), lpServiceProc: None }];
    // SAFETY: the table ends with an empty entry and lives until the call returns.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error()).context("only Windows itself can start this. Use 'install', or 'run' to try it here");
    }
    Ok(())
}

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}
fn handle(h: SC_HANDLE, doing: &'static str) -> Result<Handle> {
    if h.is_null() { Err(std::io::Error::last_os_error()).context(doing) } else { Ok(Handle(h)) }
}

pub fn install(config: &Path) -> Result<()> {
    let config = std::path::absolute(config)?;
    if config == Path::new(crate::sys::CONFIG) {
        // Whoever can write here decides where the logs of this machine go.
        private_dir(config.parent().context("no folder")?)?;
    }
    let cfg = Config::load(&config)?;
    cfg.token()?;
    private_dir(&cfg.state_dir).with_context(|| format!("preparing {}", cfg.state_dir.display()))?;
    let exe = std::env::current_exe()?;
    // Whoever can change one of these gets every right on this machine, or decides where its logs go.
    for p in [&exe, &config, &cfg.token_file].into_iter().chain(&cfg.ca_file) {
        ensure!(crate::sys::out_of_reach(p), "somebody besides administrators can change {} or a folder above it. Programs belong in C:\\Program Files\\NabaSIEM-Agent, settings in C:\\ProgramData\\NabaSIEM-Agent", p.display());
    }
    // Quoted, or a file named C:\Program.exe would run instead.
    let command = wide(format!("\"{}\" service --config \"{}\"", exe.display(), config.display()));
    // SAFETY: every text ends in zero, and every handle is closed by its owner.
    unsafe {
        let m = handle(OpenSCManagerW(null(), null(), SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT), "talking to the service manager. Run this as administrator")?;
        let s = CreateServiceW(m.0, wide(NAME).as_ptr(), wide(TITLE).as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, command.as_ptr(),
            null(), null_mut(), null(), null(), null());
        let s = if s.is_null() && std::io::Error::last_os_error().raw_os_error() == Some(ERROR_SERVICE_EXISTS as i32) {
            let s = handle(OpenServiceW(m.0, wide(NAME).as_ptr(), SERVICE_ALL_ACCESS), "opening the existing service")?;
            if ChangeServiceConfigW(s.0, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, command.as_ptr(), null(), null_mut(), null(), null(), null(), null()) == 0 {
                return Err(std::io::Error::last_os_error()).context("changing the existing service");
            }
            s
        } else {
            handle(s, "creating the service")?
        };
        let mut about = wide("Collects logs and watches this machine for NabaSIEM.");
        let about = SERVICE_DESCRIPTIONW { lpDescription: about.as_mut_ptr() };
        ChangeServiceConfig2W(s.0, SERVICE_CONFIG_DESCRIPTION, (&raw const about).cast());
        // Start again five seconds after a crash, however often it happens.
        let mut again = [SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5000 }; 3];
        let f = SERVICE_FAILURE_ACTIONSW { dwResetPeriod: 86_400, lpRebootMsg: null_mut(), lpCommand: null_mut(), cActions: 3, lpsaActions: again.as_mut_ptr() };
        ChangeServiceConfig2W(s.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const f).cast());
        let flag = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 1 };
        ChangeServiceConfig2W(s.0, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, (&raw const flag).cast());
        stop(&s)?;
        if StartServiceW(s.0, 0, null()) == 0 {
            return Err(std::io::Error::last_os_error()).context("starting the service");
        }
        wait_for(&s, SERVICE_RUNNING).with_context(|| format!("the service did not start. See {}", cfg.state_dir.join("agent.log").display()))
    }
}

pub fn uninstall(config: &Path) -> Result<()> {
    let left = crate::respond::list_in(&Config::load(config).map_or_else(|_| crate::sys::RESPOND.into(), |c| c.respond.dir))?;
    if !left.is_empty() {
        bail!("{} measure(s) are in force on this machine, and nobody could undo them later. Run 'nabasiem-agent undo all' first. 'nabasiem-agent forget NUMBER' takes one off the list that cannot be undone any more", left.len());
    }
    // SAFETY: as above.
    unsafe {
        let m = handle(OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT), "talking to the service manager. Run this as administrator")?;
        let h = OpenServiceW(m.0, wide(NAME).as_ptr(), SERVICE_ALL_ACCESS);
        if h.is_null() && std::io::Error::last_os_error().raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            return Ok(());
        }
        let s = handle(h, "opening the service")?;
        stop(&s)?;
        if DeleteService(s.0) == 0 {
            return Err(std::io::Error::last_os_error()).context("removing the service");
        }
    }
    Ok(())
}

/// Makes Windows record every program that starts, together with its command line.
pub fn audit(on: bool) -> Result<()> {
    let tool = |name: &str, args: &[&str]| -> Result<()> {
        let path = PathBuf::from(std::env::var("SystemRoot").unwrap_or(r"C:\Windows".into())).join("System32").join(name);
        let out = crate::sys::output(std::process::Command::new(&path).args(args), "").with_context(|| format!("starting {}", path.display()))?;
        if !out.status.success() {
            let said = [out.stdout, out.stderr].concat();
            bail!("{name} refused ({}). Run this as administrator", String::from_utf8_lossy(&said).trim());
        }
        Ok(())
    };
    // By number, because the names are translated.
    tool("auditpol.exe", &["/set", "/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}", if on { "/success:enable" } else { "/success:disable" }])?;
    let (key, name) = (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit", "ProcessCreationIncludeCmdLine_Enabled");
    tool("reg.exe", &["add", key, "/v", name, "/t", "REG_DWORD", "/d", if on { "1" } else { "0" }, "/f"])?;
    if on {
        // The usual 20 MB can be overwritten within minutes on a busy machine.
        tool("wevtutil.exe", &["set-log", "Security", "/maxsize:268435456"])?;
    }
    Ok(())
}

fn state(s: &Handle) -> u32 {
    // SAFETY: fills a struct we own.
    unsafe {
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        if QueryServiceStatus(s.0, &mut st) == 0 { 0 } else { st.dwCurrentState }
    }
}
fn stop(s: &Handle) -> Result<()> {
    if state(s) != SERVICE_STOPPED {
        // SAFETY: fills a struct we own.
        unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut std::mem::zeroed()) };
        wait_for(s, SERVICE_STOPPED).context("the service did not stop")?;
    }
    Ok(())
}
fn wait_for(s: &Handle, wanted: u32) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let now = state(s);
        if now == wanted {
            return Ok(());
        }
        if Instant::now() > end || (wanted == SERVICE_RUNNING && now == SERVICE_STOPPED) {
            bail!("it is in state {now}");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
