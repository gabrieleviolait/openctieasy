#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use tauri::Manager;
use std::sync::Mutex;
use serde_json::Value;
struct Gate(Mutex<()>);
#[tauri::command]
async fn operation(app: tauri::AppHandle, action: String, payload: Value) -> Result<Value,String> {
    const ACTIONS: &[&str] = &["status","setup","start","stop","repair","reveal","connector","verify","backup","restore","open","runtime","stats","checkUpdate","uninstall","logs"];
    if !ACTIONS.contains(&action.as_str()) { return Err("Unsupported operation".into()); }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Gate>(); let _guard = state.0.try_lock().map_err(|_| "Another operation is in progress".to_string())?;
        #[cfg(not(target_os="windows"))]
        { let _ = (action,payload); Err("Windows runtime required".into()) }
        #[cfg(target_os="windows")]
        {
            use std::{io::Write,process::{Command,Stdio},os::windows::process::CommandExt};
            let path=app.path().resolve("resources/forge.ps1",tauri::path::BaseDirectory::Resource).map_err(|_|"Missing bundled backend")?;
            if !path.is_file() { return Err("Bundled PowerShell backend not found. Reinstall CTI Forge.".into()); }
            let system=std::env::var_os("SystemRoot").ok_or("Missing Windows system root")?;
            let exe=std::path::PathBuf::from(system).join("System32/WindowsPowerShell/v1.0/powershell.exe");
            let mut child=Command::new(exe).args(["-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","RemoteSigned","-File"]).arg(path).arg(&action).creation_flags(0x08000000).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|_|"Could not start Windows backend")?;
            child.stdin.take().ok_or("Missing input")?.write_all(payload.to_string().as_bytes()).map_err(|_|"Could not send request")?;
            let output=child.wait_with_output().map_err(|_|"Backend failed")?;
            let parsed: Value=serde_json::from_slice(&output.stdout).map_err(|_| {
                // Classify only; never expose raw stdout/stderr (they may contain secrets).
                let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
                let reason = if stderr.contains("pssecurityexception") || stderr.contains("authorizationmanagercheckfailed") || stderr.contains("running scripts is disabled") {
                    "PowerShell execution policy blocked the backend"
                } else if stderr.contains("parsererror") || stderr.contains("parseexception") {
                    "PowerShell backend syntax error"
                } else if output.stdout.is_empty() {
                    "PowerShell backend returned no data"
                } else {
                    "PowerShell backend returned an invalid response"
                };
                format!("{} (exit code: {}). See Diagnostics.", reason, output.status.code().map(|n| n.to_string()).unwrap_or_else(|| "unknown".into()))
            })?;
            if !output.status.success() { return Err(parsed["error"].as_str().unwrap_or("Operation failed").to_string()); }
            Ok(parsed)
        }
    }).await.map_err(|_|"Operation interrupted".to_string())?
}
fn main(){tauri::Builder::default().manage(Gate(Mutex::new(()))).invoke_handler(tauri::generate_handler![operation]).run(tauri::generate_context!()).expect("CTI Forge startup failed");}
