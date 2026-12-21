#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde_json::Value;
use std::sync::Mutex;
use tauri::Manager;

struct Gate(Mutex<()>);

// Do not pass an absolute Tauri resource path to Windows PowerShell -File.
// Windows extended-length paths (\\?\...) and mixed separators can be rejected
// by the legacy PowerShell host even when Rust can open the same file.
#[cfg(target_os = "windows")]
fn run_backend(path: &std::path::Path, action: &str, payload: &Value) -> Result<Value, String> {
    use std::{io::Write, os::windows::process::CommandExt, process::{Command, Stdio}};

    if !path.is_file() {
        return Err("Bundled PowerShell backend not found. Reinstall CTI Forge.".into());
    }
    let directory = path.parent().ok_or("Missing backend directory")?;
    let system = std::env::var_os("SystemRoot").ok_or("Missing Windows system root")?;
    let exe = std::path::PathBuf::from(system)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let mut child = Command::new(exe)
        .current_dir(directory)
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File", r".\forge.ps1"])
        .arg(action)
        .creation_flags(0x08000000)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "Could not start Windows backend")?;
    // Close the input explicitly before waiting for a JSON response.
    {
        let mut input = child.stdin.take().ok_or("Missing input")?;
        input.write_all(payload.to_string().as_bytes()).map_err(|_| "Could not send request")?;
    }
    let output = child.wait_with_output().map_err(|_| "Backend failed")?;
    let parsed: Value = serde_json::from_slice(&output.stdout).map_err(|_| {
        // Classify known startup failures; never expose raw stdout/stderr.
        // Ignore NULs so ASCII diagnostic identifiers in UTF-16 are recognized.
        let stderr = String::from_utf8_lossy(&output.stderr).replace('\0', "").to_lowercase();
        let reason = if stderr.contains("pssecurityexception")
            || stderr.contains("authorizationmanagercheckfailed")
            || stderr.contains("running scripts is disabled")
        {
            "PowerShell execution policy blocked the backend"
        } else if stderr.contains("parsererror") || stderr.contains("parseexception") {
            "PowerShell backend syntax error"
        } else if stderr.contains("-file") || stderr.contains("forge.ps1") {
            "PowerShell could not load the bundled script or its arguments"
        } else if stderr.contains("hostexception") || stderr.contains("consolehost") {
            "PowerShell host initialization failed"
        } else if output.stdout.is_empty() {
            "PowerShell backend returned no data"
        } else {
            "PowerShell backend returned an invalid response"
        };
        format!("{} (exit code: {}; stdout: {} bytes; stderr: {} bytes; bridge: relative-file/v2).",
            reason,
            output.status.code().map(|n| n.to_string()).unwrap_or_else(|| "unknown".into()),
            output.stdout.len(),
            output.stderr.len())
    })?;
    if !output.status.success() {
        return Err(parsed["error"].as_str().unwrap_or("Operation failed").to_string());
    }
    Ok(parsed)
}

#[tauri::command]
async fn operation(app: tauri::AppHandle, action: String, payload: Value) -> Result<Value, String> {
    const ACTIONS: &[&str] = &["status","setup","start","stop","repair","reveal","connector","verify","backup","restore","open","runtime","stats","checkUpdate","uninstall","logs"];
    if !ACTIONS.contains(&action.as_str()) {
        return Err("Unsupported operation".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Gate>();
        let _guard = state.0.try_lock().map_err(|_| "Another operation is in progress".to_string())?;
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (action, payload);
            Err("Windows runtime required".into())
        }
        #[cfg(target_os = "windows")]
        {
            let path = app.path().resolve("resources/forge.ps1", tauri::path::BaseDirectory::Resource)
                .map_err(|_| "Missing bundled backend")?;
            run_backend(&path, &action, &payload)
        }
    }).await.map_err(|_| "Operation interrupted".to_string())?
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;
    #[test]
    fn windows_backend_status_roundtrip() {
        // Read-only: no deployment, even when Docker is unavailable.
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources").join("forge.ps1");
        let value = run_backend(&path, "status", &serde_json::json!({}))
            .expect("Windows PowerShell status must return JSON");
        assert!(value["docker"].is_boolean());
        assert!(value["wsl"].is_boolean());
        assert!(value["configured"].is_boolean());
        assert!(value["memory"].is_number());
        assert!(value["rows"].is_array());
    }
}

fn main() {
    tauri::Builder::default().manage(Gate(Mutex::new(())))
        .invoke_handler(tauri::generate_handler![operation])
        .run(tauri::generate_context!())
        .expect("CTI Forge startup failed");
}
