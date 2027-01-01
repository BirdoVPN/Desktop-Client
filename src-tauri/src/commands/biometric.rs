//! Biometric authentication support.
//!
//! - Windows: Windows Hello via UserConsentVerifier
//! - macOS: Touch ID via LocalAuthentication.framework (osascript bridge)
//!
//! Provides biometric lock functionality matching Android's BiometricPrompt.

use serde::{Deserialize, Serialize};
// `info!` is used unconditionally; `error!`/`warn!` only inside the Windows Hello
// and Touch ID blocks. Importing all three unconditionally is an unused_imports
// warning on Linux — which nothing catches locally, because the dev machine is
// Windows and CI only runs clippy there.
use tracing::info;
#[cfg(any(windows, target_os = "macos"))]
use tracing::{error, warn};

use crate::utils::redact::for_ipc;

#[derive(Debug, Serialize, Deserialize)]
pub struct BiometricStatus {
    pub available: bool,
    pub enabled: bool,
    pub method: String, // "windows_hello", "touch_id", "none"
}

/// Check if biometric authentication is available on this device.
#[tauri::command]
pub async fn check_biometric_available() -> Result<BiometricStatus, String> {
    biometric_status().await.map_err(for_ipc)
}

/// How the keystore holds the user's answer to the biometric lock.
fn stored_as(enabled: bool) -> &'static str {
    if enabled {
        "true"
    } else {
        "false"
    }
}

/// Whether what the keystore holds is a yes. Nothing stored is none.
#[cfg(any(windows, target_os = "macos", test))]
fn is_on(stored: &str) -> bool {
    stored == stored_as(true)
}

async fn biometric_status() -> Result<BiometricStatus, String> {
    // P1-dk-blocking-io-on-async-runtime: the availability probe (subprocess /
    // WinRT bridge) and the keystore read both block; run them on the blocking
    // pool as authenticate_biometric already does. On Linux a locked Secret
    // Service can otherwise park a runtime worker on a D-Bus prompt.
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(|| {
            let available = is_windows_hello_available();
            let enabled = keyring::Entry::new("BirdoVPN", "biometric_lock_enabled")
                .ok()
                .and_then(|e| e.get_password().ok())
                .is_some_and(|stored| is_on(&stored));

            BiometricStatus {
                available,
                enabled,
                method: if available {
                    "windows_hello".to_string()
                } else {
                    "none".to_string()
                },
            }
        })
        .await
        .map_err(|e| format!("Biometric check task failed: {e}"))
    }
    #[cfg(target_os = "macos")]
    {
        tokio::task::spawn_blocking(|| {
            let available = is_touch_id_available();
            let enabled = keyring::Entry::new("BirdoVPN", "biometric_lock_enabled")
                .ok()
                .and_then(|e| e.get_password().ok())
                .is_some_and(|stored| is_on(&stored));

            BiometricStatus {
                available,
                enabled,
                method: if available {
                    "touch_id".to_string()
                } else {
                    "none".to_string()
                },
            }
        })
        .await
        .map_err(|e| format!("Biometric check task failed: {e}"))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Ok(BiometricStatus {
            available: false,
            enabled: false,
            method: "none".to_string(),
        })
    }
}

/// Enable or disable biometric lock.
#[tauri::command]
pub async fn set_biometric_enabled(enabled: bool) -> Result<(), String> {
    store_biometric_enabled(enabled).await.map_err(for_ipc)
}

async fn store_biometric_enabled(enabled: bool) -> Result<(), String> {
    // P1-dk-blocking-io-on-async-runtime: keystore write is blocking I/O.
    tokio::task::spawn_blocking(move || {
        let entry = keyring::Entry::new("BirdoVPN", "biometric_lock_enabled")
            .map_err(|e| format!("Failed to create keyring entry: {e}"))?;
        entry
            .set_password(stored_as(enabled))
            .map_err(|e| format!("Failed to store biometric setting: {e}"))
    })
    .await
    .map_err(|e| format!("Biometric setting task failed: {e}"))??;

    if enabled {
        info!("Biometric lock enabled");
    } else {
        info!("Biometric lock disabled");
    }
    Ok(())
}

/// Prompt for biometric authentication.
/// Returns Ok(true) if authenticated, Ok(false) if cancelled.
#[tauri::command]
pub async fn authenticate_biometric(_reason: String) -> Result<bool, String> {
    authenticate().await.map_err(for_ipc)
}

async fn authenticate() -> Result<bool, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        // CREATE_NO_WINDOW — suppress the flashing console window when launching
        // PowerShell for the Windows Hello bridge.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        // SEC: Use hardcoded verification message to prevent PowerShell injection.
        // The `reason` parameter from the frontend is intentionally ignored —
        // user-supplied strings must never be interpolated into shell scripts.
        let safe_reason = "BirdoVPN requires your identity";

        // Use PowerShell to invoke Windows Hello via UserConsentVerifier
        // This triggers the Windows Hello prompt (fingerprint, face, PIN)
        let script = format!(
            r#"
            Add-Type -AssemblyName System.Runtime.WindowsRuntime
            $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {{ $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' }})[0]
            Function Await($WinRtTask, $ResultType) {{
                $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
                $netTask = $asTask.Invoke($null, @($WinRtTask))
                $netTask.Wait(-1) | Out-Null
                $netTask.Result
            }}
            $ucvType = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]
            $available = Await ($ucvType::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])
            if ($available -ne 'Available') {{
                Write-Output 'UNAVAILABLE'
                exit
            }}
            $result = Await ($ucvType::RequestVerificationAsync('{safe_reason}')) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])
            if ($result -eq 'Verified') {{ Write-Output 'VERIFIED' }} else {{ Write-Output 'DENIED' }}
            "#
        );

        // Run the blocking PowerShell invocation on a dedicated blocking thread so a
        // hung Windows Hello bridge (e.g. a stuck biometric daemon) cannot starve the
        // async runtime / stall other tasks. The OS prompt itself waits for user input,
        // so we deliberately do NOT impose a hard timeout that could cut off a legitimate
        // (slow) verification attempt.
        let output = tokio::task::spawn_blocking(move || {
            Command::new(crate::utils::environment::powershell())
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
        })
        .await
        .map_err(|e| format!("Windows Hello task failed: {e}"))?
        .map_err(|e| format!("Failed to launch Windows Hello: {e}"))?;

        let result = String::from_utf8_lossy(&output.stdout).trim().to_string();
        match result.as_str() {
            "VERIFIED" => {
                info!("Biometric authentication successful");
                Ok(true)
            }
            "DENIED" => {
                warn!("Biometric authentication denied/cancelled");
                Ok(false)
            }
            "UNAVAILABLE" => {
                warn!("Windows Hello not available");
                Err("Windows Hello is not configured on this device".to_string())
            }
            other => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stderr = stderr.trim();
                if stderr.is_empty() {
                    error!("Unexpected Windows Hello result: {}", other);
                    Err(format!("Authentication failed: {other}"))
                } else {
                    error!(
                        "Unexpected Windows Hello result: {} (stderr: {})",
                        other, stderr
                    );
                    Err(format!("Authentication failed: {stderr}"))
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;

        // SEC: Use hardcoded reason string — never interpolate user input into osascript.
        // Uses `osascript` to call LocalAuthentication framework via AppleScript bridge.
        // This triggers the Touch ID / password prompt.
        let script = r#"
            use framework "LocalAuthentication"
            set laContext to current application's LAContext's alloc()'s init()
            set {canEvaluate, theError} to laContext's canEvaluatePolicy:1 |error|:(reference)
            if canEvaluate as boolean is false then
                return "UNAVAILABLE"
            end if
            set {authResult, theError} to laContext's evaluatePolicy:1 localizedReason:"BirdoVPN requires your identity" |error|:(reference)
            if authResult as boolean then
                return "VERIFIED"
            else
                return "DENIED"
            end if
        "#;

        // Run the blocking osascript invocation on a dedicated blocking thread so a
        // hung Touch ID daemon cannot starve the async runtime / stall other tasks. The
        // OS prompt itself waits for user input, so we deliberately do NOT impose a hard
        // timeout that could cut off a legitimate (slow) verification attempt.
        let output = tokio::task::spawn_blocking(move || {
            Command::new("osascript")
                .args(["-l", "AppleScript", "-e", script])
                .output()
        })
        .await
        .map_err(|e| format!("Touch ID task failed: {e}"))?
        .map_err(|e| format!("Failed to launch Touch ID: {e}"))?;

        let result = String::from_utf8_lossy(&output.stdout).trim().to_string();
        match result.as_str() {
            "VERIFIED" => {
                info!("Touch ID authentication successful");
                Ok(true)
            }
            "DENIED" => {
                warn!("Touch ID authentication denied/cancelled");
                Ok(false)
            }
            "UNAVAILABLE" => {
                warn!("Touch ID not available");
                Err("Touch ID is not configured on this device".to_string())
            }
            other => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stderr = stderr.trim();
                if stderr.is_empty() {
                    error!("Unexpected Touch ID result: {}", other);
                    Err(format!("Authentication failed: {other}"))
                } else {
                    error!("Unexpected Touch ID result: {} (stderr: {})", other, stderr);
                    Err(format!("Authentication failed: {stderr}"))
                }
            }
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Err("Biometric authentication not supported on this platform".to_string())
    }
}

#[cfg(windows)]
fn is_windows_hello_available() -> bool {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    // CREATE_NO_WINDOW — this runs on the Settings screen mount; without it a
    // PowerShell console window flashes up every time Settings opens.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new(crate::utils::environment::powershell())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
            Add-Type -AssemblyName System.Runtime.WindowsRuntime
            $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
            Function Await($WinRtTask, $ResultType) {
                $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
                $netTask = $asTask.Invoke($null, @($WinRtTask))
                $netTask.Wait(-1) | Out-Null
                $netTask.Result
            }
            $ucvType = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]
            $result = Await ($ucvType::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])
            Write-Output $result
            "#,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match output {
        Ok(o) => {
            let result = String::from_utf8_lossy(&o.stdout).trim().to_string();
            result == "Available"
        }
        Err(e) => {
            warn!("Windows Hello availability check failed to run powershell: {e}");
            false
        }
    }
}

/// Check if Touch ID is available on this Mac.
#[cfg(target_os = "macos")]
fn is_touch_id_available() -> bool {
    use std::process::Command;

    // Use osascript to check LocalAuthentication canEvaluatePolicy
    let script = r#"
        use framework "LocalAuthentication"
        set laContext to current application's LAContext's alloc()'s init()
        set {canEvaluate, theError} to laContext's canEvaluatePolicy:1 |error|:(reference)
        if canEvaluate as boolean then
            return "Available"
        else
            return "Unavailable"
        end if
    "#;

    let output = Command::new("osascript")
        .args(["-l", "AppleScript", "-e", script])
        .output();

    match output {
        Ok(o) => {
            let result = String::from_utf8_lossy(&o.stdout).trim().to_string();
            result == "Available"
        }
        Err(e) => {
            warn!("Touch ID availability check failed to run osascript: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lock the user switched on is on after the next start, and the one
    /// they switched off is off. The words are those of every version so far.
    #[test]
    fn the_answer_that_is_stored_is_the_one_that_is_read() {
        for (enabled, stored) in [(true, "true"), (false, "false")] {
            assert_eq!(stored_as(enabled), stored);
            assert_eq!(is_on(stored), enabled);
        }
        assert!(!is_on(""), "never asked");
    }
}
