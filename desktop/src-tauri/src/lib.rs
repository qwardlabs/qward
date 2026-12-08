//! Qward desktop: the same app as https://qwardlabs.com/app/, bundled locally in a native window.
//! The page talks to the chain over the public RPC and to a phone wallet over WalletConnect.
//! This shell adds exactly two commands and nothing else: it holds no keys and sends no transactions.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use tauri::AppHandle;
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;

/// Native "Save as" dialog for a record file. Never overwrites an existing file (records are create-new only).
/// Returns the saved path, or None if the user cancelled.
#[tauri::command]
async fn save_text(
    app: AppHandle,
    name: String,
    contents: String,
) -> Result<Option<String>, String> {
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let (tx, mut rx) = tauri::async_runtime::channel(1);
    app.dialog()
        .file()
        .set_title("Save the record file")
        .set_file_name(&safe)
        .add_filter("Qward record", &["json"])
        .save_file(move |p| {
            let _ = tx.try_send(p);
        });
    let Some(Some(chosen)) = rx.recv().await else {
        return Ok(None);
    };
    let path: PathBuf = chosen.into_path().map_err(|e| e.to_string())?;
    write_new(&path, contents.as_bytes())?;
    Ok(Some(path.display().to_string()))
}

fn write_new(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            "a file with that name already exists; records are never overwritten, choose another name".to_string()
        } else {
            e.to_string()
        }
    })?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| e.to_string())
}

/// Opens an https:// link (explorer, docs) in the system browser.
#[tauri::command]
fn open_url(app: AppHandle, url: String) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err("only https links are opened".into());
    }
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![save_text, open_url])
        .run(tauri::generate_context!())
        .expect("error while running Qward");
}

#[cfg(test)]
mod tests {
    use super::write_new;

    #[test]
    fn records_are_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("qward-desktop-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("r.json");
        let _ = std::fs::remove_file(&p);
        write_new(&p, b"first").unwrap();
        assert!(write_new(&p, b"second")
            .unwrap_err()
            .contains("never overwritten"));
        assert_eq!(std::fs::read(&p).unwrap(), b"first");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
