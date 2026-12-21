//! Read-only startup file inventory. Only the executable directory is in scope.
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::windows::fs::MetadataExt;
use std::path::Path;

const FILES: [&str; 5] = [
    "FLURUX.exe",
    "FLURUX.Desktop.exe",
    "FLURUX-Components.exe",
    "run.pyw",
    "FLURUX-files.bin",
];

#[derive(Serialize, Debug, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
enum State {
    Ready,
    Empty,
    Missing,
    Invalid,
    Unreadable,
}

fn inspect(path: &Path) -> State {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => State::Missing,
        Err(_) => State::Unreadable,
        Ok(info)
            if info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !info.is_file() =>
        {
            State::Invalid
        }
        Ok(info) if info.len() == 0 => State::Empty,
        Ok(_) => State::Ready,
    }
}

#[derive(Serialize)]
struct Snapshot {
    version: &'static str,
    files: BTreeMap<&'static str, State>,
}

fn read(root: &Path) -> Snapshot {
    Snapshot {
        version: env!("CARGO_PKG_VERSION"),
        files: FILES
            .into_iter()
            .map(|name| (name, inspect(&root.join(name))))
            .collect(),
    }
}

pub fn emit() -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let root = exe.parent().ok_or(ErrorKind::InvalidInput)?;
    serde_json::to_writer(io::stdout().lock(), &read(root)).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_scope_and_states() {
        let root = std::env::temp_dir().join(format!("flurux-components-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("run.pyw"), b"ok").unwrap();
        fs::write(root.join("FLURUX.exe"), b"").unwrap();
        fs::create_dir(root.join("FLURUX.Desktop.exe")).unwrap();
        fs::write(root.join("unrelated.txt"), b"private").unwrap();
        let data = read(&root);
        assert_eq!(data.files.len(), 5);
        assert_eq!(data.files["run.pyw"], State::Ready);
        assert_eq!(data.files["FLURUX.exe"], State::Empty);
        assert_eq!(data.files["FLURUX.Desktop.exe"], State::Invalid);
        assert_eq!(data.files["FLURUX-files.bin"], State::Missing);
        let encoded = serde_json::to_string(&data).unwrap();
        assert!(!encoded.contains("unrelated") && !encoded.contains("private"));
        fs::remove_file(root.join("run.pyw")).unwrap();
        fs::remove_file(root.join("FLURUX.exe")).unwrap();
        fs::remove_file(root.join("unrelated.txt")).unwrap();
        fs::remove_dir(root.join("FLURUX.Desktop.exe")).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
