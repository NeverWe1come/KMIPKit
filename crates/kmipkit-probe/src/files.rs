//! The files of a run. Each is made new: none that is there is written over.
//! The ledger and the transcript are for their owner alone, and a ledger is
//! read only if nobody else could have written it: it says which objects to
//! destroy.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

/// Makes the file `path`, which must not be there, for its owner alone (on
/// Unix, mode 0600; elsewhere, as the directory has it).
pub(crate) fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

/// Makes the file `path` with `text`; it must not be there.
fn create(path: &Path, text: &str) -> io::Result<()> {
    File::create_new(path)?.write_all(text.as_bytes())
}

/// Writes `texts`, each with the end of its name, in files of `directory`
/// named `<name><end>`; if one of those names is there already, also that
/// of a text there is none of, all as `<name>-2<end>`, and so on. What
/// became of each: its path, and the error if it could not be written.
pub(crate) fn create_numbered(
    directory: &Path,
    name: &str,
    texts: &[(&str, Option<&str>)],
) -> Vec<(PathBuf, io::Result<()>)> {
    let path = |number: usize, end: &str| {
        directory.join(match number {
            1 => format!("{name}{end}"),
            _ => format!("{name}-{number}{end}"),
        })
    };
    let there = |number: usize| {
        texts
            .iter()
            .any(|(end, _)| path(number, end).symlink_metadata().is_ok())
    };
    let mut number = 1;
    'number: loop {
        while there(number) {
            number += 1;
        }
        let mut written: Vec<(PathBuf, io::Result<()>)> = Vec::new();
        for (end, text) in texts {
            let Some(text) = text else { continue };
            let path = path(number, end);
            let result = create(&path, text);
            if matches!(&result, Err(error) if error.kind() == io::ErrorKind::AlreadyExists) {
                // Another run made it meanwhile: the next number, without
                // leaving those this one made with the other's.
                for (path, result) in written {
                    if result.is_ok() {
                        let _ = fs::remove_file(path);
                    }
                }
                continue 'number;
            }
            written.push((path, result));
        }
        return written;
    }
}

/// Opens the ledger at `path` to read it and write in it. It must be
/// a file (not a link to one) and, on Unix, of the user of this process and
/// not one that others can write: whoever writes it chooses what is
/// destroyed.
pub(crate) fn open_private(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    let refused = |why: &str| Err(format!("{}: {why}", path.display()));
    const NOT_A_FILE: &str = "not a file: a ledger is not read through a link";
    match path.symlink_metadata() {
        Ok(found) if !found.is_file() => return refused(NOT_A_FILE),
        _ => {}
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // What was looked at above may be a link by now.
        options.custom_flags(nix::libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    match file.metadata() {
        Ok(found) if !found.is_file() => refused(NOT_A_FILE),
        Ok(found) => match not_private(&found) {
            Some(why) => refused(why),
            None => Ok(file),
        },
        Err(error) => refused(&error.to_string()),
    }
}

/// Locks `file` for this process until it is closed: whether it could, or
/// another has it. Where the file system has no locks it is as if it could:
/// what is read is compared again before it is written.
#[cfg(unix)]
pub(crate) fn lock(file: &File) -> io::Result<bool> {
    match file.try_lock() {
        Err(fs::TryLockError::WouldBlock) => Ok(false),
        Err(fs::TryLockError::Error(error)) if error.kind() != io::ErrorKind::Unsupported => {
            Err(error)
        }
        _ => Ok(true),
    }
}

/// shortcut: no lock, since one of Windows also keeps everybody from reading
/// the file; when a ledger that changes under a cleanup is seen there.
#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn lock(_: &File) -> io::Result<bool> {
    Ok(true)
}

/// Why a file with this description may have been written by somebody else.
#[cfg(unix)]
pub(crate) fn not_private(found: &fs::Metadata) -> Option<&'static str> {
    use std::os::unix::fs::MetadataExt as _;
    if found.uid() != nix::unistd::geteuid().as_raw() {
        Some("it is of another user, who may have written anything in it")
    } else if found.mode() & 0o022 != 0 {
        Some("others than its owner can write it, and may have (chmod 600 if they have not)")
    } else {
        None
    }
}

/// Nothing the standard library can ask: Windows gives a file the
/// permissions of its directory.
#[cfg(not(unix))]
pub(crate) fn not_private(_: &fs::Metadata) -> Option<&'static str> {
    None
}

/// Whether `file`, open, is still the one at `path`.
pub(crate) fn is_at(file: &File, path: &Path) -> io::Result<bool> {
    let found = match path.symlink_metadata() {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let open = file.metadata()?;
        Ok((open.dev(), open.ino()) == (found.dev(), found.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        Ok(found.is_file())
    }
}

/// Syncs the directory of `path`, where a file was just made: after a crash
/// of the system it is there. Only Unix opens a directory to sync it.
pub(crate) fn sync_directory(path: &Path) -> io::Result<()> {
    if cfg!(unix)
        && let Some(directory) = path.parent()
    {
        let directory = if directory.as_os_str().is_empty() {
            Path::new(".")
        } else {
            directory
        };
        File::open(directory)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two runs that end at once each have their files, with one number.
    #[test]
    fn two_runs_at_once_do_not_mix_their_files() {
        let directory = std::env::temp_dir().join(format!("kmipkit-files-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        let texts = [("-profile.yaml", Some("p")), ("-report.md", Some("r"))];
        let write = || {
            for _ in 0..50 {
                let written = create_numbered(&directory, "kms", &texts);
                assert!(
                    written.iter().all(|(_, result)| result.is_ok()),
                    "{written:?}"
                );
            }
        };
        std::thread::scope(|scope| {
            scope.spawn(write);
            scope.spawn(write);
        });
        let files = fs::read_dir(&directory).unwrap().count();
        fs::remove_dir_all(&directory).unwrap();
        assert_eq!(files, 200);
    }
}
