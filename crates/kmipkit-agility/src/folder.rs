//! A folder of policies: every `*.yaml` and `*.yml` file in it (not in its
//! folders), each named by the `name:` inside, whatever the file is called.
//! Read by [`Source::folder`](crate::Source::folder) and by the central
//! server alike.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::yaml::{MAX_BYTES, Node};

/// A file of the folder.
pub(crate) struct File {
    pub(crate) path: PathBuf,
    /// The policy it names, or why it names none: it cannot be read, is
    /// not a file, is too large, is not a policy's YAML.
    pub(crate) name: Result<String, String>,
    /// Its bytes, if it could be read.
    pub(crate) bytes: Vec<u8>,
}

/// The files of `folder` that may hold a policy, in the order of their
/// paths. Links are followed, as Kubernetes mounts a ConfigMap; a folder,
/// a pipe (which would block) or anything else that is not a file is
/// given with the reason.
pub(crate) fn files(folder: &Path) -> Result<Vec<File>, String> {
    let entries =
        std::fs::read_dir(folder).map_err(|error| format!("{}: {error}", folder.display()))?;
    let mut files: Vec<File> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "yaml" || extension == "yml")
        })
        .map(read)
        .collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

fn read(path: PathBuf) -> File {
    let mut bytes = Vec::new();
    let name = match std::fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() => std::fs::File::open(&path)
            .and_then(|file| file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes))
            .map_err(|error| error.to_string())
            .and_then(|_| name_of(&bytes)),
        Ok(_) => Err("not a file".to_string()),
        Err(error) => Err(error.to_string()),
    };
    File { path, name, bytes }
}

/// The `name:` of the policy in `bytes`.
fn name_of(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() > MAX_BYTES {
        return Err(format!("over {MAX_BYTES} bytes"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8 text".to_string())?;
    match crate::yaml::document(text).map_err(|problem| problem.to_string())? {
        Node::Map(entries, _) => entries
            .into_iter()
            .find(|(key, _, _)| key == "name")
            .and_then(|(_, _, value)| match value {
                Node::Text(name, _) if !name.is_empty() => Some(name),
                _ => None,
            })
            .ok_or_else(|| "no name: says which policy it is".to_string()),
        _ => Err("not a policy: a mapping was expected".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_is_the_one_inside() {
        assert_eq!(name_of(b"format: 1\nname: payments\n").unwrap(), "payments");
        assert_eq!(name_of(b"name: \"a b/c\"\n").unwrap(), "a b/c");
        assert!(name_of(b"format: 1\n").unwrap_err().contains("no name:"));
        assert!(name_of(b"- a\n").unwrap_err().contains("mapping"));
        assert!(name_of(b"name: [a]\n").is_err());
        assert!(name_of(&[0xff, 0xfe]).unwrap_err().contains("UTF-8"));
    }
}
