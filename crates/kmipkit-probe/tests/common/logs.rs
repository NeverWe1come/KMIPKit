//! What `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` do to a program of the
//! repository, for the tests of `kmipkit-probe` and `kmipkit-verify`.

use std::path::Path;
use std::process::Command;

/// Runs `program`, which must fail to connect, with the two variables, and
/// gives what it wrote on the standard error.
fn run(mut program: Command, level: Option<&str>, file: Option<&Path>) -> String {
    program
        .env_remove("KMIPKIT_LOG")
        .env_remove("KMIPKIT_LOG_FILE");
    if let Some(level) = level {
        program.env("KMIPKIT_LOG", level);
    }
    if let Some(file) = file {
        program.env("KMIPKIT_LOG_FILE", file);
    }
    let output = program.output().unwrap();
    assert!(!output.status.success(), "there is no server to reach");
    String::from_utf8(output.stderr).unwrap()
}

/// The lines of the library's logs in `text`: `<time> <LEVEL> <target>: `
/// and `conn=`.
fn lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains(": conn=") && line.as_bytes().get(10) == Some(&b'T'))
        .collect()
}

/// The whole of it. `command` gives the program `name` told to reach a port
/// where nothing listens; `directory` is empty and the test's own.
pub fn check(name: &str, directory: &Path, command: impl Fn() -> Command) {
    // Off by default, whatever the file says.
    let file = directory.join("off.log");
    let said = run(command(), None, Some(&file));
    assert!(lines(&said).is_empty(), "{said}");
    assert!(!file.exists());

    // To the standard error, as the C library writes them.
    let said = run(command(), Some("Debug"), None);
    let found = lines(&said);
    let first = format!("INFO  {name}: conn=- call=- logs at debug, from KMIPKIT_LOG, to the ");
    assert!(
        found[0][25..].starts_with(&first) && found[0].ends_with("the standard error"),
        "{said}"
    );
    assert!(
        found
            .iter()
            .any(|line| line.contains(" DEBUG kmipkit::transport: conn=")),
        "{said}"
    );
    for line in &found {
        assert!(line.as_bytes()[23] == b'Z' && line.is_ascii(), "{line}");
    }

    // To a file of its owner only, appended to.
    let file = directory.join("kmipkit.log");
    for times in 1..=2 {
        let said = run(command(), Some("info"), Some(&file));
        assert!(lines(&said).is_empty(), "{said}");
        let written = std::fs::read_to_string(&file).unwrap();
        let starts = written.matches("to the file KMIPKIT_LOG_FILE names\n");
        assert_eq!(starts.count(), times, "{written}");
        assert!(!written.contains(" DEBUG "), "{written}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // A value that is not a level: one line, and no logs.
    let said = run(command(), Some("loud"), None);
    let complaint = "KMIPKit: KMIPKIT_LOG=\"loud\" is not a level (off, error, warn, info, debug, \
                     trace): the library's logs stay off";
    assert_eq!(said.matches("KMIPKIT_LOG").count(), 1, "{said}");
    assert!(said.lines().any(|line| line == complaint), "{said}");
    assert!(lines(&said).is_empty(), "{said}");
}
