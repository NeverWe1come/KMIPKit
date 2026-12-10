//! `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` in this program.

#[path = "common/logs.rs"]
mod common;

use std::process::Command;

#[test]
fn the_environment_turns_the_librarys_logs_on() {
    let directory = std::env::temp_dir().join(format!("kmipkit-probe-logs-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    common::check("kmipkit-probe", &directory, || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kmipkit-probe"));
        command.args([
            "--host",
            "127.0.0.1",
            "--tls-port",
            "1",
            "--transports",
            "ttlv-tls",
        ]);
        command.arg("--out").arg(&directory);
        command
    });
    std::fs::remove_dir_all(&directory).unwrap();
}
