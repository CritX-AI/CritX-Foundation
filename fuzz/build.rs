use std::{
    io::{self, Write},
    path::Path,
    process::{Command, ExitCode},
};

fn link() -> Result<(), &'static str> {
    // Use Clang's installed libFuzzer rather than building a second copy.
    let output = Command::new("clang++")
        .arg("-print-file-name=libclang_rt.fuzzer-x86_64.a")
        .output()
        .map_err(|_launch| "cannot run clang++; check the Linux x86_64 Clang installation")?;
    let archive = std::str::from_utf8(&output.stdout)
        .map_err(
            |_encoding| "clang++ returned a non-UTF-8 library path; check the Clang installation",
        )?
        .trim();
    if !output.status.success() || archive.contains(['\n', '\r']) || !Path::new(archive).is_file() {
        return Err("cannot locate libFuzzer; install the Linux x86_64 Clang runtime");
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "cargo::rustc-link-arg-bins={archive}\ncargo::rustc-link-arg-bins=-lstdc++"
    )
    .and_then(|()| out.flush())
    .map_err(|_write| "cannot write linker directives; check the Cargo output channel")
}

fn main() -> ExitCode {
    match link() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            let _ = writeln!(io::stderr().lock(), "fuzz build: error: {message}");
            ExitCode::FAILURE
        }
    }
}
