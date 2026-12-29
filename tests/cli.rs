//! Runs the real executable, as a user would.
//!
//! Files in `tests/` are compiled as separate programs, so they only see the finished
//! tool from the outside. The fixtures were made by the Java version.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

/// Cargo sets this variable to the path of the built executable.
const EXE: &str = env!("CARGO_BIN_EXE_signet");
const IV: &str = "73167796f05554da6b9d1a39ada99b1f";

fn run(args: &[&str]) -> Output {
    Command::new(EXE).args(args).output().unwrap()
}

/// Runs a command that should succeed, and returns what it printed.
fn run_ok(args: &[&str]) -> String {
    let output = run(args);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{args:?} failed: {errors}");
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_string()
}

fn run_with_stdin(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(EXE)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // `take` moves the pipe out, and it closes at the end of this statement.
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    path.to_str().unwrap().to_string()
}

/// A folder for one test's output. Tests run at the same time, so each needs its own.
struct TempDir(PathBuf);

impl TempDir {
    fn new(test_name: &str) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test_name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_string()
    }
}

fn assert_same_content(actual: &str, expected: &str) {
    assert!(
        fs::read(actual).unwrap() == fs::read(expected).unwrap(),
        "{actual} differs from {expected}"
    );
}

// ---- Reading what the Java version wrote ----

#[test]
fn decrypts_java_symmetric_file() {
    let dir = TempDir::new("java_symmetric");
    let (key, input, output) = (
        fixture("secret.key"),
        fixture("symmetric.bin"),
        dir.path("out"),
    );
    run_ok(&[
        "decrypt", "-sym", "-k", &key, "-iv", IV, "-i", &input, "-o", &output,
    ]);
    assert_same_content(&output, &fixture("plain.txt"));
}

#[test]
fn decrypts_java_asymmetric_file() {
    let dir = TempDir::new("java_asymmetric");
    let (key, input, output) = (
        fixture("private.key"),
        fixture("asymmetric.bin"),
        dir.path("out"),
    );
    run_ok(&[
        "decrypt", "-asym", "-priv", &key, "-i", &input, "-o", &output,
    ]);
    assert_same_content(&output, &fixture("short.txt"));
}

#[test]
fn decrypts_java_hybrid_file() {
    let dir = TempDir::new("java_hybrid");
    let (key, private) = (fixture("hybrid.key"), fixture("private.key"));
    let (input, output) = (fixture("hybrid.bin"), dir.path("out"));
    run_ok(&[
        "decrypt", "-hyb", "-k", &key, "-priv", &private, "-iv", IV, "-i", &input, "-o", &output,
    ]);
    assert_same_content(&output, &fixture("plain.txt"));
}

#[test]
fn encrypts_to_the_same_bytes_as_java() {
    let dir = TempDir::new("same_bytes");
    let (key, input, output) = (fixture("secret.key"), fixture("plain.txt"), dir.path("out"));
    run_ok(&[
        "encrypt", "-sym", "-k", &key, "-iv", IV, "-i", &input, "-o", &output,
    ]);
    assert_same_content(&output, &fixture("symmetric.bin"));
}

#[test]
fn derives_the_same_key_from_a_password_as_java() {
    let dir = TempDir::new("password");
    let key = dir.path("key");
    let args = ["keys", "-sym", "-p", "-s", "made-up-salt", "-k", &key];
    // Windows programs end lines with \r\n, and that must not become part of the password.
    for line in ["made-up password\n", "made-up password\r\n"] {
        assert!(run_with_stdin(&args, line.as_bytes()).status.success());
        assert_same_content(&key, &fixture("password.key"));
    }
}

// ---- The scenarios in the Java CliTest ----

#[test]
fn hybrid_with_several_files() {
    let dir = TempDir::new("multifile");
    let (public, private) = (dir.path("public.key"), dir.path("private.key"));
    let (secret, encrypted_key) = (dir.path("secret.key"), dir.path("encrypted.key"));
    run_ok(&["keys", "-asym", "-pub", &public, "-priv", &private]);
    run_ok(&["keys", "-sym", "-k", &secret]);
    run_ok(&[
        "encrypt",
        "-asym",
        "-pub",
        &public,
        "-i",
        &secret,
        "-o",
        &encrypted_key,
    ]);

    for name in ["plain.txt", "short.txt"] {
        let (input, encrypted, decrypted) = (fixture(name), dir.path("encrypted"), dir.path(name));
        run_ok(&[
            "encrypt", "-sym", "-k", &secret, "-iv", IV, "-i", &input, "-o", &encrypted,
        ]);
        run_ok(&[
            "decrypt",
            "-hyb",
            "-k",
            &encrypted_key,
            "-priv",
            &private,
            "-iv",
            IV,
            "-i",
            &encrypted,
            "-o",
            &decrypted,
        ]);
        assert_same_content(&decrypted, &input);
    }
}

#[test]
fn hybrid_round_trip() {
    let dir = TempDir::new("hybrid");
    let (public, private) = (fixture("public.key"), fixture("private.key"));
    let (key, input) = (dir.path("key"), fixture("plain.txt"));
    let (encrypted, decrypted) = (dir.path("encrypted"), dir.path("decrypted"));
    run_ok(&[
        "encrypt", "-hyb", "-k", &key, "-pub", &public, "-iv", IV, "-i", &input, "-o", &encrypted,
    ]);
    run_ok(&[
        "decrypt", "-hyb", "-k", &key, "-priv", &private, "-iv", IV, "-i", &encrypted, "-o",
        &decrypted,
    ]);
    assert_same_content(&decrypted, &input);
}

#[test]
fn encrypts_binary_data_from_stdin() {
    let dir = TempDir::new("stdin");
    let (key, encrypted, decrypted) = (
        fixture("secret.key"),
        dir.path("encrypted"),
        dir.path("decrypted"),
    );
    // Includes \r, \n and Ctrl+Z, which Windows can treat specially.
    let data: Vec<u8> = (0..=255).cycle().take(10_000).collect();
    let args = [
        "encrypt", "-sym", "-k", &key, "-iv", IV, "-in", "-o", &encrypted,
    ];
    assert!(run_with_stdin(&args, &data).status.success());
    run_ok(&[
        "decrypt", "-sym", "-k", &key, "-iv", IV, "-i", &encrypted, "-o", &decrypted,
    ]);
    assert!(fs::read(&decrypted).unwrap() == data);
}

#[test]
fn hashes_files_text_and_stdin() {
    let dir = TempDir::new("hash");
    let expected = "ed076287532e86365e841e92bfc50d8c"; // MD5 of "Hello World!"
    assert_eq!(run_ok(&["hash", "-md5", "-t", "Hello World!"]), expected);

    let output = run_with_stdin(&["hash", "--md5", "--stdin"], b"Hello World!");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim_end(),
        expected
    );

    let (input, digest) = (dir.path("input"), dir.path("digest"));
    fs::write(&input, "Hello World!").unwrap();
    assert_eq!(run_ok(&["hash", "-md5", "-i", &input, "-o", &digest]), "");
    assert_eq!(fs::read(&digest).unwrap().len(), 16);
}

#[test]
fn bytes_and_uuid() {
    assert_eq!(run_ok(&["bytes"]).len(), 32);
    assert_eq!(run_ok(&["bytes", "-n", "64"]).len(), 128);
    assert_eq!(
        run_ok(&["bytes", "--text", "Hello World!"]),
        "0000000048656c6c6f20576f726c6421"
    );
    assert_eq!(run_ok(&["uuid"]).len(), 36);
    assert_eq!(run_ok(&["-q", "uuid"]), "");
}

// ---- Errors ----

#[test]
fn bad_arguments_exit_with_1() {
    let commands: &[&[&str]] = &[
        &[],
        &["nosuch"],
        &["hash", "-md5"],
        &["hash", "-md5", "-sha1", "-t", "a"],
        &["bytes", "-n", "0"],
        &["bytes", "-n", "-5"],
        &["keys"],
        &["keys", "-sym"],
        &[
            "encrypt", "-sym", "-k", "key", "-iv", "abcd", "-i", "a", "-o", "b",
        ],
    ];
    for args in commands {
        assert_eq!(run(args).status.code(), Some(1), "{args:?}");
    }
}

#[test]
fn help_is_not_an_error() {
    // On Windows the help shows the command as `signet.exe`.
    let help = run_ok(&["-?"]).replace(".exe", "");
    assert!(help.contains("Usage: signet "), "{help}");
    assert!(run_ok(&["--help"]).contains("Usage:"));
}

#[test]
fn a_missing_key_leaves_the_output_file_alone() {
    let dir = TempDir::new("missing_key");
    let (key, input, output) = (
        dir.path("no-such-key"),
        fixture("plain.txt"),
        dir.path("out"),
    );
    fs::write(&output, "precious").unwrap();
    let result = run(&[
        "encrypt", "-sym", "-k", &key, "-iv", IV, "-i", &input, "-o", &output,
    ]);
    assert!(!result.status.success());
    assert_eq!(fs::read(&output).unwrap(), b"precious");
}

#[test]
fn refuses_to_overwrite_its_own_input() {
    let dir = TempDir::new("same_file");
    let (key, file) = (fixture("secret.key"), dir.path("file"));
    fs::write(&file, "precious").unwrap();
    let result = run(&[
        "encrypt", "-sym", "-k", &key, "-iv", IV, "-i", &file, "-o", &file,
    ]);
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(fs::read(&file).unwrap(), b"precious");
}

#[test]
fn about_credits_the_author() {
    let about = run_ok(&["--about"]);
    assert!(about.contains("B.L. Speiser"));
    assert!(about.contains(env!("CARGO_PKG_VERSION")));
}