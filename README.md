# signet

A command-line tool for common cryptographic tasks: generating keys, hashing, encrypting and decrypting files, and producing random bytes and UUIDs. It is a Rust port of [crypto-cli](https://github.com/blspeiser/crypto-cli), and reads and writes the same files.

New to Rust? Start with [GUIDE.md](GUIDE.md), which tours the code for a Java developer.

## Build

You need Rust 1.89 or newer. The commands are the same on Windows and Linux.

```
cargo build --release
```

This creates `target/release/signet` (`target\release\signet.exe` on Windows), a single file that needs no runtime. To install it as a command you can use anywhere, run `cargo install --path .`

The package is called `signet-ring`, and the command it installs is `signet`.

## Use

```
signet --help
signet encrypt --help

signet uuid
signet bytes -n 16
signet hash -sha256 -i report.pdf

signet keys -sym -k secret.key
signet encrypt -sym -k secret.key -iv <32 hex characters> -i report.pdf -o report.bin
signet decrypt -sym -k secret.key -iv <the same IV>       -i report.bin -o report.pdf
```

| Mode | Encrypt with | Decrypt with | Suits |
|---|---|---|---|
| `-sym` | a secret key | the same key | files of any size |
| `-asym` | a public key | the private key | up to 190 bytes, such as another key |
| `-hyb` | a public key | the private key and the encrypted key file | files of any size |

Use a new IV for every file you encrypt with the same key. `signet bytes -n 16` makes one. The IV isn't secret, but you need it to decrypt.

## Good to know

These all come from the Java version, and the port keeps them so that files stay compatible:

- `-sha512` computes SHA3-512. That is not the same as SHA-512, so it won't match `sha512sum`.
- Encryption hides a file's content but doesn't reliably detect tampering. A changed file can decrypt to garbage without an error.
- `keys -sym -p` without `-s` uses a random salt and doesn't show it, so you can't recreate that key from the password. Pass `-s` if you want to.
- A blank password gives you a random key.

## Differences from the Java version

- Options can be written as `--symmetric` or `-sym`. The Java names all still work.
- `--help` also works after a command, and error messages are worded differently.
- Exit codes are the same: 1 for bad input, -1 (shown as 255 on Linux) for other failures.
- Keys are checked before the output file is created, so a mistyped key path no longer empties an existing file.
- Using the same file for input and output is refused. The Java version would empty the file first.
- Decrypting an empty file is an error. The Java version produces another empty file.
- `hash -t ""` hashes the empty text. The Java version crashes.
- The hidden `-x` option, used by the Java tests, is gone, and so is JCommander's expansion of `@file` arguments.

## Test

```
cargo test
```

The files in `tests/fixtures` were made by the Java version, so the tests check compatibility without needing Java.

## License

Licensed under the [Apache License 2.0](LICENSE). You may use, change and redistribute this software for free, including commercially. It comes with no warranty, and the author accepts no liability for it.

If you redistribute it, changed or not, on its own or as part of something else, you must include the license, keep the copyright notices and the attribution in [NOTICE](NOTICE), and mark any files you changed.
