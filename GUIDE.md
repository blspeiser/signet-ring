# A tour of the code, for a Java developer

## Where things went

| Java | Rust |
|---|---|
| `pom.xml` | `Cargo.toml` |
| `CryptoCLI.main` | `src/main.rs` |
| `commands/*`, `validators/*`, `Arguments` | `src/cli.rs` |
| `executors/*` | `src/commands.rs` |
| `KeyService` | `src/crypto/keys.rs` |
| `HashService` and its five classes | `src/crypto/hash.rs` |
| `SymmetricCryptoService` and the others | `src/crypto/symmetric.rs`, `asymmetric.rs`, `hybrid.rs` |
| `src/test` | `tests/cli.rs`, and `mod tests` at the bottom of each file |

A good reading order is `hash.rs`, `error.rs`, `hybrid.rs`, `commands.rs`, `cli.rs`, and `symmetric.rs` last.

## Seven ideas to look for

**1. Errors are return values.** There are no exceptions. A function that can fail returns `Result<T>`, which holds either a value or an error. The `?` after a call means "if this failed, return the error to my caller". You can see every place that can fail, and the compiler warns if you ignore one. See `error.rs`.

**2. There is no null.** A value that may be missing has the type `Option<T>`, and you must handle the missing case before you can use it. The Java version has a crash that this rules out: `hash -t ""` leaves the input stream null. See `require` in `commands.rs`.

**3. Enums can carry data, and `match` must cover every case.** `Command` in `cli.rs` is one of six commands, each with its own options. Add a seventh and the code won't compile until `commands::run` handles it.

**4. Every value has one owner.** When the owner goes out of scope the value is freed, and files are closed. That is why there is no garbage collector, no `finally`, and no `close()` in this code. To let a function look at a value without taking it over, you lend it with `&`, or `&mut` if it may change it. Most of the compiler errors you meet at first will be about this.

**5. Traits are like interfaces, and generics have no run-time cost.** `hash_with<D: Digest>` works for any hash algorithm. The compiler makes a separate copy for each type, so nothing is looked up at run time. When you do want one variable to hold different types, as with a Java `InputStream`, you write `Box<dyn Read>`. Both are in this code: compare `hash.rs` with `hash` in `commands.rs`.

**6. Types can replace checks.** An IV has the type `[u8; 16]`, an array of exactly 16 bytes. Once `parse_iv` has made one, no other function has to check its length. The Java code checks it in several places.

**7. `#[derive(...)]` writes code at compile time.** In `cli.rs` it generates the argument parser from the structs. It fills the role annotations play in JCommander, but without reflection.

## The most interesting bug that didn't happen

Java's `OAEPWithSHA-256AndMGF1Padding` uses SHA-256 in one place and SHA-1 in another. The obvious Rust version uses SHA-256 for both. It would pass every test that encrypts and decrypts with Rust alone, and then fail on every RSA file made by the Java version. See `padding()` in `asymmetric.rs`, and the tests that read Java's files in `tests/cli.rs`.

## Something to try

1. Add SHA-384 to the `hash` command. `sha2::Sha384` already exists. Add the flag in `cli.rs` and the variant in `hash.rs`, and let the compiler lead you to the rest.
2. Break something on purpose: remove a `?`, or use a variable after passing it to a function without `&`. The compiler's explanations are one of the best ways to learn Rust.
3. Run `cargo clippy`, which suggests more idiomatic ways to write things.
