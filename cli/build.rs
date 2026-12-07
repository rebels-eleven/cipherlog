//! `CIPHERLOG_EMBED_KEY=/absolute/path/to/key-file` builds the private key into the binary, so that `open` needs no
//! `--key`. Without the variable the build holds no key.

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo::rerun-if-env-changed=CIPHERLOG_EMBED_KEY");
    println!("cargo::rustc-check-cfg=cfg(embedded_key)");
    let Some(file) = env::var_os("CIPHERLOG_EMBED_KEY").filter(|v| !v.is_empty()) else { return };
    let file = PathBuf::from(file);
    // Messages never show the value: it may be a key pasted where its path belongs.
    assert!(file.is_absolute(), "CIPHERLOG_EMBED_KEY takes the absolute path of a key file");
    assert!(file.is_file(), "CIPHERLOG_EMBED_KEY: no key file at that path");
    let file = file.to_str().expect("CIPHERLOG_EMBED_KEY: the path is not UTF-8");
    println!("cargo::rerun-if-changed={file}");
    println!("cargo::rustc-env=CIPHERLOG_EMBEDDED_KEY_FILE={file}");
    println!("cargo::rustc-cfg=embedded_key");
}
