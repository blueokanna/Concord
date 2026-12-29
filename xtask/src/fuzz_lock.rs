//! `fuzz/` is a workspace with a lockfile of its own, which no build of this one reads: a dependency added to a crate
//! the targets link leaves it stale, and only `--locked` says so.

use std::path::Path;
use std::process::Command;

use toml_edit::DocumentMut;

use crate::sources;

/// Each patch as `<source> <crate> <git URL and revision>`.
fn patches(manifest: &DocumentMut) -> Vec<String> {
    let mut found = Vec::new();
    for (source, crates) in manifest["patch"].as_table_like().unwrap().iter() {
        for (name, patch) in crates.as_table_like().unwrap().iter() {
            let url = patch["git"].as_str().unwrap();
            let rev = patch["rev"].as_str().unwrap();
            found.push(format!("{source} {name} {url} {rev}"));
        }
    }
    found.sort();
    found
}

fn linked(workspace: &DocumentMut, lock: &DocumentMut) -> Vec<String> {
    let packages = lock["package"].as_array_of_tables().unwrap();
    let mut patches = patches(workspace);
    patches.retain(|patch| {
        let name = patch.split(' ').nth(1);
        packages
            .iter()
            .any(|package| package["name"].as_str() == name)
    });
    patches
}

#[test]
fn the_fuzz_targets_link_the_workspace_s_patches() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let lock = std::fs::read_to_string(root.join("fuzz/Cargo.lock")).unwrap();
    assert_eq!(
        patches(&sources::manifest(&root.join("fuzz")).unwrap()),
        linked(&sources::manifest(&root).unwrap(), &lock.parse().unwrap()),
        "fuzz/Cargo.toml patches what the core does, of the crates fuzz/Cargo.lock resolves"
    );
}

#[test]
fn the_fuzz_lockfile_is_current() {
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--locked",
            "--depth=0",
            "--manifest-path=fuzz/Cargo.toml",
        ])
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
