//! `xtask check-patch-advisories`: `cargo deny check advisories` over the crate graph with each
//! `[patch.crates-io]` Git crate shown as the crates.io release it replaces. cargo-deny matches
//! advisories only against registry packages, so it never checks a patched crate otherwise.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;
use toml_edit::{Document, Item};

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

pub fn check() -> Result<(), String> {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version=1", "--locked"])
        .output()
        .map_err(|err| format!("cargo metadata: {err}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    let mut metadata: Value =
        serde_json::from_slice(&output.stdout).map_err(|err| format!("cargo metadata: {err}"))?;
    let root = metadata["workspace_root"]
        .as_str()
        .map(PathBuf::from)
        .ok_or("cargo metadata has no workspace_root")?;
    let manifest = std::fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|err| format!("{}: {err}", root.join("Cargo.toml").display()))?;
    let patches = git_patches(&manifest)?;
    let patched = as_registry_releases(&mut metadata, &patches)?;
    println!(
        "check-patch-advisories: checking as crates.io releases: {}",
        patched.join(", ")
    );
    let mut shadow = tempfile::Builder::new()
        .prefix("concord-patch-advisories-")
        .suffix(".json")
        .tempfile()
        .map_err(|err| format!("check-patch-advisories: {err}"))?;
    shadow
        .write_all(metadata.to_string().as_bytes())
        .map_err(|err| format!("{}: {err}", shadow.path().display()))?;
    let status = Command::new("cargo-deny")
        .arg("--metadata-path")
        .arg(shadow.path())
        .args(["check", "advisories"])
        .status()
        .map_err(|err| format!("cargo-deny: {err}"))?;
    drop(shadow);
    if status.success() {
        Ok(())
    } else {
        Err("check-patch-advisories: cargo deny check advisories failed".to_string())
    }
}

fn git_patches(manifest: &str) -> Result<Vec<(String, String)>, String> {
    let document = Document::parse(manifest).map_err(|err| format!("Cargo.toml: {err}"))?;
    let table = document
        .as_item()
        .get("patch")
        .and_then(|patch| patch.get("crates-io"))
        .and_then(Item::as_table_like)
        .ok_or("Cargo.toml has no [patch.crates-io] table")?;
    table
        .iter()
        .map(|(name, entry)| {
            let invalid = || {
                format!("Cargo.toml [patch.crates-io] `{name}` needs a Git URL and full revision")
            };
            let entry = entry
                .as_table_like()
                .filter(|e| e.len() == 2)
                .ok_or_else(invalid)?;
            let git = entry
                .get("git")
                .and_then(Item::as_str)
                .ok_or_else(invalid)?;
            let rev = entry
                .get("rev")
                .and_then(Item::as_str)
                .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(invalid)?;
            Ok((name.to_owned(), format!("git+{git}?rev={rev}#{rev}")))
        })
        .collect()
}

fn as_registry_releases(
    metadata: &mut Value,
    patches: &[(String, String)],
) -> Result<Vec<String>, String> {
    let members: Vec<Value> = metadata["workspace_members"]
        .as_array()
        .ok_or("cargo metadata has no workspace_members")?
        .clone();
    let mut renamed = BTreeMap::new();
    for (name, source) in patches {
        let package = metadata["packages"]
            .as_array_mut()
            .ok_or("cargo metadata has no packages")?
            .iter_mut()
            .find(|package| {
                package["name"] == name.as_str()
                    && package["source"].as_str() == Some(source.as_str())
            })
            .ok_or_else(|| {
                format!("[patch.crates-io] `{name}` at `{source}` is not in the crate graph")
            })?;
        if members.contains(&package["id"]) {
            return Err(format!(
                "[patch.crates-io] `{name}` is also a workspace member; its id cannot be rewritten"
            ));
        }
        let id = package["id"]
            .as_str()
            .ok_or("a package has no id")?
            .to_string();
        let release = format!(
            "{name}@{}",
            package["version"]
                .as_str()
                .ok_or("a package has no version")?
        );
        let registry_id = format!("{CRATES_IO}#{release}");
        package["id"] = Value::from(registry_id.clone());
        package["source"] = Value::from(CRATES_IO);
        renamed.insert(id, (registry_id, release));
    }
    let rename = |id: &mut Value| {
        if let Some((registry_id, _)) = id.as_str().and_then(|old| renamed.get(old)) {
            *id = Value::from(registry_id.clone());
        }
    };
    for node in metadata["resolve"]["nodes"]
        .as_array_mut()
        .ok_or("cargo metadata has no resolve graph")?
    {
        rename(&mut node["id"]);
        for id in node["dependencies"].as_array_mut().into_iter().flatten() {
            rename(id);
        }
        for dep in node["deps"].as_array_mut().into_iter().flatten() {
            rename(&mut dep["pkg"]);
        }
    }
    Ok(renamed.into_values().map(|(_, release)| release).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SOURCE: &str = "git+https://example.invalid/patch?rev=abc#abc";

    fn patches() -> Vec<(String, String)> {
        vec![("curve25519-dalek".to_string(), SOURCE.to_string())]
    }

    fn metadata() -> Value {
        let member = "path+file:///w#probe@0.1.0";
        let patched = "git+https://example.invalid/patch?rev=abc#curve25519-dalek@4.1.3";
        let registry = format!("{CRATES_IO}#subtle@2.6.1");
        json!({
            "workspace_members": [member],
            "packages": [
                {"id": member, "name": "probe", "version": "0.1.0", "source": null,
                 "manifest_path": "/w/Cargo.toml"},
                {"id": patched, "name": "curve25519-dalek", "version": "4.1.3", "source": SOURCE,
                 "manifest_path": "/cache/dalek/Cargo.toml"},
                {"id": registry, "name": "subtle", "version": "2.6.1", "source": CRATES_IO,
                 "manifest_path": "/registry/subtle-2.6.1/Cargo.toml"},
            ],
            "resolve": {"root": member, "nodes": [
                {"id": member, "dependencies": [patched], "deps": [{"name": "curve25519_dalek", "pkg": patched}]},
                {"id": patched, "dependencies": [registry], "deps": [{"name": "subtle", "pkg": registry}]},
                {"id": registry, "dependencies": [], "deps": []},
            ]},
        })
    }

    #[test]
    fn a_patched_crate_is_shown_as_its_crates_io_release_everywhere_it_is_named() {
        let mut metadata = metadata();
        let patched = as_registry_releases(&mut metadata, &patches()).unwrap();
        assert_eq!(patched, ["curve25519-dalek@4.1.3"]);
        let dalek = format!("{CRATES_IO}#curve25519-dalek@4.1.3");
        let package = &metadata["packages"][1];
        assert_eq!(package["id"], dalek.as_str());
        assert_eq!(package["source"], CRATES_IO);
        let nodes = &metadata["resolve"]["nodes"];
        assert_eq!(nodes[0]["dependencies"][0], dalek.as_str());
        assert_eq!(nodes[0]["deps"][0]["pkg"], dalek.as_str());
        assert_eq!(nodes[1]["id"], dalek.as_str());
        assert!(
            !metadata["resolve"]
                .to_string()
                .contains("example.invalid/patch")
        );
    }

    #[test]
    fn members_and_registry_crates_are_left_as_they_are() {
        let mut metadata = metadata();
        as_registry_releases(&mut metadata, &patches()).unwrap();
        assert_eq!(metadata["packages"][0]["source"], Value::Null);
        assert_eq!(metadata["packages"][0]["id"], "path+file:///w#probe@0.1.0");
        assert_eq!(
            metadata["resolve"]["nodes"][0]["id"],
            "path+file:///w#probe@0.1.0"
        );
        assert_eq!(
            metadata["packages"][2]["id"],
            format!("{CRATES_IO}#subtle@2.6.1").as_str()
        );
    }

    #[test]
    fn a_declared_patch_missing_from_the_graph_is_an_error() {
        for patches in [
            vec![(
                "curve25519-dalek".to_string(),
                "git+https://example.invalid/elsewhere".to_string(),
            )],
            vec![("x25519-dalek".to_string(), SOURCE.to_string())],
        ] {
            let mut metadata = metadata();
            let err = as_registry_releases(&mut metadata, &patches).unwrap_err();
            assert!(err.contains("is not in the crate graph"), "{err}");
        }
    }

    #[test]
    fn a_patched_member_is_an_error() {
        let mut metadata = metadata();
        let patched = metadata["packages"][1]["id"].clone();
        metadata["workspace_members"]
            .as_array_mut()
            .unwrap()
            .push(patched);
        let err = as_registry_releases(&mut metadata, &patches()).unwrap_err();
        assert!(err.contains("also a workspace member"), "{err}");
    }

    #[test]
    fn the_shadow_graph_accepts_only_pinned_git_patches() {
        let rev = "a".repeat(40);
        let manifest = format!(
            "[patch.crates-io]\nh2 = {{git = 'https://example.invalid/p', rev = '{rev}'}}\n[patch.crates-io.h3]\ngit = 'https://example.invalid/p'\nrev = '{rev}'\n"
        );
        let patches = git_patches(&manifest).unwrap();
        assert_eq!(patches.len(), 2);
        for refused in [
            "[workspace]\n",
            "[patch.crates-io]\nh2 = { path = 'h2' }",
            "[patch.crates-io]\nh2 = {git = 'url', rev = 'abc'}",
            "[patch.crates-io]\nh2 = {git = 'url', branch = 'main'}",
        ] {
            assert!(git_patches(refused).is_err(), "{refused}");
        }
    }
}
