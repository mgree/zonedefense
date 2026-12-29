//! Scans of real images, pinned by digest. These need the network and `crane`, and
//! `docker` or `podman`, so they are ignored by default; run them with `cargo test -p
//! tzscan --test live -- --ignored`. A missing tool fails the test rather than skipping
//! it.
//!
//! What a scan must find is read from the image by the test itself, from `crane
//! export`'s stream: the system's zoneinfo, its release, and the zone `/etc/localtime`
//! links to.

mod common;

use std::collections::BTreeMap;
use std::io::Read as _;
use std::process::{Command, Stdio};

use serde_json::Value;

/// An image, and the copies a scan of it must find: location and kind.
struct Image {
    reference: &'static str,
    expect: &'static [(&'static str, &'static str)],
}

const DEBIAN: Image = Image {
    reference: "docker.io/library/debian:trixie@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c",
    expect: &[],
};
const GOLANG: Image = Image {
    reference: "docker.io/library/golang:1.25@sha256:699337d620559a59b4a2bb298ad59611e535d2ee755a34cf2d2a98f37578dc80",
    expect: &[("/usr/local/go/lib/time/zoneinfo.zip", "zip")],
};
const TEMURIN: Image = Image {
    reference: "docker.io/library/eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b",
    expect: &[("/opt/java/openjdk/lib/tzdb.dat", "jdk")],
};
const AMAZONLINUX_2027: Image = Image {
    reference: "public.ecr.aws/amazonlinux/amazonlinux:2027@sha256:203c725c5d6cb7a883fbac7dab13ceaa5b738eb4e9bb884353b8abb064f7b52f",
    expect: &[],
};
const AMAZONLINUX_2027_MINIMAL: Image = Image {
    reference: "public.ecr.aws/amazonlinux/amazonlinux:2027-minimal@sha256:21c2cc24ccb6ffc74bf134bf53db08b23f16c38bc8d95b070e47e94a666b06cd",
    expect: &[],
};
const AMAZONLINUX_2023: Image = Image {
    reference: "public.ecr.aws/amazonlinux/amazonlinux:2023@sha256:9e9af0f7601231ecd771b27e649d6a6e857f3b527d269950c648cc5eaf4cfa1f",
    expect: &[],
};
const AMAZONLINUX_2: Image = Image {
    reference: "public.ecr.aws/amazonlinux/amazonlinux:2@sha256:1602a9cf792f1e4cab61c92f1a0355b51d1be648c662f109ddb925950e4cea7e",
    expect: &[],
};
const LAMBDA_PYTHON: Image = Image {
    reference: "public.ecr.aws/lambda/python:3.13@sha256:52dd585ea7dcaf2f13d7fc3c8413472c9afac1747dd56177e37bdaa94852c23a",
    expect: &[],
};
const LAMBDA_JAVA: Image = Image {
    reference: "public.ecr.aws/lambda/java:21@sha256:11fbda777b26755274f32528b4a76e7c964bca43c08a0131621e70ca058c8b7b",
    expect: &[],
};
const LAMBDA_PROVIDED: Image = Image {
    reference: "public.ecr.aws/lambda/provided:al2023@sha256:a1413faebf7e769ee4f70e8dbb1ba45a2902add1362b230086bb3b1a6d2821fb",
    expect: &[],
};

fn require(tool: &str) {
    let found = Command::new(tool).arg("--help").output().is_ok_and(|o| o.status.success());
    assert!(found, "{tool} is not on PATH; these tests need it");
}

/// Run tzscan and return its SARIF report; differences are fine, errors are not.
fn tzscan(args: &[&str]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_tzscan")).args(["--format", "sarif"]).args(args).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!([Some(0), Some(1)].contains(&out.status.code()), "tzscan {args:?} failed: {stderr}");
    let report = serde_json::from_slice(&out.stdout).unwrap();
    common::check_sarif(&report);
    report
}

/// Every copy found: location to kind, content and release label.
fn copies(report: &Value) -> BTreeMap<String, (Value, Value, Value)> {
    let copies = report["runs"][0]["artifacts"].as_array().unwrap();
    copies
        .iter()
        .map(|a| &a["properties"])
        .map(|c| {
            let location = c["location"].as_str().unwrap().to_string();
            (location, (c["kind"].clone(), c["fingerprint"].clone(), c["version"].clone()))
        })
        .collect()
}

fn check_expected(image: &Image, report: &Value) {
    let found = copies(report);
    for (location, kind) in image.expect {
        let copy =
            found.get(*location).unwrap_or_else(|| panic!("{}: no copy at {location}: {report:#}", image.reference));
        assert_eq!(copy.0, *kind, "{}: {location}", image.reference);
    }
}

/// The platform tzscan asks crane for: this machine's.
fn platform() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "linux/amd64",
        "aarch64" => "linux/arm64",
        other => panic!("no image platform known for {other}"),
    }
}

/// What the test reads of an image's filesystem itself.
#[derive(Debug, Default)]
struct Facts {
    /// TZif files in `/usr/share/zoneinfo`'s tree, but for its `posix` and `right` trees
    /// and its defaults: the system copy has at least these zones.
    system_zones: usize,
    /// The release the first line of `/usr/share/zoneinfo/tzdata.zi` names.
    release: Option<String>,
    /// The zone `/etc/localtime` links to: its target after the last `zoneinfo/`.
    localtime: Option<String>,
}

fn facts(image: &Image) -> Facts {
    let mut child = Command::new("crane")
        .args(["export", "--platform", platform(), image.reference, "-"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut archive = tar::Archive::new(child.stdout.take().unwrap());
    let mut facts = Facts::default();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().trim_start_matches("./").to_string();
        let ty = entry.header().entry_type();
        if path == "etc/localtime" && ty.is_symlink() {
            let target = entry.link_name().unwrap().unwrap().to_string_lossy().into_owned();
            let zone = target.rsplit_once("zoneinfo/").map(|(_, zone)| zone);
            let zone = zone.map(|z| z.strip_prefix("posix/").or_else(|| z.strip_prefix("right/")).unwrap_or(z));
            facts.localtime = zone.map(str::to_string);
            continue;
        }
        let Some(rel) = path.strip_prefix("usr/share/zoneinfo/") else { continue };
        if !ty.is_file() || rel.starts_with("posix/") || rel.starts_with("right/") {
            continue;
        }
        // Defaults and other files that aren't zones: no zone's name has a `.`.
        let name = rel.rsplit('/').next().unwrap_or(rel);
        let not_a_zone = ["localtime", "posixrules"].contains(&name) || name.contains('.');
        let mut head = Vec::new();
        (&mut entry).take(64).read_to_end(&mut head).unwrap();
        if head.starts_with(b"TZif") && !not_a_zone {
            facts.system_zones += 1;
        } else if rel == "tzdata.zi" {
            let mut text = String::from_utf8(head).unwrap();
            entry.read_to_string(&mut text).unwrap();
            let first = text.lines().next().unwrap_or_default();
            facts.release = first.strip_prefix("# version ").map(str::to_string);
        }
    }
    assert!(child.wait().unwrap().success(), "crane export {}", image.reference);
    facts
}

/// The scan agrees with what the image holds.
fn check_facts(image: &Image, facts: &Facts, report: &Value) {
    let reference = image.reference;
    let system = report["runs"][0]["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| &a["properties"])
        .find(|c| c["location"] == "/usr/share/zoneinfo");
    match (facts.system_zones, system) {
        (0, None) => {}
        (0, Some(system)) => panic!("{reference}: a system copy without TZif files: {system:#}"),
        (n, None) => panic!("{reference}: {n} TZif files in /usr/share/zoneinfo, but no copy: {report:#}"),
        (n, Some(system)) => {
            let zones = system["zones"].as_u64().unwrap();
            assert!(zones >= u64::try_from(n).unwrap(), "{reference}: {zones} zones, {n} TZif files");
            if let Some(release) = &facts.release {
                let from_zi = serde_json::json!({"label": release, "source": "tzdata.zi"});
                let releases = system["releases"].as_array().unwrap();
                assert!(releases.contains(&from_zi), "{reference}: {release} not among {releases:?}");
            }
        }
    }
    if let Some(zone) = &facts.localtime {
        let in_use = report["runs"][0]["properties"]["in_use"].as_array().unwrap();
        let found = in_use.iter().any(|u| {
            u["zone"] == zone.as_str()
                && u["sources"].as_array().unwrap().iter().any(|s| s.as_str().unwrap().starts_with("/etc/localtime"))
        });
        assert!(found, "{reference}: /etc/localtime links to {zone}, but in use: {in_use:#?}");
    }
}

fn registry(image: &Image) -> Value {
    require("crane");
    let report = tzscan(&["--registry", image.reference]);
    check_expected(image, &report);
    check_facts(image, &facts(image), &report);
    report
}

/// Scan through the Docker daemon or podman, pulling the image first, and check that it
/// finds what the registry scan finds.
fn local(tool: &str, flag: &str, image: &Image) {
    require(tool);
    require("crane");
    let pulled = Command::new(tool).args(["pull", "--quiet", image.reference]).status().unwrap();
    assert!(pulled.success(), "{tool} pull {}", image.reference);
    let report = tzscan(&[flag, image.reference]);
    check_expected(image, &report);
    assert_eq!(copies(&report), copies(&registry(image)), "{}: {tool} and registry disagree", image.reference);
}

fn docker(image: &Image) {
    local("docker", "--docker", image);
}

fn podman(image: &Image) {
    local("podman", "--podman", image);
}

macro_rules! live {
    ($($name:ident: $image:expr;)*) => {
        mod registry {
            use super::*;
            $(#[test] #[ignore = "needs the network and crane"] fn $name() { registry(&$image); })*
        }
        mod docker {
            use super::*;
            $(#[test] #[ignore = "needs the network, docker and crane"] fn $name() { docker(&$image); })*
        }
        mod podman {
            use super::*;
            $(#[test] #[ignore = "needs the network, podman and crane"] fn $name() { podman(&$image); })*
        }
    };
}

live! {
    debian: DEBIAN;
    golang: GOLANG;
    temurin: TEMURIN;
    amazonlinux_2027: AMAZONLINUX_2027;
    amazonlinux_2027_minimal: AMAZONLINUX_2027_MINIMAL;
    amazonlinux_2023: AMAZONLINUX_2023;
    amazonlinux_2: AMAZONLINUX_2;
    lambda_python: LAMBDA_PYTHON;
    lambda_java: LAMBDA_JAVA;
    lambda_provided: LAMBDA_PROVIDED;
}
