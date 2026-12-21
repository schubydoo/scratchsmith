//! An OCI platform written `os/arch[/variant]`, such as `linux/arm64` or `linux/arm/v7`. Every
//! command that takes one parses it here, so they all read it the same way.

use std::fmt;
use std::str::FromStr;

use crate::display::escape_for_display;

/// An image platform: the `os`, `architecture` and optional `variant` of an OCI platform object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    /// The operating system, such as `linux`.
    pub os: String,
    /// The CPU architecture in OCI's (Go's) names, such as `amd64` or `arm64`.
    pub architecture: String,
    /// The CPU variant, such as `v8` or `v7`, when one was given.
    pub variant: Option<String>,
}

impl Platform {
    /// Whether an image of `os`, `architecture` and `variant` is this platform. A platform
    /// with no variant matches every variant of its arch, as `docker pull --platform` does,
    /// but an alias that implies one (`armhf`, `armel`) matches only that variant. Both sides
    /// are read through `normalized`, so `x86_64` and `amd64` are one arch, and an arm64
    /// image that names no variant counts as `arm64/v8`.
    #[must_use]
    pub fn matches(&self, os: &str, architecture: &str, variant: Option<&str>) -> bool {
        self.wanted()
            .matches(&normalized(os, architecture, variant))
    }

    /// This platform read through `normalized` once, to compare with many images.
    pub(crate) fn wanted(&self) -> Wanted {
        Wanted {
            platform: normalized(&self.os, &self.architecture, self.variant.as_deref()),
            // `linux/arm64` matches every arm64 variant, so an implied default must not narrow it.
            any_variant: self.variant.is_none()
                && !matches!(fold(&self.architecture).as_str(), "armhf" | "armel"),
        }
    }
}

/// A `Platform` as `normalized` reads it, from `Platform::wanted`.
pub(crate) struct Wanted {
    platform: Normalized,
    any_variant: bool,
}

impl Wanted {
    /// Whether the flag names a variant to match, itself or through `armhf`/`armel`.
    pub(crate) fn names_variant(&self) -> bool {
        !self.any_variant
    }

    /// The flag as Docker reads it, when that differs from `flag` as written in a way that
    /// decides a match.
    pub(crate) fn read_as(&self, flag: &Platform) -> Option<&Normalized> {
        let ours = &self.platform;
        let changed = ours.os != flag.os
            || ours.architecture != flag.architecture
            || (self.names_variant() && ours.variant != flag.variant);
        changed.then_some(ours)
    }

    /// Whether an image that `normalized` read is this platform.
    pub(crate) fn matches(&self, image: &Normalized) -> bool {
        let ours = &self.platform;
        (&ours.os, &ours.architecture) == (&image.os, &image.architecture)
            && (self.any_variant || ours.variant == image.variant)
    }
}

/// An image's `os`, `architecture` and `variant` as `normalized` reads them.
#[derive(Debug, PartialEq)]
pub(crate) struct Normalized {
    pub(crate) os: String,
    pub(crate) architecture: String,
    pub(crate) variant: Option<String>,
}

impl fmt::Display for Normalized {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.os, self.architecture)?;
        if let Some(variant) = &self.variant {
            write!(f, "/{variant}")?;
        }
        Ok(())
    }
}

// Go's `strings.ToLower` maps one character to one, so U+0130 is `i`; Rust's first char of
// each mapping gives the same.
fn fold(s: &str) -> String {
    s.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

/// The platform as containerd's `platforms.Normalize` reads it, which is how Docker compares
/// them: the OS in lower case (`macos` is darwin, an empty one the host's, linux), the arch's
/// other names (`x86_64`, `aarch64` and more) mapped to Go's, and the variant in lower case
/// with its defaults filled in. An amd64 image with no variant is `v1` here and an arm64 one
/// `v8`, where containerd clears those instead: the two give the same classes.
pub(crate) fn normalized(os: &str, architecture: &str, variant: Option<&str>) -> Normalized {
    let os = match fold(os).as_str() {
        "" => "linux".to_owned(),
        "macos" => "darwin".to_owned(),
        os => os.to_owned(),
    };
    let variant = variant.map(fold).filter(|v| !v.is_empty());
    let (architecture, variant) = match (fold(architecture).as_str(), variant.as_deref()) {
        ("i386", _) => ("386".to_owned(), None),
        ("x86_64" | "x86-64" | "amd64", None | Some("v1")) => {
            ("amd64".to_owned(), Some("v1".to_owned()))
        }
        ("x86_64" | "x86-64", _) => ("amd64".to_owned(), variant),
        ("aarch64" | "arm64", None | Some("8" | "v8" | "v8.0")) => {
            ("arm64".to_owned(), Some("v8".to_owned()))
        }
        ("aarch64" | "arm64", Some("9" | "9.0" | "v9.0")) => {
            ("arm64".to_owned(), Some("v9".to_owned()))
        }
        ("aarch64", _) => ("arm64".to_owned(), variant),
        // The alias names the variant, over any the image gives.
        ("armhf", _) | ("arm", None | Some("7")) => ("arm".to_owned(), Some("v7".to_owned())),
        ("armel", _) => ("arm".to_owned(), Some("v6".to_owned())),
        ("arm", Some(v @ ("5" | "6" | "8"))) => ("arm".to_owned(), Some(format!("v{v}"))),
        (arch, _) => (arch.to_owned(), variant),
    };
    Normalized {
        os,
        architecture,
        variant,
    }
}

impl FromStr for Platform {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // OCI writes these values in lower case from a small alphabet. Anything else is a typo,
        // and a value that names no image would only fail later with a vaguer message.
        let part = |p: &str| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        };
        let parts: Vec<&str> = s.split('/').collect();
        match parts[..] {
            [os, arch] | [os, arch, _] if parts.iter().all(|p| part(p)) => Ok(Platform {
                os: os.to_owned(),
                architecture: arch.to_owned(),
                variant: parts.get(2).map(|v| (*v).to_owned()),
            }),
            _ => Err(format!(
                "`{}` is not a platform: write it as os/arch or os/arch/variant in lower case, \
                 such as linux/arm64 or linux/arm/v7",
                escape_for_display(s)
            )),
        }
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.os, self.architecture)?;
        if let Some(variant) = &self.variant {
            write!(f, "/{variant}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_platform_parses_with_or_without_a_variant_and_prints_back() {
        for text in [
            "linux/amd64",
            "linux/arm64/v8",
            "linux/arm/v7",
            "linux/ppc64le",
        ] {
            let p: Platform = text.parse().unwrap();
            assert_eq!(p.to_string(), text);
        }
        let p: Platform = "linux/arm/v7".parse().unwrap();
        assert_eq!(
            (p.os.as_str(), p.architecture.as_str(), p.variant.as_deref()),
            ("linux", "arm", Some("v7"))
        );
    }

    #[test]
    fn a_malformed_platform_is_refused() {
        for bad in [
            "",
            "linux",
            "linux/",
            "/amd64",
            "linux/arm/v7/x",
            "Linux/amd64",
            "linux/amd 64",
            "linux//v8",
        ] {
            let err = bad.parse::<Platform>().unwrap_err();
            assert!(err.contains("is not a platform"), "{bad}: {err}");
        }
    }

    #[test]
    fn a_platform_without_a_variant_matches_every_variant() {
        let arm64: Platform = "linux/arm64".parse().unwrap();
        assert!(arm64.matches("linux", "arm64", None));
        assert!(arm64.matches("linux", "arm64", Some("v8")));
        assert!(!arm64.matches("linux", "amd64", None));
        assert!(!arm64.matches("windows", "arm64", None));
        let v7: Platform = "linux/arm/v7".parse().unwrap();
        assert!(v7.matches("linux", "arm", Some("v7")));
        assert!(!v7.matches("linux", "arm", Some("v6")));
        // Plain `arm` is arm/v7 (TASK-557).
        assert!(v7.matches("linux", "arm", None));
    }

    // TASK-469: an alias matches its Go name from either side, as Docker reads them.
    #[test]
    fn an_alias_matches_its_go_name_both_ways() {
        for (alias, go) in [
            ("linux/x86_64", "linux/amd64"),
            ("linux/x86-64", "linux/amd64"),
            ("linux/aarch64", "linux/arm64"),
            ("linux/i386", "linux/386"),
            ("linux/armhf", "linux/arm/v7"),
            ("linux/armel", "linux/arm/v6"),
            ("macos/arm64", "darwin/arm64"),
        ] {
            let (a, g): (Platform, Platform) = (alias.parse().unwrap(), go.parse().unwrap());
            assert!(
                a.matches(&g.os, &g.architecture, g.variant.as_deref()),
                "{alias} vs {go}"
            );
            assert!(g.matches(&a.os, &a.architecture, None), "{go} vs {alias}");
        }
        let amd64: Platform = "linux/amd64".parse().unwrap();
        assert!(amd64.matches("Linux", "X86_64", None));
        assert!(!amd64.matches("linux", "aarch64", None));
        let aarch64_v8: Platform = "linux/aarch64/v8".parse().unwrap();
        assert!(aarch64_v8.matches("linux", "arm64", None));
        assert!(aarch64_v8.matches("linux", "AArch64", None));
    }

    // TASK-469: like containerd, `armhf` is `arm/v7` and `armel` is `arm/v6`, on either side.
    #[test]
    fn armhf_and_armel_read_as_arm_v7_and_v6() {
        let armhf: Platform = "linux/armhf".parse().unwrap();
        assert!(armhf.matches("linux", "armhf", None));
        assert!(armhf.matches("linux", "arm", Some("v7")));
        assert!(!armhf.matches("linux", "armel", None));
        assert!(!armhf.matches("linux", "arm", Some("v6")));
        let armel: Platform = "linux/armel".parse().unwrap();
        assert!(armel.matches("linux", "ARMEL", None));
        assert!(armel.matches("linux", "arm", Some("v6")));
        assert!(!armel.matches("linux", "armhf", None));
        let v7: Platform = "linux/arm/v7".parse().unwrap();
        assert!(v7.matches("linux", "armhf", None));
        assert!(!v7.matches("linux", "armel", None));
        let v6: Platform = "linux/arm/v6".parse().unwrap();
        assert!(v6.matches("linux", "armel", None));
        assert!(!v6.matches("linux", "armhf", None));
        let arm: Platform = "linux/arm".parse().unwrap();
        assert!(arm.matches("linux", "armhf", None) && arm.matches("linux", "armel", None));
    }

    // scratchsmith's own arm64 images name no variant; Docker's `linux/arm64/v8` still finds them.
    #[test]
    fn arm64_v8_matches_an_arm64_image_with_no_variant() {
        let v8: Platform = "linux/arm64/v8".parse().unwrap();
        assert!(v8.matches("linux", "arm64", None));
        assert!(v8.matches("linux", "arm64", Some("v8")));
        assert!(!v8.matches("linux", "arm64", Some("v9")));
        let arm_v8: Platform = "linux/arm/v8".parse().unwrap();
        assert!(!arm_v8.matches("linux", "arm", None));
    }

    // TASK-557: variants compare as containerd's `platforms.Normalize` reads them, from either side.
    #[test]
    fn variants_compare_after_docker_normalizes_them() {
        let both = |a: &str, b: &str| {
            let (a, b): (Platform, Platform) = (a.parse().unwrap(), b.parse().unwrap());
            a.matches(&b.os, &b.architecture, b.variant.as_deref())
                && b.matches(&a.os, &a.architecture, a.variant.as_deref())
        };
        for (a, b) in [
            ("linux/arm64/v8", "linux/arm64/8"),
            ("linux/arm64/v8", "linux/arm64/v8.0"),
            ("linux/arm64/v9", "linux/arm64/9"),
            ("linux/arm/v7", "linux/arm/7"),
            ("linux/arm/v6", "linux/arm/6"),
            ("linux/amd64/v1", "linux/amd64"),
            ("linux/i386/v1", "linux/386"),
        ] {
            assert!(both(a, b), "{a} vs {b}");
        }
        let v8: Platform = "linux/arm64/v8".parse().unwrap();
        assert!(v8.matches("linux", "arm64", Some("V8")));
        assert!(v8.matches("linux", "AArch64", Some("8")));
        assert!(!v8.matches("linux", "arm64", Some("9")));
        let v1: Platform = "linux/amd64/v1".parse().unwrap();
        assert!(v1.matches("linux", "x86_64", None));
        assert!(v1.matches("linux", "amd64", Some("V1")));
        assert!(!v1.matches("linux", "amd64", Some("v2")));
        let v2: Platform = "linux/amd64/v2".parse().unwrap();
        assert!(!v2.matches("linux", "amd64", None));
        assert!(!v2.matches("linux", "amd64", Some("2")));
        // An alias keeps a variant that is not its default.
        assert!(v2.matches("linux", "x86_64", Some("v2")));
        assert!(v2.matches("linux", "x86-64", Some("V2")));
        let v8_2: Platform = "linux/arm64/v8.2".parse().unwrap();
        assert!(v8_2.matches("linux", "aarch64", Some("v8.2")));
        assert!(!v8_2.matches("linux", "aarch64", None));
        for (a, b) in [
            ("linux/arm64/v9", "linux/arm64/9.0"),
            ("linux/arm64/v9", "linux/arm64/v9.0"),
            ("linux/arm/v5", "linux/arm/5"),
            ("linux/arm/v8", "linux/arm/8"),
        ] {
            assert!(both(a, b), "{a} vs {b}");
        }
    }

    // TASK-557: the flag's alias sets its variant too, over the one it gives.
    #[test]
    fn an_armhf_or_armel_flag_reads_as_its_arm_variant() {
        let armhf_v6: Platform = "linux/armhf/v6".parse().unwrap();
        assert!(armhf_v6.matches("linux", "arm", Some("v7")));
        assert!(!armhf_v6.matches("linux", "arm", Some("v6")));
        let armel_v7: Platform = "linux/armel/v7".parse().unwrap();
        assert!(armel_v7.matches("linux", "arm", Some("v6")));
        assert!(!armel_v7.matches("linux", "arm", Some("v7")));
    }

    // TASK-557: an empty variant is no variant, so it takes the arch's default.
    #[test]
    fn an_empty_variant_is_no_variant() {
        for (flag, arch) in [
            ("linux/arm64/v8", "arm64"),
            ("linux/amd64/v1", "x86_64"),
            ("linux/arm/v7", "arm"),
        ] {
            let p: Platform = flag.parse().unwrap();
            assert!(p.matches("linux", arch, Some("")), "{flag}");
        }
        assert_eq!(normalized("linux", "ppc64le", Some("")).variant, None);
    }

    // TASK-557: like containerd, plain `arm` is arm/v7, and `armhf`/`armel` set their variant over
    // any the image gives.
    #[test]
    fn plain_arm_reads_as_arm_v7() {
        let v7: Platform = "linux/arm/v7".parse().unwrap();
        assert!(v7.matches("linux", "arm", None));
        assert!(v7.matches("linux", "armhf", Some("v6")));
        assert!(!v7.matches("linux", "armel", Some("v7")));
        let v6: Platform = "linux/arm/v6".parse().unwrap();
        assert!(v6.matches("linux", "armel", Some("v7")));
        assert!(!v6.matches("linux", "arm", None));
        assert!(!v6.matches("linux", "armhf", Some("v6")));
        let arm: Platform = "linux/arm".parse().unwrap();
        assert!(arm.matches("linux", "arm", Some("v5")));
    }

    // TASK-557: Docker reads an empty OS as the host's, linux, and folds case as Go's
    // `strings.ToLower` does, one character to one.
    #[test]
    fn an_empty_os_is_linux_and_case_folds_as_go_does() {
        let amd64: Platform = "linux/amd64".parse().unwrap();
        assert!(amd64.matches("", "amd64", None));
        assert!(!"windows/amd64"
            .parse::<Platform>()
            .unwrap()
            .matches("", "amd64", None));
        assert!(amd64.matches("L\u{130}NUX", "AMD64", None));
        assert_eq!(normalized("l\u{130}nux", "x86_64", None).os, "linux");
    }
}
