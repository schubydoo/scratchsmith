//! An OCI platform written `os/arch[/variant]`, such as `linux/arm64` or `linux/arm/v7`. Every
//! command that takes one parses it here, so they all read it the same way.

use std::fmt;
use std::str::FromStr;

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
    /// but an alias that implies one (`armhf`, `armel`) matches only that variant. Like
    /// containerd, an arm64 image that names no variant counts as `arm64/v8`. Both sides are
    /// read through `normalized`, so `x86_64` and `amd64` are one arch.
    pub fn matches(&self, os: &str, architecture: &str, variant: Option<&str>) -> bool {
        let (our_os, our_arch, mut our_variant) =
            normalized(&self.os, &self.architecture, self.variant.as_deref());
        // `linux/arm64` matches every arm64 variant, so its implied v8 must not narrow it.
        if self.variant.is_none() && our_arch == "arm64" {
            our_variant = None;
        }
        let (os, architecture, variant) = normalized(os, architecture, variant);
        (our_os, our_arch) == (os, architecture) && our_variant.is_none_or(|v| Some(v) == variant)
    }
}

/// The OS and arch as containerd's `platforms.Normalize` reads them, which is how Docker compares
/// them: the OS in lower case (`macos` is darwin), and the arch's other names (`x86_64`,
/// `aarch64` and more) mapped to Go's. Of its variant rules, only these, when no variant is
/// given: arm64 is `v8`, `armhf` is `arm/v7` and `armel` is `arm/v6` (TASK-557 has the rest).
pub(crate) fn normalized(
    os: &str,
    architecture: &str,
    variant: Option<&str>,
) -> (String, String, Option<String>) {
    let os = match os.to_ascii_lowercase().as_str() {
        "macos" => "darwin".to_owned(),
        os => os.to_owned(),
    };
    let variant = variant.map(str::to_owned);
    let (arch, variant) = match architecture.to_ascii_lowercase().as_str() {
        "i386" => ("386".to_owned(), variant),
        "x86_64" | "x86-64" => ("amd64".to_owned(), variant),
        "aarch64" => ("arm64".to_owned(), variant),
        "armhf" => ("arm".to_owned(), variant.or(Some("v7".to_owned()))),
        "armel" => ("arm".to_owned(), variant.or(Some("v6".to_owned()))),
        arch => (arch.to_owned(), variant),
    };
    let variant = variant.or_else(|| (arch == "arm64").then(|| "v8".to_owned()));
    (os, arch, variant)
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
                s.escape_debug()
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
        assert!(!v7.matches("linux", "arm", None));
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
}
