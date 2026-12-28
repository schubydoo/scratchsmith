//! `verify` and `index` keep only the fields of a manifest and an image config that they read
//! (TASK-1133): the result is that of a parse of the whole file, and the memory stays low.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use sha2::Digest as _;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

mod common;
#[path = "common/registry_oracle.rs"]
mod registry_oracle;

#[test]
fn odd_json_gives_the_same_result_as_a_parse_of_the_whole_file() {
    let nested = |open: &str, close: &str, depth: usize| {
        let (open, close) = (open.repeat(depth), close.repeat(depth));
        format!("{open}0{close}")
    };
    let mut values: Vec<String> = [
        // Odd types, and numbers at and past the limits.
        "null",
        "true",
        "0",
        "-0",
        "-1",
        "1.5",
        "18446744073709551616",
        "-9223372036854775809",
        "1e308",
        "1e999",
        "-1e999",
        "1e-999",
        "01",
        "1.",
        "+1",
        "NaN",
        "[]",
        "{}",
        "[1,\"x\"]",
        "[1,]",
        "{\"digest\":1}",
        "{\"digest\":\"d\",}",
        // Strings with escapes, half of a pair, a pair, and a control character.
        "\"\"",
        "\"index\"",
        "\"a.manifest.list\"",
        r#""in\u0064ex""#,
        r#""\ud800""#,
        r#""\ud83d\ude00""#,
        r#""\x""#,
        "\"\n\"",
        "\"open",
        // Repeated keys, a key with an escape, and a key in the wrong object.
        r#"{"digest":"a","digest":"b"}"#,
        r#"{"digest":"a","digest":2}"#,
        r#"{"dig\u0065st":"a"}"#,
        r#"{"a":{"digest":"x"},"digest":"y"}"#,
        r#"[{"digest":"x"}]"#,
        r#"["digest","x"]"#,
        r"{1:2}",
        r#"{"a" 1}"#,
    ]
    .map(String::from)
    .to_vec();
    // serde_json refuses more than 127 levels.
    for depth in 124..130 {
        values.push(nested("[", "]", depth));
        values.push(nested("{\"digest\":", "}", depth));
    }
    let keys = [
        "mediaType",
        "config",
        "manifests",
        "architecture",
        "os",
        "variant",
        "x",
        r"o\u0073",
    ];
    // Each parser accepts this, so that the odd field decides the result.
    let whole = r#""mediaType":"m","config":{"digest":"d"},"architecture":"a","os":"o""#;
    let mut accepted = 0;
    for value in &values {
        for json in [value.clone(), format!("{value} "), format!("{value}]")] {
            accepted += registry_oracle::compare(json.as_bytes());
        }
        for key in keys {
            for json in [
                format!("{{\"{key}\":{value}}}"),
                format!("{{{whole},\"{key}\":{value}}}"),
                format!("{{\"{key}\":{value},{whole}}}"),
                format!("{{{whole},\"{key}\":{value}}} {{}}"),
                format!("{{{whole},\"x\":{{\"{key}\":{value}}}}}"),
            ] {
                accepted += registry_oracle::compare(json.as_bytes());
            }
        }
    }
    for json in [
        &b""[..],
        b" ",
        b"\xef\xbb\xbf{}",
        b"{\"x\":\"\xff\"}",
        b"{\"\xff\":1}",
        b"{\"os\":\"\xff\"}",
        b"{}\0",
        b"{",
        b"{\"config\":{",
        b"nul",
    ] {
        accepted += registry_oracle::compare(json);
    }
    assert!(accepted > 1000, "{accepted}");
}

// xorshift64, with a fixed seed.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n as u64).unwrap()
    }

    fn pick<'a>(&mut self, of: &[&'a str]) -> &'a str {
        of[self.below(of.len())]
    }

    fn value(&mut self, depth: usize, out: &mut String) {
        let count = self.below(5);
        match self.below(if depth == 0 { 2 } else { 6 }) {
            0 => out.push_str(self.pick(&["1", "null", "false", "-2.5", "1e400", "[]", "{}"])),
            1 => {
                let texts = [
                    r#""a""#,
                    r#""index""#,
                    r#""m""#,
                    r#""\u00e9""#,
                    r#""\n""#,
                    "\"é\"",
                ];
                out.push_str(self.pick(&texts));
            }
            2 => {
                out.push('[');
                for i in 0..count {
                    out.push_str(if i > 0 { "," } else { "" });
                    self.value(depth - 1, out);
                }
                out.push(']');
            }
            _ => {
                let keys = [
                    "mediaType",
                    "config",
                    "manifests",
                    "digest",
                    "architecture",
                    "os",
                    "variant",
                    "x",
                ];
                out.push('{');
                for i in 0..count {
                    let key = self.pick(&keys);
                    write!(out, "{}\"{key}\":", if i > 0 { ", " } else { "" }).unwrap();
                    self.value(depth - 1, out);
                }
                out.push('}');
            }
        }
    }
}

// Some of it is cut or has a wrong byte.
#[test]
fn random_json_gives_the_same_result_as_a_parse_of_the_whole_file() {
    let mut random = Random(0x1133);
    let mut accepted = 0;
    for _ in 0..50_000 {
        let mut json = String::new();
        random.value(4, &mut json);
        let mut json = json.into_bytes();
        let at = random.below(json.len());
        match random.below(12) {
            0 => json.truncate(at),
            1 => json[at] = b"\"{}[],:\\\xff0"[random.below(10)],
            _ => {}
        }
        accepted += registry_oracle::compare(&json);
    }
    assert!(accepted > 10_000, "{accepted}");
}

// The most that is read of one answer.
const LIMIT: usize = 16 << 20;

// `start`, then `item` as often as it fits, then `end`, up to the limit. It is never held whole,
// because the peak of this process counts in that of its child.
struct Body {
    start: String,
    item: &'static str,
    end: &'static str,
}

impl Body {
    fn count(&self) -> usize {
        (LIMIT - self.start.len() - self.end.len()) / self.item.len().max(1)
    }

    fn len(&self) -> usize {
        self.start.len() + self.count() * self.item.len() + self.end.len()
    }

    fn write(&self, mut out: impl Write) -> std::io::Result<()> {
        out.write_all(self.start.as_bytes())?;
        let (many, count) = (self.item.repeat(1000), self.count());
        for _ in 0..count / 1000 {
            out.write_all(many.as_bytes())?;
        }
        out.write_all(self.item.repeat(count % 1000).as_bytes())?;
        out.write_all(self.end.as_bytes())
    }

    fn digest(&self) -> String {
        struct Hash(sha2::Sha256);
        impl Write for Hash {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.update(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut hash = Hash(sha2::Sha256::new());
        self.write(&mut hash).unwrap();
        let mut digest = "sha256:".to_owned();
        for b in hash.0.finalize() {
            write!(digest, "{b:02x}").unwrap();
        }
        digest
    }
}

// A manifest, the digest of its config that it names, and that config.
struct Image(Body, String, Body);

// A registry with `image` at each tag, which takes and drops a pushed index.
fn serve(image: Image) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let image = Arc::new(image);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let image = Arc::clone(&image);
            // An error here is a client that has ended.
            std::thread::spawn(move || drop(answer(stream.unwrap(), &image)));
        }
    });
    host
}

fn answer(stream: TcpStream, image: &Image) -> std::io::Result<()> {
    let mut read = BufReader::new(stream);
    let mut request = String::new();
    read.read_line(&mut request)?;
    let mut length = 0;
    loop {
        let mut line = String::new();
        if read.read_line(&mut line)? <= 2 {
            break;
        }
        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = n.trim().parse().unwrap();
        }
    }
    let path = request.split(' ').nth(1).unwrap_or_default();
    let (status, body) = if request.starts_with("PUT") {
        std::io::copy(&mut (&mut read).take(length), &mut std::io::sink())?;
        ("201 Created", None)
    } else if path.contains("/manifests/") {
        ("200 OK", Some(&image.0))
    } else {
        // The empty answer is that to `/v2/`.
        ("200 OK", path.ends_with(&image.1).then_some(&image.2))
    };
    let mut stream = read.into_inner();
    let length = body.map_or(0, Body::len);
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
    )?;
    body.map_or(Ok(()), |body| body.write(&mut stream))
}

const COSIGN: &str =
    r#"[ "$1" != verify ] || echo '[{"critical":{"type":"https://sigstore.dev/cosign/sign/v1"}}]'"#;

// The peak RSS of a run in MiB, its exit code and its standard error, as in tests/unpack_memory.rs.
#[allow(clippy::zombie_processes)]
fn measured(dir: &Path, args: &str) -> (i64, i32, String) {
    let stderr = dir.join("stderr");
    let child = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(args.split(' '))
        .env("PATH", common::fake_tools(dir, &[("cosign", COSIGN)]))
        .env("DOCKER_CONFIG", dir)
        // Without it, glibc keeps large freed blocks, by chance, and the peak is higher.
        .env("MALLOC_MMAP_THRESHOLD_", "131072")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&stderr).unwrap())
        .spawn()
        .unwrap();
    let pid = libc::pid_t::try_from(child.id()).unwrap();
    let mut status = 0;
    // SAFETY: plain out-parameters; the child is ours and not yet reaped.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let got = unsafe { libc::wait4(pid, &raw mut status, 0, &raw mut usage) };
    assert_eq!(got, pid, "wait4: {}", std::io::Error::last_os_error());
    let stderr = std::fs::read_to_string(&stderr).unwrap();
    assert!(libc::WIFEXITED(status), "killed: {stderr}");
    (usage.ru_maxrss >> 10, libc::WEXITSTATUS(status), stderr)
}

// The config or manifest that begins with `start`, filled up to the limit with many small objects, or
// with one long string in the field `text`.
fn largest(objects: bool, start: String, text: &str) -> Body {
    if objects {
        Body {
            start: start + r#","x":[0"#,
            item: r#",{"":0}"#,
            end: "]}",
        }
    } else {
        Body {
            start: format!(r#"{start},"{text}":"\n"#),
            item: "a",
            end: "\"}",
        }
    }
}

#[test]
fn the_largest_manifest_and_config_take_little_memory() {
    let tmp = tempfile::tempdir().unwrap();
    for objects in [true, false] {
        let config = largest(
            objects,
            r#"{"os":"o","architecture":"a""#.to_owned(),
            "variant",
        );
        let digest = config.digest();
        let start = format!(r#"{{"config":{{"digest":"{digest}"}}"#);
        let image = Image(largest(objects, start, "mediaType"), digest, config);
        let app = format!("{}/app", serve(image));
        for args in [
            format!("index {app}:all {app}:one"),
            format!("verify {app}:one --certificate-identity x --certificate-oidc-issuer y"),
        ] {
            let (peak, code, stderr) = measured(tmp.path(), &args);
            assert_eq!(code, 0, "{args}: {stderr}");
            assert!(peak < 200, "{args}, objects: {objects}: {peak} MiB");
        }
    }
}
