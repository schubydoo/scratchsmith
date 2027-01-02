//! The `graph` report: the dependency graph, and the tree that the text output draws.

use super::{shown, TextReport};
use serde::Serialize;
use std::fmt::Write as _; // a write to a String cannot fail, so its result is dropped

/// One object in a dependency graph (`graph` subcommand): a resolved file plus the
/// objects it directly needs, referenced by real path so every edge resolves to a node.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DepNode {
    /// The object's real path — its unique id in the graph.
    pub id: String,
    /// Display name: the soname the loader searched for, or the binary's file name (root).
    pub name: String,
    /// Real paths of the objects this node directly needs (child ids). Every entry is a
    /// node id, so no edge dangles.
    pub needs: Vec<String>,
    /// Sonames this node needs that did not resolve.
    pub missing: Vec<String>,
}

/// A binary's resolved dependency graph (`graph` subcommand). An adjacency list keyed by
/// real path: `to_text` walks the edges into a tree, marking a repeat with `(*)` so
/// diamonds and cycles terminate. Fields are stable so the JSON can gate CI, like
/// `PackReport`.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DepGraphReport {
    /// The root object's id (the binary's real path).
    pub root: String,
    /// The `PT_INTERP` loader's image path, if the binary is dynamic.
    pub interpreter: Option<String>,
    /// The C library the root loads through: `glibc` or `musl`. `None` with no `PT_INTERP`.
    pub libc: Option<crate::resolver::Libc>,
    /// The root the libraries were read under (`--sysroot`), `/` when unset. Node ids are
    /// paths read under it.
    pub sysroot: String,
    /// The image given to `--sysroot-image`, or null. `sysroot` is then the temporary directory that
    /// held its root, which is gone after the run.
    pub sysroot_image: Option<String>,
    /// The root first, then every resolved object, one entry per real path.
    pub nodes: Vec<DepNode>,
    /// Every soname that could not be resolved (deduplicated) — the image would be broken.
    pub missing: Vec<String>,
    /// A line for each library of another ELF class or machine than the binary. Only if one search
    /// for the program and all `--include` libraries together is needed to find every library, also
    /// one for each object and each library it needs that the loader can fail to find, or one for the
    /// file that is refused. For a glibc program, also one for each object and each name with a `$`
    /// token that it needs, if the library was found at the name as written.
    pub warnings: Vec<String>,
    /// The resolver's notes about the search, as `graph` prints them on stderr behind `note: `. Not
    /// in `warnings`, because a job can fail on any warning, and not in the text output.
    pub notes: Vec<String>,
    /// `missing` as the error line shows it, with the paths read. Not part of the JSON.
    #[serde(skip)]
    pub(crate) missing_shown: String,
}

// How many levels one tree of the text shows. The indentation grows with the depth, so without a limit
// the text of a chain grows with the square of its length.
const LEVELS: usize = 64;

impl TextReport for DepGraphReport {
    /// Human-readable rendering (the `--format text` output): an indented tree. An object
    /// already shown is printed once more as `(*)` and not expanded, so a diamond (an
    /// object needed by two parents) or a cycle terminates. What an object at the last of the
    /// `LEVELS` needs is in a tree of its own, after the one before.
    fn to_text(&self) -> String {
        let by_id: std::collections::HashMap<&str, Shown> = self
            .nodes
            .iter()
            .map(|n| (n.id.as_str(), (n, self.path_of(n))))
            .collect();

        let mut out = String::new();
        if let Some(&(root, path)) = by_id.get(self.root.as_str()) {
            // A fixed word starts the line, so the binary's file name cannot start one, where
            // the runner would read a workflow command in it (TASK-432).
            let _ = writeln!(out, "binary: {} ({})", shown(&root.name), shown(path));
            let mut seen = std::collections::HashSet::new();
            seen.insert(root.id.as_str());
            let mut deeper = Vec::new();
            render_children(root, &by_id, &mut seen, "", 1, &mut deeper, &mut out);
            let mut next = 0;
            while let Some(&(node, path)) = deeper.get(next) {
                next += 1;
                let _ = writeln!(out, "continued: {} ({})", shown(&node.name), shown(path));
                render_children(node, &by_id, &mut seen, "", 1, &mut deeper, &mut out);
            }
        }
        if let Some(interp) = &self.interpreter {
            let _ = writeln!(
                out,
                "interpreter: {}",
                crate::display::escape_if_line_breaking(interp)
            );
        }
        for w in &self.warnings {
            let w = crate::display::escape_if_line_breaking(w);
            let _ = writeln!(out, "warning: {w}");
        }
        out.trim_end().to_string()
    }
}

// A node, and its path as the text shows it.
type Shown<'a> = (&'a DepNode, &'a str);

impl DepGraphReport {
    // The path in the image of `--sysroot-image`: the directory that held its root is gone after the run.
    fn path_of<'a>(&self, node: &'a DepNode) -> &'a str {
        let inside = node.id.strip_prefix(&self.sysroot);
        let inside = inside.filter(|path| self.sysroot_image.is_some() && path.starts_with('/'));
        inside.unwrap_or(&node.id)
    }
}

// Render `node`'s children as an indented subtree: resolved `needs` first, then the
// unresolved `missing` sonames. `seen` guards repeats: an object shown before is printed
// as `(*)` and not expanded, so diamonds and cycles terminate. A child at the last level that needs
// something goes to `deeper` instead.
fn render_children<'a>(
    node: &'a DepNode,
    by_id: &std::collections::HashMap<&'a str, Shown<'a>>,
    seen: &mut std::collections::HashSet<&'a str>,
    prefix: &str,
    level: usize,
    deeper: &mut Vec<Shown<'a>>,
    out: &mut String,
) {
    let total = node.needs.len() + node.missing.len();
    let mut idx = 0usize;
    for child_id in &node.needs {
        idx += 1;
        let (last, glyph) = branch(idx, total);
        let child_prefix = if last { "    " } else { "│   " };
        if let Some(&(child, path)) = by_id.get(child_id.as_str()) {
            if seen.contains(child_id.as_str()) {
                let _ = writeln!(out, "{prefix}{glyph}{} (*)", shown(&child.name));
            } else {
                let cut = level == LEVELS && !(child.needs.is_empty() && child.missing.is_empty());
                let _ = writeln!(
                    out,
                    "{prefix}{glyph}{} ({}){}",
                    shown(&child.name),
                    shown(path),
                    if cut { " (continued below)" } else { "" }
                );
                seen.insert(child.id.as_str());
                if cut {
                    deeper.push((child, path));
                    continue;
                }
                let prefix = format!("{prefix}{child_prefix}");
                render_children(child, by_id, seen, &prefix, level + 1, deeper, out);
            }
        }
    }
    for soname in &node.missing {
        idx += 1;
        let (_, glyph) = branch(idx, total);
        // A raw DT_NEEDED string from the binary: escaped, or it could forge a line here.
        let _ = writeln!(
            out,
            "{prefix}{glyph}{} (missing)",
            crate::display::escape_for_display(soname)
        );
    }
}

// Whether child `idx` (1-based) of `total` is the last, and its tree glyph.
fn branch(idx: usize, total: usize) -> (bool, &'static str) {
    let last = idx == total;
    (last, if last { "└── " } else { "├── " })
}

#[cfg(test)]
mod tests;
