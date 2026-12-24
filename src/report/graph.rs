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
    /// The root first, then every resolved object, one entry per real path.
    pub nodes: Vec<DepNode>,
    /// Every soname that could not be resolved (deduplicated) — the image would be broken.
    pub missing: Vec<String>,
    /// A line for each library of another ELF class or machine than the binary. Only if one search
    /// for the program and all `--include` libraries together is needed to find every library, also
    /// one for each object and each library it needs that the loader can fail to find, or one for the
    /// file that is refused. For a glibc program, also one for each object and each name with a `$`
    /// token that it needs, if the library was found at the name as written. For a musl program, also
    /// one for each object and each library it needs that was found where the loader never looks, or
    /// looks only from the working directory `/`, or that was taken in place of the loader's copy,
    /// with which the loader's search fails.
    pub warnings: Vec<String>,
    /// `missing` as the error line shows it, with the paths read. Not part of the JSON.
    #[serde(skip)]
    pub(crate) missing_shown: String,
}

impl TextReport for DepGraphReport {
    /// Human-readable rendering (the `--format text` output): an indented tree. An object
    /// already shown is printed once more as `(*)` and not expanded, so a diamond (an
    /// object needed by two parents) or a cycle terminates.
    fn to_text(&self) -> String {
        let by_id: std::collections::HashMap<&str, &DepNode> =
            self.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

        let mut out = String::new();
        if let Some(root) = by_id.get(self.root.as_str()) {
            // A fixed word starts the line, so the binary's file name cannot start one, where
            // the runner would read a workflow command in it (TASK-432).
            let _ = writeln!(out, "binary: {} ({})", shown(&root.name), shown(&root.id));
            let mut seen = std::collections::HashSet::new();
            seen.insert(root.id.as_str());
            render_children(root, &by_id, &mut seen, "", &mut out);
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

// Render `node`'s children as an indented subtree: resolved `needs` first, then the
// unresolved `missing` sonames. `seen` guards repeats: an object shown before is printed
// as `(*)` and not expanded, so diamonds and cycles terminate.
fn render_children<'a>(
    node: &'a DepNode,
    by_id: &std::collections::HashMap<&'a str, &'a DepNode>,
    seen: &mut std::collections::HashSet<&'a str>,
    prefix: &str,
    out: &mut String,
) {
    let total = node.needs.len() + node.missing.len();
    let mut idx = 0usize;
    for child_id in &node.needs {
        idx += 1;
        let (last, glyph) = branch(idx, total);
        let child_prefix = if last { "    " } else { "│   " };
        if let Some(child) = by_id.get(child_id.as_str()) {
            if seen.contains(child_id.as_str()) {
                let _ = writeln!(out, "{prefix}{glyph}{} (*)", shown(&child.name));
            } else {
                let _ = writeln!(
                    out,
                    "{prefix}{glyph}{} ({})",
                    shown(&child.name),
                    shown(&child.id)
                );
                seen.insert(child.id.as_str());
                render_children(child, by_id, seen, &format!("{prefix}{child_prefix}"), out);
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
