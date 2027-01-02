//! Parse and format the byte sizes that a person writes and reads.

use anyhow::{bail, Context, Result};

/// Parse a human size like `10MB`, `512KiB`, `2.5G`, or a bare byte count into bytes.
/// Decimal units (K/M/G) are powers of 1000; binary units (Ki/Mi/Gi) are powers of 1024.
/// Used for `--max-size` of `pack` and `unpack`, and the `max-size` config key.
///
/// # Errors
///
/// Fails if the part before the unit is not a number, or if the unit is unknown.
pub fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    let shown = crate::display::escape_if_line_breaking;
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let num: f64 = num.parse().with_context(|| {
        format!(
            "invalid size '{}': expected a number, optionally with a unit",
            shown(s)
        )
    })?;
    let mult: f64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1_000.0,
        "ki" | "kib" => 1_024.0,
        "m" | "mb" => 1_000_000.0,
        "mi" | "mib" => 1_048_576.0,
        "g" | "gb" => 1_000_000_000.0,
        "gi" | "gib" => 1_073_741_824.0,
        other => bail!(
            "invalid size unit '{}' in '{}' (use B, KB/MB/GB, or KiB/MiB/GiB)",
            shown(other),
            shown(s)
        ),
    };
    // A leading '-' is the split point (a non-digit), so `num` parses empty and errors
    // above — a negative value can never reach here, so no explicit non-negative guard.
    // The cast drops a part of a byte, and it saturates, so a size past `u64::MAX` is `u64::MAX`.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bytes = (num * mult) as u64;
    Ok(bytes)
}

/// Format a byte count as a human-readable decimal size (e.g. `8.4 MB`) for messages.
#[must_use]
#[allow(clippy::cast_precision_loss)] // one decimal is shown, and an f64 holds 15 digits
pub fn human_size(bytes: u64) -> String {
    for (unit, div) in [("GB", 1_000_000_000u64), ("MB", 1_000_000), ("KB", 1_000)] {
        if bytes >= div {
            return format!("{:.1} {unit}", bytes as f64 / div as f64);
        }
    }
    format!("{bytes} B")
}

#[cfg(test)]
mod tests;
