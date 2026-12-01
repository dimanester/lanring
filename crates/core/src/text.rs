//! Sanitizing strings that came from the network (SPEC.md §1.1, §3).
//!
//! Every name, title or banner a device sends goes through
//! [`sanitize_name`] before it is stored in a [`Host`](crate::host::Host)
//! or the known store. The function makes the string safe to show next to
//! an IP address in a single table cell:
//!
//! * C0 controls (U+0000–U+001F), DEL (U+007F) and C1 controls
//!   (U+0080–U+009F) are dropped, except that tab, line feed, carriage
//!   return and NEL count as whitespace;
//! * bidirectional embeddings and overrides (U+202A–U+202E), isolates
//!   (U+2066–U+2069) and the Arabic letter mark (U+061C) are dropped, so a
//!   name cannot reverse the text that follows it ("RTL override spoofing");
//! * zero-width and invisible characters are dropped: U+200B–U+200F
//!   (ZWSP, ZWNJ, ZWJ, LRM, RLM), U+2060–U+2064 (word joiner, invisible
//!   operators), U+FEFF (BOM / ZWNBSP), U+180E, U+00AD (soft hyphen),
//!   U+FFF9–U+FFFB (interlinear annotations), the Hangul fillers (U+115F,
//!   U+1160, U+3164, U+FFA0) and the tag block U+E0000–U+E007F;
//! * any run of Unicode whitespace (including no-break spaces and the line
//!   and paragraph separators) becomes one ASCII space; leading and
//!   trailing whitespace is removed;
//! * the result is capped at `max_chars` Unicode scalar values: a longer
//!   string is cut on a char boundary to `max_chars - 1` characters plus a
//!   horizontal ellipsis `…` (U+2026), so the cut is visible. Any trailing
//!   space before the ellipsis is removed. `max_chars == 0` gives an empty
//!   string.
//!
//! Combining marks and emoji (including the variation selectors they use)
//! are kept: they render inside their own cell and cannot move other text.

/// The ellipsis appended to a string that was cut.
pub const ELLIPSIS: char = '\u{2026}';

/// Whether `c` is removed outright (control, bidi, invisible).
fn is_stripped(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{8}'
            | '\u{B}'..='\u{C}'
            | '\u{E}'..='\u{1F}'
            | '\u{7F}'..='\u{84}'
            | '\u{86}'..='\u{9F}'
            | '\u{AD}'
            | '\u{61C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Cleans a string from the network for display: see the module docs for
/// the exact rules. The result never contains control, bidi or zero-width
/// characters, never starts or ends with a space, never has two spaces in
/// a row and has at most `max_chars` characters.
pub fn sanitize_name(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(s.len().min(max_chars.saturating_mul(4)));
    let mut chars = 0usize;
    let mut pending_space = false;
    let mut cut = false;
    for c in s.chars() {
        if c.is_whitespace() {
            // Leading whitespace is dropped; inner runs become one space.
            pending_space = chars > 0;
            continue;
        }
        if is_stripped(c) {
            continue;
        }
        let need = usize::from(pending_space) + 1;
        if chars + need > max_chars {
            cut = true;
            break;
        }
        if pending_space {
            out.push(' ');
            chars += 1;
            pending_space = false;
        }
        out.push(c);
        chars += 1;
    }
    if cut {
        // Make room for the ellipsis: drop the last character (and a space
        // that would end up right before the ellipsis).
        while chars + 1 > max_chars || out.ends_with(' ') {
            if out.pop().is_none() {
                break;
            }
            chars = chars.saturating_sub(1);
        }
        out.push(ELLIPSIS);
    }
    out
}

/// [`sanitize_name`] that gives `None` for a string that is empty after
/// cleaning (the usual way merge functions treat junk names).
pub fn sanitize_opt(s: &str, max_chars: usize) -> Option<String> {
    let clean = sanitize_name(s, max_chars);
    (!clean.is_empty()).then_some(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names_unchanged() {
        assert_eq!(sanitize_name("DESKTOP-7Q2K", 64), "DESKTOP-7Q2K");
        assert_eq!(sanitize_name("Кухня", 64), "Кухня");
        assert_eq!(sanitize_name("Living room TV", 64), "Living room TV");
        assert_eq!(sanitize_name("café ☕", 64), "café ☕");
    }

    #[test]
    fn whitespace_collapsed_and_trimmed() {
        assert_eq!(sanitize_name("  a \t\r\n b  ", 64), "a b");
        assert_eq!(sanitize_name("a\u{A0}\u{2028}b", 64), "a b");
        assert_eq!(sanitize_name("\n\n", 64), "");
        assert_eq!(sanitize_name("", 64), "");
    }

    #[test]
    fn controls_stripped() {
        assert_eq!(sanitize_name("ab\u{0}c\u{7}d\u{1B}[31m", 64), "abcd[31m");
        assert_eq!(sanitize_name("x\u{7F}y\u{9B}z\u{85}w", 64), "xyz w");
    }

    #[test]
    fn rtl_override_spoofing_removed() {
        // "192.0.2.1" followed by an RLO that would show "gpj.exe" as
        // "exe.jpg" and could make a name look like another IP.
        let evil = "printer\u{202E}1.2.0.291\u{202C}";
        let clean = sanitize_name(evil, 64);
        assert_eq!(clean, "printer1.2.0.291");
        for c in clean.chars() {
            assert!(!('\u{202A}'..='\u{202E}').contains(&c));
        }
        assert_eq!(
            sanitize_name("\u{2066}a\u{2067}b\u{2068}c\u{2069}\u{61C}", 64),
            "abc"
        );
    }

    #[test]
    fn zero_width_stripped() {
        assert_eq!(
            sanitize_name("\u{FEFF}ro\u{200B}ut\u{200D}er\u{200E}\u{200F}", 64),
            "router"
        );
        assert_eq!(sanitize_name("a\u{2060}b\u{AD}c\u{E0041}", 64), "abc");
        // Only invisible characters: nothing left.
        assert_eq!(sanitize_name("\u{200B}\u{3164}\u{115F}", 64), "");
        assert_eq!(sanitize_opt("\u{200B} \u{200C}", 64), None);
        assert_eq!(sanitize_opt(" nas ", 64).as_deref(), Some("nas"));
    }

    #[test]
    fn length_cap_with_ellipsis() {
        assert_eq!(sanitize_name("abcdef", 6), "abcdef");
        assert_eq!(sanitize_name("abcdefg", 6), "abcde…");
        assert_eq!(sanitize_name("ab cdefg", 4), "ab…");
        assert_eq!(sanitize_name("abc", 0), "");
        assert_eq!(sanitize_name("abc", 1), "…");
        // Multi-byte characters are counted as characters, cut on a
        // boundary.
        assert_eq!(sanitize_name("ПринтерВітальня", 8), "Принтер…");
        assert_eq!(sanitize_name("🙂🙂🙂🙂", 3), "🙂🙂…");
        // Stripped characters do not count towards the cap.
        assert_eq!(sanitize_name("a\u{200B}\u{200B}\u{200B}b", 2), "ab");
        // Trailing whitespace past the cap does not force a cut.
        assert_eq!(sanitize_name("abcd    ", 4), "abcd");
    }

    #[test]
    fn output_invariants_on_noise() {
        let mut rng = crate::synth::Rng::new(7);
        let alphabet: Vec<char> =
            "a Я🙂\u{0}\u{9}\u{A}\u{202E}\u{2066}\u{200B}\u{FEFF}\u{A0}\u{85}\u{E0001}é"
                .chars()
                .collect();
        for _ in 0..2000 {
            let len = rng.below(40) as usize;
            let s: String = (0..len)
                .filter_map(|_| alphabet.get(rng.below(alphabet.len() as u64) as usize))
                .collect();
            let max = rng.below(20) as usize;
            let out = sanitize_name(&s, max);
            assert!(out.chars().count() <= max, "{s:?} -> {out:?}");
            assert!(!out.starts_with(' ') && !out.ends_with(' '), "{out:?}");
            assert!(!out.contains("  "), "{out:?}");
            assert!(
                out.chars()
                    .all(|c| !is_stripped(c) && (c == ' ' || !c.is_whitespace()))
            );
            // Idempotent when nothing was cut.
            if !out.ends_with(ELLIPSIS) {
                assert_eq!(sanitize_name(&out, max), out);
            }
        }
    }
}
