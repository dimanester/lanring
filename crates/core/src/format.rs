//! Human-readable sizes, counts and percentages in Ukrainian and English
//! (copied from RingScan's `ringscan-core`).
//!
//! * [`size`]: binary units (1 KB = 1024 B) with three significant digits:
//!   `1.23 GB`, `12.3 GB`, `123 GB`. Below 1000 bytes the exact number of
//!   bytes is shown; a value that would round to 1000 or more in its unit is
//!   shown in the next unit instead (`1000 B` -> `0.98 KB`), so at most three
//!   digits are ever printed. Units go up to EB (u64 max = 16 EB).
//!   Ukrainian uses a decimal comma and `Б, КБ, МБ, ГБ, ТБ, ПБ, ЕБ`; English
//!   a decimal point and `B, KB, MB, GB, TB, PB, EB`. The number and the unit
//!   are separated by a plain space.
//! * [`count`]: thousands grouped from four digits on, with a no-break
//!   space U+00A0 in Ukrainian (`1 234 567`, as Windows groups for uk-UA)
//!   and a comma in English (`1,234,567`). Not the narrow no-break space
//!   U+202F: in Segoe UI Variable it is no wider than the side bearings of
//!   a "1" or a "7", so `1 137 193` read as `1137193`.
//! * [`percent`]: takes a *ratio* (0.123 = 12.3 %), one decimal; Ukrainian
//!   `12,3 %` (plain space before the sign), English `12.3%`. Positive values
//!   under 0.05 % print as `<0.1%` / `<0,1 %`; NaN and infinities as 0.
//! * [`latency_ms`]: a round trip: below 1 ms `<1 ms` / `<1 мс`; below
//!   100 ms one decimal with a trailing `.0` dropped (`3 ms`, `12.5 ms` /
//!   `3 мс`, `12,5 мс`); from 100 ms on whole milliseconds (`123 ms`).
//!   NaN, infinities and negative values print as `–`.
//! * [`ago`]: elapsed seconds as `just now` (under a minute, or negative
//!   from clock skew), `5 min ago`, `3 h ago`, `1 day ago`, `2 days ago`;
//!   Ukrainian `щойно`, `5 хв тому`, `3 год тому`, `1 день тому`,
//!   `2 дні тому`, `5 днів тому` (plural by [`uk_plural`]). Units are
//!   floored (119 s = `1 min ago`); days are grouped like [`count`].
//! * [`uk_plural`]: the Ukrainian plural category of a number.
//! * [`utc_iso`]: unix seconds as ISO 8601 UTC, `2026-11-28T12:00:00Z`
//!   (for the CSV export).

use crate::Lang;

const UNITS_EN: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
const UNITS_UK: [&str; 7] = ["Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ", "ЕБ"];

/// Formats a byte count, e.g. `1.23 GB` / `1,23 ГБ`.
pub fn size(bytes: u64, lang: Lang) -> String {
    let units = match lang {
        Lang::En => &UNITS_EN,
        Lang::Uk => &UNITS_UK,
    };
    if bytes < 1000 {
        return format!("{bytes} {}", units[0]);
    }
    let mut v = bytes as f64;
    let mut unit = 0;
    // 999.5 and above would print as "1000" or more.
    while v >= 999.5 && unit < units.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    let decimals = if v < 9.995 {
        2
    } else if v < 99.95 {
        1
    } else {
        0
    };
    let number = format!("{v:.decimals$}");
    format!("{} {}", localize_decimal(number, lang), units[unit])
}

/// Formats an integer with grouped thousands, e.g. `1,234` / `1 234`.
pub fn count(n: u64, lang: Lang) -> String {
    let sep = match lang {
        Lang::En => ",",
        Lang::Uk => "\u{A0}",
    };
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 * sep.len());
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push_str(sep);
        }
        out.push(ch);
    }
    out
}

/// Formats a ratio as a percentage, e.g. `0.123` -> `12.3%` / `12,3 %`.
pub fn percent(ratio: f64, lang: Lang) -> String {
    let p = if ratio.is_finite() {
        ratio * 100.0
    } else {
        0.0
    };
    let number = if p > 0.0 && p < 0.05 {
        "<0.1".to_string()
    } else {
        format!("{p:.1}")
    };
    match lang {
        Lang::En => format!("{number}%"),
        Lang::Uk => format!("{} %", localize_decimal(number, lang)),
    }
}

/// Formats a round trip in milliseconds, e.g. `12.5 ms` / `12,5 мс`.
pub fn latency_ms(ms: f32, lang: Lang) -> String {
    let unit = match lang {
        Lang::En => "ms",
        Lang::Uk => "мс",
    };
    if !ms.is_finite() || ms < 0.0 {
        return "\u{2013}".to_string();
    }
    if ms < 1.0 {
        return format!("<1 {unit}");
    }
    let number = if ms < 99.95 {
        let s = format!("{ms:.1}");
        s.strip_suffix(".0").map(str::to_string).unwrap_or(s)
    } else {
        format!("{ms:.0}")
    };
    format!("{} {unit}", localize_decimal(number, lang))
}

/// Ukrainian plural category of `n`: 0 = one (1, 21, 101), 1 = few (2–4,
/// 22–24), 2 = many (0, 5–20, 25–30, 111…).
pub fn uk_plural(n: u64) -> usize {
    let (m10, m100) = (n % 10, n % 100);
    if m10 == 1 && m100 != 11 {
        0
    } else if (2..=4).contains(&m10) && !(12..=14).contains(&m100) {
        1
    } else {
        2
    }
}

/// Formats elapsed seconds, e.g. `3 h ago` / `3 год тому`.
pub fn ago(seconds: i64, lang: Lang) -> String {
    const MIN: i64 = 60;
    const HOUR: i64 = 60 * MIN;
    const DAY: i64 = 24 * HOUR;
    if seconds < MIN {
        return match lang {
            Lang::En => "just now".to_string(),
            Lang::Uk => "щойно".to_string(),
        };
    }
    if seconds < HOUR {
        let n = seconds / MIN;
        return match lang {
            Lang::En => format!("{n} min ago"),
            Lang::Uk => format!("{n} хв тому"),
        };
    }
    if seconds < DAY {
        let n = seconds / HOUR;
        return match lang {
            Lang::En => format!("{n} h ago"),
            Lang::Uk => format!("{n} год тому"),
        };
    }
    let n = (seconds / DAY).unsigned_abs();
    let num = count(n, lang);
    match lang {
        Lang::En if n == 1 => "1 day ago".to_string(),
        Lang::En => format!("{num} days ago"),
        Lang::Uk => {
            let word = ["день", "дні", "днів"]
                .get(uk_plural(n))
                .copied()
                .unwrap_or("днів");
            format!("{num} {word} тому")
        }
    }
}

/// Unix seconds as ISO 8601 UTC (`2026-11-28T12:00:00Z`), proleptic
/// Gregorian; years outside 0..=9999 are printed with more digits or a
/// sign as needed.
pub fn utc_iso(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to (year, month, day) (H. Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn localize_decimal(number: String, lang: Lang) -> String {
    match lang {
        Lang::En => number,
        Lang::Uk => number.replace('.', ","),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KB: u64 = 1024;
    const MB: u64 = KB * KB;
    const GB: u64 = MB * KB;
    const TB: u64 = GB * KB;

    #[test]
    fn sizes_en() {
        let cases = [
            (0, "0 B"),
            (1, "1 B"),
            (999, "999 B"),
            (1000, "0.98 KB"),
            (1023, "1.00 KB"),
            (KB, "1.00 KB"),
            (1536, "1.50 KB"),
            (10 * KB, "10.0 KB"),
            (10 * KB - 1, "10.0 KB"),
            (99 * KB, "99.0 KB"),
            (100 * KB - 1, "100 KB"),
            (123 * KB + 400, "123 KB"),
            (999 * KB, "999 KB"),
            (1000 * KB, "0.98 MB"),
            (MB - 1, "1.00 MB"),
            (GB + GB / 4, "1.25 GB"),
            (1_320_702_444, "1.23 GB"),
            (500 * GB, "500 GB"),
            (2 * TB, "2.00 TB"),
            (5 * 1024 * TB, "5.00 PB"),
            (u64::MAX, "16.0 EB"),
        ];
        for (b, want) in cases {
            assert_eq!(size(b, Lang::En), want, "{b}");
        }
    }

    #[test]
    fn sizes_uk() {
        assert_eq!(size(0, Lang::Uk), "0 Б");
        assert_eq!(size(512, Lang::Uk), "512 Б");
        assert_eq!(size(1536, Lang::Uk), "1,50 КБ");
        assert_eq!(size(1_320_702_444, Lang::Uk), "1,23 ГБ");
        assert_eq!(size(12 * MB + MB / 3, Lang::Uk), "12,3 МБ");
        assert_eq!(size(300 * GB, Lang::Uk), "300 ГБ");
        assert_eq!(size(3 * TB, Lang::Uk), "3,00 ТБ");
    }

    #[test]
    fn never_more_than_three_digits() {
        let mut b = 1u64;
        while b < u64::MAX / 3 {
            for v in [b, b + b / 7, b * 2 - 1] {
                let s = size(v, Lang::En);
                let digits = s.chars().filter(char::is_ascii_digit).count();
                assert!(digits <= 3 || v < 1000, "{v} -> {s}");
            }
            b = b * 3 / 2 + 1;
        }
    }

    #[test]
    fn counts() {
        assert_eq!(count(0, Lang::En), "0");
        assert_eq!(count(999, Lang::En), "999");
        assert_eq!(count(1000, Lang::En), "1,000");
        assert_eq!(count(1_234_567, Lang::En), "1,234,567");
        assert_eq!(count(1_234_567, Lang::Uk), "1\u{A0}234\u{A0}567");
        assert_eq!(count(12_345, Lang::Uk), "12\u{A0}345");
        assert_eq!(count(100_000, Lang::En), "100,000");
        assert_eq!(count(u64::MAX, Lang::En), "18,446,744,073,709,551,615");
    }

    #[test]
    fn latencies() {
        let cases = [
            (0.0, "<1 ms", "<1 мс"),
            (0.4, "<1 ms", "<1 мс"),
            (1.0, "1 ms", "1 мс"),
            (3.0, "3 ms", "3 мс"),
            (3.04, "3 ms", "3 мс"),
            (3.4, "3.4 ms", "3,4 мс"),
            (12.5, "12.5 ms", "12,5 мс"),
            (99.94, "99.9 ms", "99,9 мс"),
            (99.96, "100 ms", "100 мс"),
            (123.4, "123 ms", "123 мс"),
            (1500.0, "1500 ms", "1500 мс"),
            (f32::NAN, "\u{2013}", "\u{2013}"),
            (-1.0, "\u{2013}", "\u{2013}"),
            (f32::INFINITY, "\u{2013}", "\u{2013}"),
        ];
        for (ms, en, uk) in cases {
            assert_eq!(latency_ms(ms, Lang::En), en, "{ms}");
            assert_eq!(latency_ms(ms, Lang::Uk), uk, "{ms}");
        }
    }

    #[test]
    fn plurals_uk() {
        let forms: Vec<usize> = [0, 1, 2, 4, 5, 11, 12, 14, 21, 22, 25, 101, 111, 112, 122]
            .iter()
            .map(|&n| uk_plural(n))
            .collect();
        assert_eq!(forms, vec![2, 0, 1, 1, 2, 2, 2, 2, 0, 1, 2, 0, 2, 2, 1]);
    }

    #[test]
    fn agos() {
        let cases: [(i64, &str, &str); 16] = [
            (-50, "just now", "щойно"),
            (0, "just now", "щойно"),
            (59, "just now", "щойно"),
            (60, "1 min ago", "1 хв тому"),
            (119, "1 min ago", "1 хв тому"),
            (300, "5 min ago", "5 хв тому"),
            (3599, "59 min ago", "59 хв тому"),
            (3600, "1 h ago", "1 год тому"),
            (3 * 3600 + 59, "3 h ago", "3 год тому"),
            (86_399, "23 h ago", "23 год тому"),
            (86_400, "1 day ago", "1 день тому"),
            (2 * 86_400, "2 days ago", "2 дні тому"),
            (5 * 86_400, "5 days ago", "5 днів тому"),
            (11 * 86_400, "11 days ago", "11 днів тому"),
            (21 * 86_400, "21 days ago", "21 день тому"),
            (1234 * 86_400, "1,234 days ago", "1\u{A0}234 дні тому"),
        ];
        for (s, en, uk) in cases {
            assert_eq!(ago(s, Lang::En), en, "{s}");
            assert_eq!(ago(s, Lang::Uk), uk, "{s}");
        }
        assert!(ago(i64::MAX, Lang::Uk).ends_with("тому"));
        assert_eq!(ago(i64::MIN, Lang::En), "just now");
    }

    #[test]
    fn iso_times() {
        assert_eq!(utc_iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_iso(1_795_867_200), "2026-11-28T12:00:00Z");
        assert_eq!(utc_iso(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc_iso(-1), "1969-12-31T23:59:59Z");
        assert_eq!(utc_iso(4_102_444_799), "2099-12-31T23:59:59Z");
        // Extremes do not panic.
        let _ = utc_iso(i64::MAX / 2);
        let _ = utc_iso(i64::MIN / 2);
    }

    #[test]
    fn percents() {
        assert_eq!(percent(0.123, Lang::En), "12.3%");
        assert_eq!(percent(0.123, Lang::Uk), "12,3 %");
        assert_eq!(percent(0.0, Lang::En), "0.0%");
        assert_eq!(percent(1.0, Lang::Uk), "100,0 %");
        assert_eq!(percent(0.0004, Lang::En), "<0.1%");
        assert_eq!(percent(0.0004, Lang::Uk), "<0,1 %");
        assert_eq!(percent(0.0006, Lang::En), "0.1%");
        assert_eq!(percent(f64::NAN, Lang::En), "0.0%");
        assert_eq!(percent(f64::INFINITY, Lang::Uk), "0,0 %");
        assert_eq!(percent(0.99999, Lang::En), "100.0%");
    }
}
