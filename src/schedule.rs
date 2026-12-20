//! Five-field UTC cron. Weekdays use Sunday=0 or 7. No replay after suspend.
use time::OffsetDateTime;

#[derive(Debug)]
pub struct Cron {
    fields: [u64; 5],
    use_or: bool,
}
fn field(expr: &str, min: u32, max: u32, names: &[&str]) -> Option<u64> {
    let number = |s: &str| {
        let n = if s.bytes().all(|x| x.is_ascii_digit()) {
            s.parse::<u32>().ok()?
        } else {
            names.iter().position(|name| name.eq_ignore_ascii_case(s))? as u32 + min
        };
        (min..=max).contains(&n).then_some(n)
    };
    let mut mask = 0;
    for part in expr.split(',') {
        let (token, step) = match part.split_once('/') {
            Some((t, s)) if s.bytes().all(|b| b.is_ascii_digit()) => (t, s.parse::<usize>().ok()?),
            None => (part, 1),
            _ => return None,
        };
        if step == 0 || step > 64 {
            return None;
        }
        let (start, end) = if token == "*" {
            (min, max)
        } else if let Some((a, b)) = token.split_once('-') {
            (number(a)?, number(b)?)
        } else {
            let v = number(token)?;
            (v, if part.contains('/') { max } else { v })
        };
        if start > end {
            return None;
        }
        for n in (start..=end).step_by(step) {
            mask |= 1u64 << n;
        }
    }
    Some(mask)
}
impl Cron {
    pub fn parse(expr: &str) -> Option<Self> {
        if expr.len() > 256 {
            return None;
        }
        let words: Vec<_> = expr.split_whitespace().collect();
        let [m, h, d, month, week] = words.as_slice() else {
            return None;
        };
        let days = field(
            week,
            0,
            7,
            &["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"],
        )?;
        Some(Self {
            fields: [
                field(m, 0, 59, &[])?,
                field(h, 0, 23, &[])?,
                field(d, 1, 31, &[])?,
                field(
                    month,
                    1,
                    12,
                    &[
                        "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT",
                        "NOV", "DEC",
                    ],
                )?,
                days | (days >> 7),
            ],
            use_or: !d.starts_with('*') && !week.starts_with('*'),
        })
    }
    pub fn matches(&self, now: OffsetDateTime) -> bool {
        let test = |idx: usize, n: u8| self.fields[idx] & (1u64 << n) != 0;
        let dom = test(2, now.day());
        let dow = test(4, now.weekday().number_days_from_sunday());
        test(0, now.minute())
            && test(1, now.hour())
            && test(3, now.month() as u8)
            && if self.use_or { dom || dow } else { dom && dow }
    }
}
#[test]
fn standard_calendar() {
    let t = OffsetDateTime::from_unix_timestamp(1704067200).unwrap(); // Mon Jan 1, 2024
    for s in [
        "*/15 0-6 * JAN MON-FRI",
        "0 0 2 * 1",
        "0,5 0 1 JAN,MAR 0",
        "0 0 * * 1",
    ] {
        assert!(Cron::parse(s).unwrap().matches(t), "{s}")
    }
    for s in ["5 * * * *", "* * * * 7", "* * 2 * *", "*/5 * * feb *"] {
        assert!(!Cron::parse(s).unwrap().matches(t))
    }
    for s in [
        "*/0 * * * *",
        "a * * * *",
        "* * * *",
        "70 1 * * *",
        "* * 1 13 *",
        "1 1 * * 8",
        "1 1 * * 4-2",
    ] {
        assert!(Cron::parse(s).is_none())
    }
    let sun = t - time::Duration::days(1);
    assert!(Cron::parse("0 0 * * 7").unwrap().matches(sun));
}
