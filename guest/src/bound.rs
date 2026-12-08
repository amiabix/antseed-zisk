use ziskos::zisklib::sha256;

const SCORING_HEADER: usize = 210;
const PROBE_BYTES: usize = 42;
const PINNED_REFERENCE_SHA256: &str = "3f66308aa1d06fbcb1aa88a00830e9d076cd1bc90909cacbc99b4c8058a7fde2";
const PINNED_REQUEST_PLAN_SHA256: &str = "61b334525042677dc648c0cdaf5797c6c1cec83682b4e2174624e9f73345d6c4";
const PINNED_ENVELOPE_SHA256: &str = "0dd2520adb25b8cf0c8da5e2afd55a73438f3c71315292827813ca2b6b962087";

fn digest_eq(d: &[u8; 32], expected: &str) -> bool {
    d.iter().enumerate().all(|(i, &b)| {
        const DIGITS: &[u8] = b"0123456789abcdef";
        expected.as_bytes()[2 * i] == DIGITS[(b >> 4) as usize]
            && expected.as_bytes()[2 * i + 1] == DIGITS[(b & 15) as usize]
    })
}

fn is_plain_number(text: &str) -> bool {
    let text = text.strip_prefix('-').unwrap_or(text);
    let (int, frac) = text.split_once('.').unwrap_or((text, "0"));
    !int.is_empty() && !frac.is_empty() && int.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit())
}

fn parse_numbered(text: &str, count: usize) -> Result<Vec<f64>, &'static str> {
    let mut values = vec![None; count];
    for raw in text.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let (prefix, terminator) = match raw.as_bytes()[0] {
            b'Q' => (&raw[1..], Some(b':')),
            b'(' => (&raw[1..], Some(b')')),
            _ => (raw, None),
        };
        let digits = prefix.bytes().take_while(u8::is_ascii_digit).count();
        let terminates = prefix.as_bytes().get(digits).copied();
        if digits == 0 || digits > 4 || match terminator {
            Some(strict) => terminates != Some(strict),
            None => !matches!(terminates, Some(b'.') | Some(b')')),
        } { return Err("unsupported answer label"); }
        if terminator.is_none() && terminates == Some(b'.')
            && prefix.as_bytes().get(digits + 1).is_some_and(u8::is_ascii_digit)
        { return Err("bare decimal line"); }
        let index = prefix[..digits].parse::<usize>().map_err(|_| "invalid index")?;
        if index == 0 || index > count || values[index - 1].is_some() {
            return Err("duplicate or out-of-range answer");
        }
        let answer = prefix[digits + 1..].trim();
        if !is_plain_number(answer) {
            return Err("unsupported answer token");
        }
        let answer = answer.parse::<f64>().map_err(|_| "invalid numeric answer")?;
        if !answer.is_finite() { return Err("nonfinite answer"); }
        values[index - 1] = Some(answer);
    }
    values.into_iter().map(|v| v.ok_or("missing answer in pinned complete fixture")).collect()
}

pub fn normalize_from_signed(
    supplied: &[u8],
    envelope_digest: &[u8; 32],
    plan: &[u8],
    plan_digest: &[u8; 32],
    exchanges: &[crate::auth::Exchange<'_>],
) -> Result<Vec<u8>, &'static str> {
    if supplied.len() < SCORING_HEADER || (supplied.len() - SCORING_HEADER) % PROBE_BYTES != 0 {
        return Err("invalid scoring frame");
    }
    if !digest_eq(envelope_digest, PINNED_ENVELOPE_SHA256) { return Err("wrong pinned signed replies"); }
    if !digest_eq(plan_digest, PINNED_REQUEST_PLAN_SHA256) { return Err("wrong pinned request plan"); }
    let mut canonical = supplied.to_vec();
    for probe in canonical[SCORING_HEADER..].chunks_exact_mut(PROBE_BYTES) {
        probe[0] &= !1;
        probe[2..10].fill(0);
    }
    if !digest_eq(&sha256(&canonical), PINNED_REFERENCE_SHA256) { return Err("wrong pinned reference parameters"); }
    let n = (supplied.len() - SCORING_HEADER) / PROBE_BYTES;
    let mut filled = vec![false; n];
    let mut rdr = crate::auth::Reader(plan);
    if rdr.take(8)? != b"ASBOUND1" || rdr.u32()? as usize != exchanges.len() {
        return Err("request count mismatch");
    }
    for exchange in exchanges {
        let count = rdr.u32()? as usize;
        if !(1..=10).contains(&count) { return Err("invalid signed batch size"); }
        let indices = (0..count).map(|_| rdr.u32().map(|i| i as usize)).collect::<Result<Vec<_>, _>>()?;
        if rdr.field()? != exchange.request {
            return Err("signed request is not the pinned audit request");
        }
        let _unused_test_completion = rdr.field()?;
        let response: serde_json::Value = serde_json::from_slice(exchange.response).map_err(|_| "invalid signed response JSON")?;
        let choices = response["choices"].as_array().ok_or("missing signed choices")?;
        if choices.len() != 1 || choices[0]["finish_reason"].as_str() != Some("stop") {
            return Err("unsupported signed completion or truncated response");
        }
        let content = choices[0]["message"]["content"].as_str().ok_or("missing signed reply text")?;
        for (i, answer) in indices.into_iter().zip(parse_numbered(content, count)?) {
            if i >= n || std::mem::replace(&mut filled[i], true) { return Err("duplicate or invalid probe index"); }
            let start = SCORING_HEADER + PROBE_BYTES * i;
            canonical[start] |= 1;
            canonical[start + 2..start + 10].copy_from_slice(&answer.to_le_bytes());
        }
    }
    if !rdr.0.is_empty() || filled.iter().any(|&ok| !ok) || canonical != supplied {
        return Err("signed answer mapping differs from requested fixture");
    }
    Ok(canonical)
}
