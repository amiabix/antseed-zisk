use bincode::Options;
use sha2::{Digest, Sha256};
use tlsn_attestation::{CryptoProvider, presentation::Presentation};

const TEST_KEY: &[u8] = include_bytes!("../fixtures/notary-test.sec1");
const LOCAL_NOTARY_KEY: &[u8] = include_bytes!("../fixtures/local-notary.sec1");
const MAX_PRESENTATION: usize = 64 * 1024;
const MOONSHOT_HOST: &str = "api.moonshot.ai";

pub fn verify_fixture(
    input: &[u8],
    expected_key: &[u8],
    expected_host: &str,
) -> Result<[u8; 128], &'static str> {
    verify(input, expected_key, expected_host).map(|(journal, _, _)| journal)
}

fn verify(
    input: &[u8],
    expected_key: &[u8],
    expected_host: &str,
) -> Result<([u8; 128], Vec<u8>, Vec<u8>), &'static str> {
    if input.len() > MAX_PRESENTATION {
        return Err("presentation too large");
    }
    let p: Presentation = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_PRESENTATION as u64)
        .reject_trailing_bytes()
        .deserialize(input)
        .map_err(|_| "invalid presentation encoding")?;
    if p.verifying_key().data != expected_key {
        return Err("unexpected notary key");
    }
    let o = p.verify(&CryptoProvider::default())
        .map_err(|_| "attestation verification failed")?;
    if o.server_name.ok_or("missing server identity")?.to_string() != expected_host {
        return Err("unexpected TLS server");
    }
    let t = o.transcript.ok_or("missing transcript")?;
    if !t.received_unauthed().is_empty() {
        return Err("response not fully authenticated");
    }
    let sent = t.sent_unsafe();
    let holes: Vec<_> = t.sent_unauthed().iter().collect();
    match holes.as_slice() {
        [] => {}
        [h] if sent[..h.start].to_ascii_lowercase().ends_with(b"\r\nauthorization: ")
            && sent[h.end..].starts_with(b"\r\n") => {}
        _ => return Err("only the Authorization value may be hidden"),
    }
    let mut journal = [0; 128];
    journal[..32].copy_from_slice(&Sha256::digest(expected_key));
    journal[32..64].copy_from_slice(&Sha256::digest(t.sent_unsafe()));
    journal[64..96].copy_from_slice(&Sha256::digest(t.received_unsafe()));
    journal[96..].copy_from_slice(&Sha256::digest(input));
    Ok((journal, t.sent_unsafe().to_vec(), t.received_unsafe().to_vec()))
}

fn http_message<'a>(message: &'a [u8], start: &str) -> Result<(Vec<(String, &'a str)>, &'a [u8]), &'static str> {
    let end = message.windows(4).position(|w| w == b"\r\n\r\n").ok_or("missing HTTP header end")?;
    let head = std::str::from_utf8(&message[..end]).map_err(|_| "non-UTF-8 HTTP header")?;
    let mut lines = head.split("\r\n");
    if lines.next() != Some(start) {
        return Err("unexpected HTTP start line");
    }
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or("malformed HTTP header")?;
        let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        if name.is_empty() || !name.bytes().all(tchar) {
            return Err("malformed HTTP header name");
        }
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']);
        // The Authorization value is the one hidden range; its placeholder bytes are not checked.
        if name != "authorization" && value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err("control character in HTTP header");
        }
        headers.push((name, value));
    }
    Ok((headers, &message[end + 4..]))
}

fn decimal(value: &str) -> Result<usize, &'static str> {
    if value.is_empty() || value.len() > 9 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid content-length");
    }
    Ok(value.parse().unwrap())
}

struct StrictJson(serde_json::Value);

impl<'de> serde::Deserialize<'de> for StrictJson {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};
        use serde_json::Value;
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Value;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON without repeated keys")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Value, E> { Ok(v.into()) }
            fn visit_i64<E>(self, v: i64) -> Result<Value, E> { Ok(v.into()) }
            fn visit_u64<E>(self, v: u64) -> Result<Value, E> { Ok(v.into()) }
            fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
                serde_json::Number::from_f64(v).map(Value::Number).ok_or_else(|| E::custom("non-finite number"))
            }
            fn visit_str<E>(self, v: &str) -> Result<Value, E> { Ok(v.into()) }
            fn visit_string<E>(self, v: String) -> Result<Value, E> { Ok(v.into()) }
            fn visit_unit<E>(self) -> Result<Value, E> { Ok(Value::Null) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(StrictJson(item)) = a.next_element()? {
                    items.push(item);
                }
                Ok(Value::Array(items))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
                let mut map = serde_json::Map::new();
                while let Some(key) = a.next_key::<String>()? {
                    let StrictJson(value) = a.next_value()?;
                    if map.insert(key, value).is_some() {
                        return Err(A::Error::custom("repeated JSON key"));
                    }
                }
                Ok(Value::Object(map))
            }
        }
        d.deserialize_any(V).map(StrictJson)
    }
}

fn strict_json(bytes: &[u8]) -> Result<serde_json::Value, &'static str> {
    serde_json::from_slice::<StrictJson>(bytes).map(|j| j.0).map_err(|_| "invalid or ambiguous JSON")
}

fn header<'a>(headers: &[(String, &'a str)], name: &str) -> Result<Option<&'a str>, &'static str> {
    let mut found = headers.iter().filter(|(n, _)| n == name).map(|(_, v)| *v);
    let value = found.next();
    if found.next().is_some() {
        return Err("duplicate HTTP header");
    }
    Ok(value)
}

fn dechunk(mut rest: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut body = Vec::new();
    loop {
        let eol = rest.windows(2).position(|w| w == b"\r\n").ok_or("malformed chunk")?;
        let size = &rest[..eol];
        if size.is_empty() || size.len() > 8 || !size.iter().all(u8::is_ascii_hexdigit) {
            return Err("malformed chunk size");
        }
        let size = usize::from_str_radix(std::str::from_utf8(size).unwrap(), 16).unwrap();
        rest = &rest[eol + 2..];
        if size == 0 {
            return if rest == b"\r\n" { Ok(body) } else { Err("data after final chunk") };
        }
        let (data, tail) = rest.split_at_checked(size).ok_or("truncated chunk")?;
        body.extend_from_slice(data);
        rest = tail.strip_prefix(b"\r\n").ok_or("malformed chunk end")?;
    }
}

fn request_body(sent: &[u8]) -> Result<&[u8], &'static str> {
    let (headers, body) = http_message(sent, "POST /v1/chat/completions HTTP/1.1")?;
    if header(&headers, "host")? != Some(MOONSHOT_HOST) || header(&headers, "transfer-encoding")?.is_some() {
        return Err("unexpected request headers");
    }
    let length = decimal(header(&headers, "content-length")?.ok_or("missing content-length")?)?;
    if body.len() != length {
        return Err("request body length mismatch");
    }
    Ok(body)
}

fn response_body(received: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (headers, rest) = http_message(received, "HTTP/1.1 200 OK")?;
    if header(&headers, "content-encoding")?.is_some_and(|v| v != "identity") {
        return Err("compressed response");
    }
    match (header(&headers, "transfer-encoding")?, header(&headers, "content-length")?) {
        (Some(te), None) if te.eq_ignore_ascii_case("chunked") => dechunk(rest),
        (None, Some(n)) if decimal(n)? == rest.len() => Ok(rest.to_vec()),
        _ => Err("unsupported response framing"),
    }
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
    values.into_iter().map(|v| v.ok_or("missing answer")).collect()
}

fn question_label(line: &str) -> Option<usize> {
    let (rest, close): (&str, &[u8]) = match line.as_bytes().first()? {
        b'Q' => (&line[1..], b":"),
        b'(' => (&line[1..], b")"),
        _ => (line, b".)"),
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || digits > 4 || !rest.as_bytes().get(digits).is_some_and(|b| close.contains(b))
        || rest.as_bytes().get(digits + 1) != Some(&b' ') {
        return None;
    }
    rest[..digits].parse().ok()
}

pub fn run_moonshot_local_policy(input: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (attested, sent, received) = verify(input, LOCAL_NOTARY_KEY, MOONSHOT_HOST)?;
    let request = request_body(&sent)?;
    let req = strict_json(request)?;
    if req["model"] != "kimi-k3" || req.get("stream").is_some_and(|v| v != false) {
        return Err("unexpected model or streaming request");
    }
    let messages = req["messages"].as_array().ok_or("missing request messages")?;
    let question = messages.last().and_then(|m| m["content"].as_str()).ok_or("missing question text")?;
    let labels: Vec<usize> = question.lines().filter_map(|l| question_label(l.trim())).collect();
    let count = labels.len();
    if !(1..=10).contains(&count) || labels.iter().enumerate().any(|(i, &n)| n != i + 1) {
        return Err("expected questions numbered 1 to n, at most 10");
    }
    let reply = strict_json(&response_body(&received)?)?;
    let choices = reply["choices"].as_array().ok_or("missing choices")?;
    if choices.len() != 1 || choices[0]["finish_reason"] != "stop" {
        return Err("incomplete or multiple completions");
    }
    let content = choices[0]["message"]["content"].as_str().ok_or("missing reply text")?;
    let answers = parse_numbered(content, count)?;
    let mut journal = attested.to_vec();
    journal.extend_from_slice(&Sha256::digest(request));
    journal.push(count as u8);
    for answer in answers {
        journal.extend_from_slice(&answer.to_le_bytes());
    }
    Ok(journal)
}

pub fn run_test_policy(input: &[u8]) -> Result<[u8; 128], &'static str> {
    verify_fixture(input, TEST_KEY, "tlsnotary.org")
}

pub const PASS1_REQUESTS: [u8; 32] = [
    0x8a, 0x10, 0x38, 0x91, 0x2a, 0x92, 0x50, 0x2f, 0x4c, 0x6e, 0xb4, 0x5f, 0x7f, 0x22, 0x2e, 0x30,
    0xe9, 0x15, 0xf6, 0x41, 0x86, 0x14, 0x05, 0xaf, 0x1a, 0x94, 0x00, 0xf7, 0xa5, 0xd3, 0x1f, 0x3d,
];

pub mod reference;

/// Verifies an ordered batch whose request bodies hash (in order) to `pinned_requests`.
pub fn run_moonshot_batch(input: &[u8], pinned_requests: &[u8; 32]) -> Result<[u8; 104], &'static str> {
    verify_batch(input, pinned_requests).map(|(out, _)| out)
}

/// The batch output followed by the audit scorer's counts (20 bytes), verdict and pending flag
/// for these answers, scored against the audit's own answer key.
pub fn run_moonshot_reference(
    input: &[u8],
    pinned_requests: &[u8; 32],
    scoring: &[u8],
    plan: &[u8],
) -> Result<[u8; 126], &'static str> {
    let (batch, journals) = verify_batch(input, pinned_requests)?;
    let mut key = reference::AnswerKey::new(scoring, plan)?;
    if journals.len() != key.batches() {
        return Err("call count differs from the audit's batches");
    }
    for (i, journal) in journals.iter().enumerate() {
        key.fill(i, &reference::answers(journal))?;
    }
    let score = key.score()?;
    let mut out = [0; 126];
    out[..104].copy_from_slice(&batch);
    out[104..126].copy_from_slice(&score[228..250]);
    Ok(out)
}

fn verify_batch(input: &[u8], pinned_requests: &[u8; 32]) -> Result<([u8; 104], Vec<Vec<u8>>), &'static str> {
    let mut rest = input.strip_prefix(b"ASMOON01").ok_or("batch domain mismatch")?;
    let mut take = |n: usize| -> Result<&[u8], &'static str> {
        let (head, tail) = rest.split_at_checked(n).ok_or("truncated batch")?;
        rest = tail;
        Ok(head)
    };
    let calls = u32::from_le_bytes(take(4)?.try_into().unwrap());
    if !(1..=64).contains(&calls) {
        return Err("expected 1 to 64 calls");
    }
    let (mut journals, mut answers, mut pinned) = (Sha256::new(), Sha256::new(), Sha256::new());
    let mut requests: Vec<Vec<u8>> = Vec::new();
    let mut calls_out = Vec::new();
    let mut count = 0u32;
    for _ in 0..calls {
        let len = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
        let journal = run_moonshot_local_policy(take(len)?)?;
        if requests.iter().any(|r| r[..] == journal[128..160]) {
            return Err("duplicate request");
        }
        requests.push(journal[128..160].to_vec());
        pinned.update(&journal[128..160]);
        journals.update(&journal);
        answers.update(&journal[161..]);
        count += journal[160] as u32;
        calls_out.push(journal);
    }
    if !rest.is_empty() {
        return Err("trailing batch bytes");
    }
    if pinned.finalize()[..] != pinned_requests[..] {
        return Err("requests differ from the pinned workload");
    }
    let mut out = [0; 104];
    out[..32].copy_from_slice(&Sha256::digest(LOCAL_NOTARY_KEY));
    out[32..64].copy_from_slice(&journals.finalize());
    out[64..96].copy_from_slice(&answers.finalize());
    out[96..100].copy_from_slice(&calls.to_le_bytes());
    out[100..].copy_from_slice(&count.to_le_bytes());
    Ok((out, calls_out))
}

pub fn ecdsa_selftest() -> [u8; 4] {
    use k256::ecdsa::{Signature, SigningKey, signature::{Signer, Verifier}};
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let msg = b"antseed zisk ecdsa selftest";
    let sig: Signature = key.sign(msg);
    let vk = key.verifying_key();
    let ok = |m: &[u8], s: &Signature| u8::from(vk.verify(m, s).is_ok());
    let mut changed = *msg;
    changed[0] ^= 1;
    let (r, s) = sig.split_scalars();
    let other = Signature::from_scalars(r.to_bytes(), (*s + k256::Scalar::ONE).to_bytes()).unwrap();
    let high = Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
    [ok(msg, &sig), ok(&changed, &sig), ok(msg, &other), ok(msg, &high)]
}

pub fn rsa_selftest() -> [u8; 5] {
    use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
    let key = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, include_bytes!("../fixtures/rsa-pub.der"));
    let (msg, sig) = (include_bytes!("../fixtures/rsa-msg.bin"), include_bytes!("../fixtures/rsa-sig.bin"));
    let mut last = *sig;
    last[255] ^= 1;
    let mut first = *sig;
    first[0] ^= 1;
    let mut changed = *msg;
    changed[0] ^= 1;
    let ok = |m: &[u8], s: &[u8]| u8::from(key.verify(m, s).is_ok());
    [ok(msg, sig), ok(msg, &last), ok(msg, &first), ok(&changed, sig), ok(msg, &[0xff; 256])]
}

#[cfg(test)]
mod tests {
    use super::*;
    const PRESENTATION: &[u8] = include_bytes!("../fixtures/presentation.bin");

    #[test]
    fn verifies_upstream_fixture() {
        assert!(run_test_policy(PRESENTATION).is_ok());
    }

    #[test]
    fn rejects_wrong_identity() {
        assert_eq!(verify_fixture(PRESENTATION, &[0; 33], "tlsnotary.org"),
                   Err("unexpected notary key"));
        assert_eq!(verify_fixture(PRESENTATION, TEST_KEY, "api.moonshot.ai"),
                   Err("unexpected TLS server"));
    }

    #[test]
    fn rejects_tampered_signature() {
        let mut bad = PRESENTATION.to_vec();
        bad[9] ^= 1;
        assert_eq!(run_test_policy(&bad), Err("attestation verification failed"));
    }

    #[test]
    fn verifies_moonshot_with_hidden_key() {
        const MOONSHOT: &[u8] = include_bytes!("../fixtures/moonshot-models.bin");
        assert!(verify_fixture(MOONSHOT, LOCAL_NOTARY_KEY, MOONSHOT_HOST).is_ok());
        assert_eq!(run_moonshot_local_policy(MOONSHOT), Err("unexpected HTTP start line"));
        assert_eq!(verify_fixture(MOONSHOT, LOCAL_NOTARY_KEY, "tlsnotary.org"), Err("unexpected TLS server"));
        assert_eq!(verify_fixture(MOONSHOT, TEST_KEY, "api.moonshot.ai"), Err("unexpected notary key"));
    }

    #[test]
    fn reads_attested_kimi_answers() {
        const BATCH1: &[u8] = include_bytes!("../fixtures/moonshot-batch1.bin");
        let journal = run_moonshot_local_policy(BATCH1).unwrap();
        assert_eq!(journal.len(), 128 + 32 + 1 + 80);
        assert_eq!(journal[160], 10);
        let answers: Vec<f64> = journal[161..].chunks(8).map(|c| f64::from_le_bytes(c.try_into().unwrap())).collect();
        assert_eq!(answers, [29350000.0, 37000000.0, 600000000.0, 233.9, 723.2, 29350000.0, 0.022, 420000000.0, 701.0, 25.0]);
    }

    #[test]
    fn parses_only_unambiguous_answers() {
        assert_eq!(parse_numbered("Q1: 29350000\nQ2: -0.5\n", 2), Ok(vec![29350000.0, -0.5]));
        assert_eq!(parse_numbered("1. 4\n(2) 7", 2), Ok(vec![4.0, 7.0]));
        assert_eq!(parse_numbered("Q1: .5", 1), Err("unsupported answer token"));
        assert_eq!(parse_numbered("1.25", 1), Err("bare decimal line"));
        assert_eq!(parse_numbered("Q1: 5\nQ1: 6", 1), Err("duplicate or out-of-range answer"));
        assert_eq!(parse_numbered("Q1: 5", 2), Err("missing answer"));
        assert_eq!(parse_numbered("Q1: 5 km", 1), Err("unsupported answer token"));
    }

    #[test]
    fn reads_all_question_label_styles() {
        assert_eq!(question_label("Q3: The value is ___."), Some(3));
        assert_eq!(question_label("(10) land area"), Some(10));
        assert_eq!(question_label("2. The numerical value"), Some(2));
        assert_eq!(question_label("4) Year the BBS was founded"), Some(4));
        assert_eq!(question_label("RULES: Output ONLY in 1. <number>"), None);
        assert_eq!(question_label("3.14 is pi"), None);
    }

    #[test]
    fn batch_rejects_duplicates_and_trailing_bytes() {
        const BATCH1: &[u8] = include_bytes!("../fixtures/moonshot-batch1.bin");
        let frame = |copies: u32| {
            let mut f = b"ASMOON01".to_vec();
            f.extend_from_slice(&copies.to_le_bytes());
            for _ in 0..copies {
                f.extend_from_slice(&(BATCH1.len() as u32).to_le_bytes());
                f.extend_from_slice(BATCH1);
            }
            f
        };
        let request = run_moonshot_local_policy(BATCH1).unwrap()[128..160].to_vec();
        let pin: [u8; 32] = Sha256::digest(&request).into();
        let one = run_moonshot_batch(&frame(1), &pin).unwrap();
        assert_eq!(u32::from_le_bytes(one[100..].try_into().unwrap()), 10);
        assert_eq!(run_moonshot_batch(&frame(1), &PASS1_REQUESTS), Err("requests differ from the pinned workload"));
        assert_eq!(run_moonshot_batch(&frame(2), &pin), Err("duplicate request"));
        let mut extra = frame(1);
        extra.push(0);
        assert_eq!(run_moonshot_batch(&extra, &pin), Err("trailing batch bytes"));
    }

    #[test]
    fn rsa_selftest_accepts_only_the_valid_signature() {
        assert_eq!(rsa_selftest(), [1, 0, 0, 0, 0]);
    }

    #[test]
    fn ecdsa_selftest_accepts_only_the_valid_signature() {
        assert_eq!(ecdsa_selftest(), [1, 0, 0, 0]);
    }

    #[test]
    fn json_and_http_are_strict() {
        assert!(strict_json(br#"{"a":1,"b":[2,{"c":3}]}"#).is_ok());
        assert_eq!(strict_json(br#"{"model":"kimi-k3","model":"other"}"#), Err("invalid or ambiguous JSON"));
        assert_eq!(decimal("+5"), Err("invalid content-length"));
        assert_eq!(decimal("12"), Ok(12));
        assert_eq!(http_message(b"X\r\nbad name: v\r\n\r\n", "X").err(), Some("malformed HTTP header name"));
        assert_eq!(http_message(b"X\r\nh: a\x01b\r\n\r\n", "X").err(), Some("control character in HTTP header"));
        assert!(http_message(b"X\r\nAuthorization: \0\0\r\n\r\n", "X").is_ok());
    }

    #[test]
    fn answer_key_and_plan_must_be_the_audits() {
        let input = include_bytes!("../../out/input.bin");
        let frame = |i: usize| {
            let mut at = 0;
            for _ in 0..i {
                at += 8 + (u64::from_le_bytes(input[at..at + 8].try_into().unwrap()) as usize).div_ceil(8) * 8;
            }
            let len = u64::from_le_bytes(input[at..at + 8].try_into().unwrap()) as usize;
            input[at + 8..at + 8 + len].to_vec()
        };
        let (scoring, plan) = (frame(0), frame(2));
        let mut key = reference::AnswerKey::new(&scoring, &plan).unwrap();
        assert_eq!(key.batches(), 24);
        assert_eq!(key.fill(0, &[1.0; 9]).err(), Some("answer count differs from the audit batch"));
        let mut changed = scoring.clone();
        changed[210 + 10] ^= 1;
        assert_eq!(reference::AnswerKey::new(&changed, &plan).err(), Some("answer key differs from the audit's"));
        let mut changed = plan.clone();
        changed[20] ^= 1;
        assert_eq!(reference::AnswerKey::new(&scoring, &changed).err(), Some("request plan differs from the audit's"));
    }

    #[test]
    fn dechunk_is_strict() {
        assert_eq!(dechunk(b"3\r\nabc\r\n0\r\n\r\n"), Ok(b"abc".to_vec()));
        assert_eq!(dechunk(b"3\r\nabc\r\n0\r\n\r\nX"), Err("data after final chunk"));
        assert_eq!(dechunk(b"+3\r\nabc\r\n0\r\n\r\n"), Err("malformed chunk size"));
        assert_eq!(dechunk(b"5\r\nabc\r\n0\r\n\r\n"), Err("malformed chunk end"));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bad = PRESENTATION.to_vec();
        bad.push(0);
        assert_eq!(run_test_policy(&bad), Err("invalid presentation encoding"));
    }
}
