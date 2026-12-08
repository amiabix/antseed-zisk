pub type Sha256 = fn(&[u8]) -> [u8; 32];

const DOMAIN: &[u8; 8] = b"ASKBF001";
const META: usize = 196;
const HEADER: usize = 210;
const PROBE: usize = 42;
const SAME: u8 = 1;
const DIFF: u8 = 2;
const UNDETERMINED: u8 = 3;

const LANCZOS: [f64; 9] = [
    0.99999999999980993, 676.5203681218851, -1259.1392167224028,
    771.32342877765313, -176.61502916214059, 12.507343278686905,
    -0.13857109526572012, 9.9843695780195716e-6, 1.5056327351493116e-7,
];

fn log_gamma(x: f64) -> f64 {
    if x < 0.5 {
        return libm::log(std::f64::consts::PI / libm::sin(std::f64::consts::PI * x))
            - log_gamma(1.0 - x);
    }
    let z = x - 1.0;
    let mut sum = LANCZOS[0];
    for (i, c) in LANCZOS.iter().enumerate().skip(1) {
        sum += c / (z + i as f64);
    }
    let t = z + 7.0 + 0.5;
    0.5 * libm::log(2.0 * std::f64::consts::PI) + (z + 0.5) * libm::log(t) - t
        + libm::log(sum)
}

fn floor_min(x: f64) -> f64 {
    if x.abs() < 1e-300 { 1e-300 } else { x }
}

fn beta_cf(a: f64, b: f64, x: f64) -> Option<f64> {
    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 / floor_min(1.0 - (qab * x) / qap);
    let mut h = d;
    for m in 1..=300 {
        let m = m as f64;
        let m2 = 2.0 * m;
        let aa = (m * (b - m) * x) / ((qam + m2) * (a + m2));
        d = 1.0 / floor_min(1.0 + aa * d);
        c = floor_min(1.0 + aa / c);
        h *= d * c;
        let aa = (-(a + m) * (qab + m) * x) / ((a + m2) * (qap + m2));
        d = 1.0 / floor_min(1.0 + aa * d);
        c = floor_min(1.0 + aa / c);
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < 3e-14 { return Some(h); }
    }
    None
}

fn inc_beta(a: f64, b: f64, log_beta: f64, x: f64) -> Option<f64> {
    let front = libm::exp(a * libm::log(x) + b * libm::log(1.0 - x) - log_beta);
    if x < (a + 1.0) / (a + b + 2.0) {
        Some(front * beta_cf(a, b, x)? / a)
    } else {
        Some(1.0 - front * beta_cf(b, a, 1.0 - x)? / b)
    }
}

fn cp99(k: u32, n: u32) -> Option<f64> {
    if k == n { return Some(1.0); }
    let mut lo = 0.0;
    let mut hi = 1.0;
    let (a, b) = ((k + 1) as f64, (n - k) as f64);
    let log_beta = log_gamma(a) + log_gamma(b) - log_gamma(a + b);
    for _ in 0..200 {
        let mid = (lo + hi) / 2.0;
        if inc_beta(a, b, log_beta, mid)? < 0.99 { lo = mid; }
        else { hi = mid; }
        if hi - lo < 1e-15 { break; }
    }
    Some((lo + hi) / 2.0)
}

fn tail(k: u32, n: u32, p: f64) -> f64 {
    if k == 0 || p == 1.0 { return 1.0; }
    if p == 0.0 { return 0.0; }
    let lp = libm::log(p);
    let lq = libm::log(1.0 - p);
    let lf: Vec<f64> = (0..=n).map(|j| log_gamma((j + 1) as f64)).collect();
    let terms: Vec<_> = (k..=n).map(|i| {
        lf[n as usize] - lf[i as usize] - lf[(n - i) as usize]
            + i as f64 * lp + (n - i) as f64 * lq
    }).collect();
    let max = terms.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let acc = terms.iter().fold(0.0, |sum, term| sum + libm::exp(term - max));
    (libm::exp(max) * acc).clamp(0.0, 1.0)
}

fn u32_at(input: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(input[offset..offset + 4].try_into().unwrap())
}

fn f64_at(input: &[u8], offset: usize) -> f64 {
    f64::from_le_bytes(input[offset..offset + 8].try_into().unwrap())
}

fn score(row: &[u8]) -> Result<Option<bool>, &'static str> {
    let flags = row[0];
    let mode = row[1];
    let answer = f64_at(row, 2);
    let consensus = f64_at(row, 10);
    let tolerance = f64_at(row, 18);
    let min = f64_at(row, 26);
    let max = f64_at(row, 34);
    if flags & !3 != 0 || mode > 1 || !consensus.is_finite() || !tolerance.is_finite()
        || tolerance < 0.0 || (flags & 1 == 0 && answer.to_bits() != 0)
        || (flags & 2 == 0 && (min.to_bits() != 0 || max.to_bits() != 0))
        || (flags & 2 != 0 && (!min.is_finite() || !max.is_finite() || min > max))
    { return Err("invalid probe"); }
    if flags & 1 == 0 || !answer.is_finite() || (flags & 2 != 0 && (answer < min || answer > max)) {
        return Ok(None);
    }
    let threshold = if mode == 0 { tolerance } else { consensus.abs() * tolerance };
    Ok(Some((answer - consensus).abs() <= threshold))
}

pub fn run(input: &[u8], sha256: Sha256) -> Result<[u8; 256], &'static str> {
    if input.len() < HEADER || &input[..8] != DOMAIN {
        return Err("bad header");
    }
    let self_misses = u32_at(input, META);
    let self_total = u32_at(input, META + 4);
    let n = u32_at(input, META + 8);
    let strict_coverage = input[META + 12];
    let extension = input[META + 13];
    if n == 0 || n > 500 || self_total == 0 || self_total > 100_000 || self_misses > self_total
        || strict_coverage > 1 || extension > 1 || input.len() != HEADER + n as usize * PROBE {
        return Err("invalid counts or policy");
    }
    let (mut scored, mut misses) = (0u32, 0u32);
    for row in input[HEADER..].chunks_exact(PROBE) {
        if let Some(matched) = score(row)? {
            scored += 1;
            misses += u32::from(!matched);
        }
    }
    let mut verdict = UNDETERMINED;
    let mut pending = false;
    if scored > 0 && scored * 2 >= n {
        let p = tail(misses, scored, cp99(self_misses, self_total).ok_or("CP convergence")?);
        if !p.is_finite() { return Err("non-finite statistic"); }
        for threshold in [0.05, 0.005, 0.2, 1e-6] {
            if (p - threshold).abs() < 1e-11 { return Err("ambiguous statistical boundary"); }
        }
        pending = extension == 1 && (0.005..0.2).contains(&p);
        if p >= 0.05 {
            verdict = SAME;
        } else if scored * 5 >= n * 4 || (strict_coverage == 1 && p <= 1e-6 && scored >= 50) {
            verdict = DIFF;
        }
    }
    let mut journal = [0u8; 256];
    journal[..META].copy_from_slice(&input[..META]);
    journal[META..META + 32].copy_from_slice(&sha256(input));
    for (i, field) in [self_misses, self_total, n, misses, scored].iter().enumerate() {
        let at = 228 + 4 * i;
        journal[at..at + 4].copy_from_slice(&field.to_le_bytes());
    }
    journal[248] = verdict;
    journal[249] = u8::from(pending);
    Ok(journal)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn published_stats() {
        let p0 = cp99(10, 160).unwrap();
        assert!((p0 - 0.12193810970861074).abs() < 1e-12);
        assert!((tail(16, 160, p0) - 0.8335036264209081).abs() < 1e-11);
    }

    #[test]
    fn missing_and_range_are_unscored() {
        let mut row = [0; PROBE];
        assert_eq!(score(&row), Ok(None));
        row[0] = 3;
        row[2..10].copy_from_slice(&4.0f64.to_le_bytes());
        row[34..42].copy_from_slice(&2.0f64.to_le_bytes());
        assert_eq!(score(&row), Ok(None));
        row[0] = 1;
        assert!(score(&row).is_err());
        row[34..42].fill(0);
        assert_eq!(score(&row), Ok(Some(false)));
    }
}

pub fn bind_audit(
    journal: &mut [u8; 256],
    envelope_digest: &[u8; 32],
    plan_digest: &[u8; 32],
    count: u16,
    sha256: Sha256,
) {
    let mut preimage = b"ANTSEED-ZISK-VERIFIED-PARSED-2".to_vec();
    preimage.extend_from_slice(&journal[196..228]);
    preimage.extend_from_slice(envelope_digest);
    preimage.extend_from_slice(plan_digest);
    journal[196..228].copy_from_slice(&sha256(&preimage));
    journal[250..252].copy_from_slice(&count.to_le_bytes());
    journal[252] = 2;
}
