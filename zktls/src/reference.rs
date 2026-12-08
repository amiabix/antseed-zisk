use sha2::{Digest, Sha256};

const HEADER: usize = 210;
const PROBE: usize = 42;

/// Same pins as the audit guest (`guest/src/bound.rs`): the answer key with answers cleared,
/// and the audit's request plan.
const ANSWER_KEY_SHA256: [u8; 32] = [
    0x3f, 0x66, 0x30, 0x8a, 0xa1, 0xd0, 0x6f, 0xbc, 0xb1, 0xaa, 0x88, 0xa0, 0x08, 0x30, 0xe9, 0xd0,
    0x76, 0xcd, 0x1b, 0xc9, 0x09, 0x09, 0xca, 0xcb, 0xc9, 0x9b, 0x4c, 0x80, 0x58, 0xa7, 0xfd, 0xe2,
];
const REQUEST_PLAN_SHA256: [u8; 32] = [
    0x61, 0xb3, 0x34, 0x52, 0x50, 0x42, 0x67, 0x7d, 0xc6, 0x48, 0xc0, 0xcd, 0xaf, 0x57, 0x97, 0xc6,
    0xc1, 0xce, 0xc8, 0x36, 0x82, 0xb4, 0xe2, 0x17, 0x46, 0x24, 0xe9, 0xf7, 0x33, 0x45, 0xd6, 0xc4,
];

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub struct AnswerKey {
    frame: Vec<u8>,
    batches: Vec<Vec<usize>>,
}

impl AnswerKey {
    pub fn new(scoring: &[u8], plan: &[u8]) -> Result<Self, &'static str> {
        if scoring.len() < HEADER || (scoring.len() - HEADER) % PROBE != 0 {
            return Err("invalid answer key frame");
        }
        let mut frame = scoring.to_vec();
        for row in frame[HEADER..].chunks_exact_mut(PROBE) {
            row[0] &= !1;
            row[2..10].fill(0);
        }
        if sha256(&frame) != ANSWER_KEY_SHA256 {
            return Err("answer key differs from the audit's");
        }
        if sha256(plan) != REQUEST_PLAN_SHA256 {
            return Err("request plan differs from the audit's");
        }
        let body = plan.strip_prefix(b"ASBOUND1").ok_or("plan domain mismatch")?;
        let mut at = 0;
        let u32_be = |at: &mut usize| -> Result<u32, &'static str> {
            let word = body.get(*at..*at + 4).ok_or("truncated plan")?;
            *at += 4;
            Ok(u32::from_be_bytes(word.try_into().unwrap()))
        };
        let mut batches = Vec::new();
        for _ in 0..u32_be(&mut at)? {
            let count = u32_be(&mut at)?;
            batches.push((0..count).map(|_| u32_be(&mut at).map(|i| i as usize)).collect::<Result<Vec<_>, _>>()?);
            for _ in 0..2 {
                at += u32_be(&mut at)? as usize;
            }
        }
        if at != body.len() {
            return Err("malformed plan");
        }
        Ok(Self { frame, batches })
    }

    pub fn batches(&self) -> usize {
        self.batches.len()
    }

    pub fn fill(&mut self, batch: usize, answers: &[f64]) -> Result<(), &'static str> {
        let probes = self.batches.get(batch).ok_or("no such batch")?;
        if probes.len() != answers.len() {
            return Err("answer count differs from the audit batch");
        }
        for (&probe, answer) in probes.iter().zip(answers) {
            let at = HEADER + PROBE * probe;
            let row = self.frame.get_mut(at..at + PROBE).ok_or("probe out of range")?;
            if row[0] & 1 != 0 {
                return Err("probe answered twice");
            }
            row[0] |= 1;
            row[2..10].copy_from_slice(&answer.to_le_bytes());
        }
        Ok(())
    }

    /// The audit scorer's 256-byte result; bytes 228..248 are the counts, 248 the verdict.
    pub fn score(&self) -> Result<[u8; 256], &'static str> {
        antseed_kbf_core::run(&self.frame, sha256)
    }
}

pub fn answers(journal: &[u8]) -> Vec<f64> {
    journal[161..161 + 8 * journal[160] as usize]
        .chunks_exact(8)
        .map(|c| f64::from_le_bytes(c.try_into().unwrap()))
        .collect()
}
