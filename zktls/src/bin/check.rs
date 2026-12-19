#[path = "../leaf.rs"]
mod leaf;

fn frame(bytes: &[u8]) -> Vec<u8> {
    let mut input = (bytes.len() as u64).to_le_bytes().to_vec();
    input.extend_from_slice(bytes);
    input.resize(8 + bytes.len().div_ceil(8) * 8, 0);
    input
}

/// The audit's prepared input: answer-key frame, signed replies, request plan.
fn audit_frames(path: &str) -> Vec<Vec<u8>> {
    let bytes = std::fs::read(path).unwrap();
    let (mut out, mut at) = (Vec::new(), 0);
    while at < bytes.len() {
        let len = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
        out.push(bytes[at + 8..at + 8 + len].to_vec());
        at += 8 + len.div_ceil(8) * 8;
    }
    out
}

fn leaves(out: &str, jobs: usize, per_leaf: usize, audit: &[Vec<u8>], presentations: &[String]) {
    let mut prev = [0u8; 32];
    for (i, start) in (0..jobs).step_by(per_leaf).enumerate() {
        let count = per_leaf.min(jobs - start);
        let mut f = b"ASLEAF03".to_vec();
        f.extend_from_slice(&(start as u32).to_le_bytes());
        f.extend_from_slice(&(count as u32).to_le_bytes());
        f.extend_from_slice(&prev);
        let ps = (start..start + count).map(|j| std::fs::read(&presentations[j % presentations.len()]).unwrap());
        for blob in ps.chain([audit[0].clone(), audit[2].clone()]) {
            f.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            f.extend_from_slice(&blob);
        }
        let publics = leaf::run_leaf(&f).expect("leaf rejected");
        for (k, w) in publics[10..18].iter().enumerate() {
            prev[4 * k..4 * k + 4].copy_from_slice(&w.to_le_bytes());
        }
        let bytes: Vec<u8> = publics.iter().flat_map(|w| w.to_le_bytes()).collect();
        std::fs::write(format!("{out}/leaf{i:05}.in"), frame(&f)).unwrap();
        std::fs::write(format!("{out}/leaf{i:05}.publics"), bytes).unwrap();
    }
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [mode, out, jobs, per_leaf, audit, presentations @ ..] = args.as_slice() {
        if mode == "leaves" {
            return leaves(out, jobs.parse().unwrap(), per_leaf.parse().unwrap(), &audit_frames(audit), presentations);
        }
    }
    let [out, audit, presentations @ ..] = args.as_slice() else {
        panic!("usage: check OUT_DIR AUDIT_INPUT PRESENTATION... | check leaves OUT_DIR JOBS PER_LEAF AUDIT_INPUT PRESENTATION...");
    };
    let audit = audit_frames(audit);
    let mut batch = b"ASMOON01".to_vec();
    batch.extend_from_slice(&(presentations.len() as u32).to_le_bytes());
    for path in presentations {
        let bytes = std::fs::read(path).unwrap();
        batch.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        batch.extend_from_slice(&bytes);
    }
    let journal = antseed_zktls_check::run_moonshot_reference(&batch, &antseed_zktls_check::PASS1_REQUESTS, &audit[0], &audit[2])
        .expect("batch rejected");
    let input = [frame(&batch), frame(&audit[0]), frame(&audit[2])].concat();
    std::fs::write(format!("{out}/input.bin"), input).unwrap();
    std::fs::write(format!("{out}/journal.bin"), journal).unwrap();
}
