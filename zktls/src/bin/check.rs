fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [out, presentations @ ..] = args.as_slice() else {
        panic!("usage: check OUT_DIR PRESENTATION...");
    };
    let mut frame = b"ASMOON01".to_vec();
    frame.extend_from_slice(&(presentations.len() as u32).to_le_bytes());
    for path in presentations {
        let bytes = std::fs::read(path).unwrap();
        frame.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        frame.extend_from_slice(&bytes);
    }
    let journal = antseed_zktls_check::run_moonshot_batch(&frame, &antseed_zktls_check::PASS1_REQUESTS).expect("batch rejected");
    let mut input = (frame.len() as u64).to_le_bytes().to_vec();
    input.extend_from_slice(&frame);
    input.resize(8 + frame.len().div_ceil(8) * 8, 0);
    std::fs::write(format!("{out}/input.bin"), input).unwrap();
    std::fs::write(format!("{out}/journal.bin"), journal).unwrap();
}
