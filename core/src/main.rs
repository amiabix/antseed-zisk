use sha2::{Digest, Sha256};
use std::{env, fs, io};

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [input, journal, envelope, plan] = args.as_slice() else {
        return Err("usage: antseed-kbf-core INPUT JOURNAL ENVELOPE PLAN".into());
    };
    let input = fs::read(input)?;
    let envelope = fs::read(envelope)?;
    let plan = fs::read(plan)?;
    let service = u32::from_be_bytes(envelope[8..12].try_into()?) as usize;
    let count = u16::from_be_bytes(envelope[12 + service..14 + service].try_into()?);
    let mut output = antseed_kbf_core::run(&input, sha256).map_err(io::Error::other)?;
    antseed_kbf_core::bind_audit(&mut output, &sha256(&envelope), &sha256(&plan), count, sha256);
    fs::write(journal, output)?;
    Ok(())
}
