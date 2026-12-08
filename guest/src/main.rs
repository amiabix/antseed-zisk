#![no_main]

mod auth;
mod bound;

use ziskos::{io, zisklib::sha256};

ziskos::entrypoint!(main);

fn main() {
    let input = io::read_slice();
    let signed = io::read_slice();
    let request_plan = io::read_slice();
    let (signed_digest, plan_digest) = (sha256(&signed), sha256(&request_plan));
    let meta = input.get(..196).expect("missing audit identity");
    let signed_exchanges = auth::verify(meta, &signed).expect("invalid Antseed ResponseAuth evidence");
    let scored = bound::normalize_from_signed(&input, &signed_digest, &request_plan, &plan_digest, &signed_exchanges)
        .expect("signed replies do not match the pinned audit requests and scores");
    let mut output = antseed_kbf_core::run(&scored, sha256).expect("invalid KBF first-look input");
    antseed_kbf_core::bind_audit(&mut output, &signed_digest, &plan_digest, signed_exchanges.len() as u16, sha256);
    io::commit_slice(&output);
}
