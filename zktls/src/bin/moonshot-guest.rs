#![no_main]
ziskos::entrypoint!(main);
fn main() {
    let input = ziskos::io::read_slice();
    let journal = antseed_zktls_check::run_moonshot_batch(&input, &antseed_zktls_check::PASS1_REQUESTS).expect("invalid Moonshot batch");
    ziskos::io::commit_slice(&journal);
}
