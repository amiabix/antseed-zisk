#![no_main]
ziskos::entrypoint!(main);
fn main() {
    let input = ziskos::io::read_slice();
    let journal = antseed_zktls_check::run_test_policy(&input).expect("invalid zkTLS fixture");
    ziskos::io::commit_slice(&journal);
}
