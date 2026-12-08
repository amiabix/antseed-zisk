#![no_main]
ziskos::entrypoint!(main);
fn main() {
    ziskos::io::commit_slice(&antseed_zktls_check::rsa_selftest());
    ziskos::io::commit_slice(&antseed_zktls_check::ecdsa_selftest());
}
