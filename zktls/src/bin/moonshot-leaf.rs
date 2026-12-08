#![no_main]
#[path = "../leaf.rs"]
mod leaf;
ziskos::entrypoint!(main);
fn main() {
    let input = ziskos::io::read_slice();
    let publics = leaf::run_leaf(&input).expect("invalid Moonshot leaf");
    let bytes: Vec<u8> = publics.iter().flat_map(|w| w.to_le_bytes()).collect();
    ziskos::io::commit_slice(&bytes);
}
