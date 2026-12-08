fn main() {
    let mut args = std::env::args_os().skip(1);
    let input = std::fs::read(args.next().expect("presentation path")).unwrap();
    let result = antseed_zktls_check::run_test_policy(&input).expect("invalid zkTLS fixture");
    std::fs::write(args.next().expect("journal path"), result).unwrap();
}
