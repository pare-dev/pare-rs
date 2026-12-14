fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("pare-rs {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    println!(
        "pare-rs {} (spec stub — see https://github.com/pare-dev/pare-spec)",
        env!("CARGO_PKG_VERSION")
    );
}
