//! Nexus_X site collector. This is a scaffold: it wires the crates together
//! and reports its version. Capture, the sandboxed parser process and the
//! local API come in later phases (see the requirements spec, phase 1).

fn main() {
    println!("nexus-collector {}", env!("CARGO_PKG_VERSION"));
}
