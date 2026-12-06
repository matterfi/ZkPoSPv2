#![no_main]
risc0_zkvm::guest::entry!(main);

fn main() {
    zkposp_guest::run(zkposp_core::relations::qday_hard::<zkposp_core::Slip10Ed25519>);
}
