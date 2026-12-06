#![no_main]
risc0_zkvm::guest::entry!(main);

fn main() {
    zkposp_guest::run(zkposp_core::relations::qday_pruned::<zkposp_core::Qbip32Secp256k1>);
}
