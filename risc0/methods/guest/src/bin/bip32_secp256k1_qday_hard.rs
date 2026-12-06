#![no_main]
risc0_zkvm::guest::entry!(main);

fn main() {
    zkposp_guest::run(zkposp_core::relations::qday_hard::<zkposp_core::Bip32Secp256k1>);
}
