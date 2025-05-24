use lib::{crypto::PrivateKey, utils::Saveable};
use std::env;

fn main() {
    let name = env::args().nth(1).expect("Please provide a name");
    let private_key = PrivateKey::new_key();
    let public_key = private_key.public_key();
    println!("Generating EdDSA (Ed25519) key pair for: {}", name);

    // Update filenames to reflect new binary format
    let public_key_file = name.clone() + ".pub.bin";
    let private_key_file = name.clone() + ".priv.bin";

    private_key.save_to_file(&private_key_file).expect("Failed to save private key");
    public_key.save_to_file(&public_key_file).expect("Failed to save public key");

    println!("Public key saved to: {}", public_key_file);
    println!("Private key saved to: {}", private_key_file);
    println!("Important: These keys use EdDSA (Ed25519) scheme. Old ECDSA keys are not compatible.");
}
