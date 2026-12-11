//! Test oracle for apothecary's wallet port: the reference crate's own HD derivation,
//! keygen and signing.  Throwaway test keys only.
use scruple::crypto::{address_hash_from_pubkey, derive_child_seed, generate_keypair_from_seed, sign_message, verify_signature};
fn h32(s: &str) -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() }
fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        // hd <master_seed_hex> <count>: index child_seed addr_hash pk sk
        "hd" => {
            let seed: [u8; 64] = hex::decode(&a[2]).unwrap().try_into().unwrap();
            for i in 0..a[3].parse::<u32>().unwrap() {
                let cs = derive_child_seed(&seed, i);
                let (pk, sk) = generate_keypair_from_seed(cs);
                println!("{} {} {} {} {}", i, hex::encode(cs), hex::encode(address_hash_from_pubkey(&pk)), hex::encode(pk), hex::encode(&*sk));
            }
        }
        // keygen <seed32_hex>: pk sk
        "keygen" => { let (pk, sk) = generate_keypair_from_seed(h32(&a[2])); println!("{} {}", hex::encode(pk), hex::encode(&*sk)); }
        // sign <sk_hex> <msg_hex>: sig
        "sign" => { let sig = sign_message(&hex::decode(&a[2]).unwrap(), &hex::decode(&a[3]).unwrap()).unwrap(); println!("{}", hex::encode(sig)); }
        // verify <pk_hex> <msg_hex> <sig_hex>
        "verify" => {
            let pk: [u8; 83] = hex::decode(&a[2]).unwrap().try_into().unwrap();
            let sig: [u8; 176] = hex::decode(&a[4]).unwrap().try_into().unwrap();
            println!("{}", verify_signature(&pk, &hex::decode(&a[3]).unwrap(), &sig).is_ok());
        }
        _ => panic!("usage: hd|keygen|sign|verify"),
    }
}
