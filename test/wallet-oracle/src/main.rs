//! Test oracle for apothecary's wallet port: the reference crate's own HD derivation,
//! keygen and signing.  Throwaway test keys only.
use scruple::crypto::{address_hash_from_pubkey, derive_child_seed, generate_keypair_from_seed, sign_message, verify_signature};
use scruple::types::{OutPoint, Output, Transaction, Utxo};
use scruple::wallet::{TxBuildPreview, Wallet};
fn pv(name: &str, p: &TxBuildPreview, tx: &Transaction, spent: &[Utxo], extra: &str) {
    println!("{name} {} {} {} {} {} {} {} {:.2} {} {}{extra}", p.fee, p.exact_bytes, p.send_amount, p.change_amount,
             p.change_absorbed_as_fee, p.input_count, p.output_count, p.effective_fee_rate,
             hex::encode(tx.txid()), hex::encode(tx.sighash(spent)));
}
fn tx_cases(wallet: &str, hd: &str, cases: &str) {
    let hashes: Vec<[u8; 32]> = std::fs::read_to_string(hd).unwrap().lines()
        .map(|l| h32(l.split_whitespace().nth(2).unwrap())).collect();
    let mut coins: Vec<(OutPoint, Utxo)> = Vec::new();
    let mut w = Wallet::load(std::path::Path::new(wallet), None).unwrap();
    let mut prev: Option<Transaction> = None;
    let spent_of = |coins: &[(OutPoint, Utxo)], tx: &Transaction| -> Vec<Utxo> {
        tx.inputs.iter().map(|op| coins.iter().find(|c| c.0 == *op).unwrap().1.clone()).collect() };
    let pick = |coins: &[(OutPoint, Utxo)], spec: &str| -> Vec<(OutPoint, Utxo)> {
        spec.split(',').map(|s| { let v: Vec<u64> = s.split(':').map(|x| x.parse().unwrap()).collect();
            coins.iter().find(|c| c.0 == OutPoint { height: v[0], tx_index: v[1] as u32, out_index: v[2] as u32 }).unwrap().clone() }).collect() };
    let opt = |s: &str| if s == "-" { None } else { Some(s.parse::<u64>().unwrap()) };
    for line in std::fs::read_to_string(cases).unwrap().lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.is_empty() || f[0].starts_with('#') { continue; }
        match f[0] {
            "coin" => {
                let n: Vec<u64> = f[1..6].iter().map(|x| x.parse().unwrap()).collect();
                coins.push((OutPoint { height: n[0], tx_index: n[1] as u32, out_index: n[2] as u32 },
                            Utxo { txid: [n[0] as u8; 32], is_coinbase: false,
                                   output: Output { addr_version: 1, addr_hash: hashes[n[4] as usize], amount: n[3] } }));
            }
            "reset" => { w = Wallet::load(std::path::Path::new(wallet), None).unwrap(); prev = None; }
            "single" | "multi" | "fit" | "bump" => {
                let name = f[1];
                let res: Result<(), String> = (|| {
                    match f[0] {
                        "single" => {
                            let amount = if f[3] == "max" { None } else { Some(f[3].parse::<u64>().unwrap()) };
                            let (rate, fee) = (f[4].parse().unwrap(), opt(f[5]));
                            let sel = if f[6] == "auto" {
                                w.select_coins_for_fee_rate(&coins, 1, hashes[f[2].parse::<usize>().unwrap()], amount, rate, fee)
                                    .map_err(|e| e.to_string())?.0
                            } else { pick(&coins, f[6]) };
                            let (tx, p) = w.build_and_sign_tx_coin_control(&sel, 1, hashes[f[2].parse::<usize>().unwrap()], amount, rate, fee, |_| false)
                                .map_err(|e| e.to_string())?;
                            pv(name, &p, &tx, &spent_of(&coins, &tx), ""); prev = Some(tx);
                        }
                        "multi" => {
                            let (rate, fee) = (f[2].parse().unwrap(), opt(f[3]));
                            let recips: Vec<(u8, [u8; 32], u64)> = f[4].split(',').map(|r| { let (i, a) = r.split_once('=').unwrap();
                                (1u8, hashes[i.parse::<usize>().unwrap()], a.parse().unwrap()) }).collect();
                            let explicit = if f[5] == "auto" { None } else { Some(pick(&coins, f[5])) };
                            let (tx, p) = w.build_and_sign_multi_recipient_tx(&coins, explicit.as_deref(), &recips, rate, fee, |_| false)
                                .map_err(|e| e.to_string())?;
                            pv(name, &p, &tx, &spent_of(&coins, &tx), ""); prev = Some(tx);
                        }
                        "fit" => {
                            let h = hashes[f[2].parse::<usize>().unwrap()];
                            let (rate, fee) = (f[3].parse().unwrap(), opt(f[4]));
                            let (sel, _p, skipped) = w.select_max_fitting_coins(&coins, 1, h, rate, fee).map_err(|e| e.to_string())?;
                            let (tx, p) = w.build_and_sign_tx_coin_control(&sel, 1, h, None, rate, fee, |_| false).map_err(|e| e.to_string())?;
                            pv(name, &p, &tx, &spent_of(&coins, &tx), &format!(" skipped={skipped}")); prev = Some(tx);
                        }
                        _ => {
                            let old = prev.clone().ok_or("no previous tx")?;
                            let (b, p) = w.build_fee_bump_tx(&old, &coins, f[2].parse().unwrap(), |_| false).map_err(|e| e.to_string())?;
                            pv(name, &p, &b.tx, &spent_of(&coins, &b.tx), &format!(" proofs={}", b.shrink_proofs.len()));
                        }
                    }
                    Ok(())
                })();
                if let Err(e) = res { println!("{name} ERR {e}"); }
            }
            _ => panic!("bad case line {line}"),
        }
    }
}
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
        // tx <wallet.json> <hd-a.txt> <cases>: one result line per case (see tx-cases.txt)
        "tx" => tx_cases(&a[2], &a[3], &a[4]),
        _ => panic!("usage: hd|keygen|sign|verify|tx"),
    }
}
