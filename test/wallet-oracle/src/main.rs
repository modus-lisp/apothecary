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
/// Multisig vectors through the reference crate's vault, backup, recovery and PartialTx
/// code, for three throwaway HD wallets.  Writes JSON files into OUT and prints facts.
fn vault_vectors(wa: &str, wb: &str, wc: &str, out: &str) {
    use scruple::multisig_qr::CosignerRole;
    use scruple::params::Network;
    use scruple::wallet::{compute_vault_backup_checksum, recover_vault_from_mnemonics, MultisigVault, PartialTx,
                          VaultBackupConfig, pack_pubkey_pool_b64};
    use std::collections::{BTreeMap, HashMap, HashSet};
    let o = |n: &str| std::path::Path::new(out).join(n);
    let load = |p: &str| Wallet::load(std::path::Path::new(p), None).unwrap();
    let (a, b, c) = (load(wa), load(wb), load(wc));
    const POOL: usize = 8;
    let pa = a.derive_multisig_pubkey_pool(0, 0, POOL).unwrap();
    let pb = b.derive_multisig_pubkey_pool(0, 0, POOL).unwrap();
    let pc_all = c.derive_multisig_pubkey_pool(0, 0, POOL + 4).unwrap();
    let pc = pc_all[..POOL].to_vec();
    for (n, pool) in [("a", &pa), ("b", &pb), ("c", &pc_all)] {
        for (i, pk) in pool.iter().enumerate() { println!("pool_{n}_{i} {}", hex::encode(pk)); }
    }
    println!("account1_a_0 {}", hex::encode(a.derive_multisig_pubkey_pool(1, 0, 1).unwrap()[0]));
    println!("account1_a_3 {}", hex::encode(a.derive_multisig_pubkey_pool(1, 3, 1).unwrap()[0]));
    println!("packed_b {}", pack_pubkey_pool_b64(&pb));
    let v = MultisigVault::new_with_pools(String::new(), 2, 0, vec![
        ("  Desk\ttop PC with a label that is far too long \u{2713}".into(), CosignerRole::Desktop, pa.clone(), None),
        ("".into(), CosignerRole::Phone, pb.clone(), None),
        ("Paper".into(), CosignerRole::OfflineBackup, pc.clone(), Some(pc_all[POOL..].to_vec())),
    ], 1700000000).unwrap();
    std::fs::write(o("vault.json"), serde_json::to_string_pretty(&v).unwrap()).unwrap();
    for i in 0..POOL as u32 {
        println!("addr_{i} {} {}", v.address_legacy_at(i).unwrap(), v.address_bech32m_at(Network::Devnet, i).unwrap());
    }
    for (n, net) in [("mainnet", Network::Mainnet), ("testnet", Network::Testnet), ("devnet", Network::Devnet)] {
        println!("seccode_{n} {}", v.security_code(net).unwrap());
        println!("checksum_{n} {}", compute_vault_backup_checksum(net, &v).unwrap());
    }
    VaultBackupConfig::from_vault(Network::Devnet, &v).unwrap().save(&o("backup.json")).unwrap();
    println!("pool_size {} rotating {} reserve {}", v.pool_size(), v.is_rotating(), v.backup_reserve_size());
    println!("scan {} {} {}", v.scan_window_end(None, 20), v.scan_window_end(Some(3), 1), v.scan_window_end(Some(0), 0));
    let h = |i: u32| v.addr_hash_at(i).unwrap();
    let used: HashSet<[u8; 32]> = [h(0), h(2), h(1)].into_iter().collect();
    println!("unused {} {}", v.next_unused_receive_index(&used).unwrap(), v.next_unused_change_index(&used).unwrap());
    let all: HashSet<[u8; 32]> = (0..POOL as u32).map(h).collect();
    println!("unused_all {} {}", v.next_unused_receive_index(&all).unwrap(), v.next_unused_change_index(&all).unwrap());
    println!("find {:?} {:?}", v.find_address_index(&h(5)).unwrap(), v.find_address_index(&[7u8; 32]).unwrap());
    // extend: a and b supply keys 8..12, c draws from its reserve
    let mut ext = v.clone();
    let mut extra: HashMap<[u8; 83], Vec<[u8; 83]>> = HashMap::new();
    extra.insert(pa[0], a.derive_multisig_pubkey_pool(0, POOL as u32, 4).unwrap());
    extra.insert(pb[0], b.derive_multisig_pubkey_pool(0, POOL as u32, 4).unwrap());
    println!("extend {}", ext.extend_pool(&extra, 4).unwrap());
    std::fs::write(o("extended.json"), serde_json::to_string_pretty(&ext).unwrap()).unwrap();
    let mut ext2 = v.clone();
    println!("extend_err {}", ext2.extend_pool(&HashMap::new(), 4).unwrap_err());
    // recovery from the three phrases, with indices 2 and 5 used on chain
    let phrase = |w: &Wallet| w.recovery_mnemonic().unwrap().unwrap().to_string();
    let used_hashes: HashSet<[u8; 32]> = [h(2), h(5)].into_iter().collect();
    let (rv, hi, cnt) = recover_vault_from_mnemonics("Recovered".into(), 2, 0, &[
        ("A".into(), CosignerRole::Desktop, phrase(&a).to_uppercase()),
        ("B".into(), CosignerRole::Phone, format!("  {}  ", phrase(&b))),
        ("C".into(), CosignerRole::OfflineBackup, phrase(&c)),
    ], POOL as u32, 1, 1700000001, |hs| Ok(hs.iter().copied().filter(|x| used_hashes.contains(x)).collect())).unwrap();
    std::fs::write(o("recovered.json"), serde_json::to_string_pretty(&rv).unwrap()).unwrap();
    println!("recovered {:?} {}", hi, cnt);
    // the wallet with the vault saved in it
    let mut aw = a.clone();
    aw.upsert_multisig_vault(v.clone()).unwrap();
    aw.save(&o("a-vault.json")).unwrap();
    let mut bw = b.clone();
    bw.upsert_multisig_vault(v.clone()).unwrap();
    bw.save(&o("b-vault.json")).unwrap();
    // a mixed spend: vault addresses 2 and 4 plus a's own single-sig key 0, change to index 3
    let mk = |h: u64, ver: u8, hash: [u8; 32], amt: u64| (OutPoint { height: h, tx_index: 0, out_index: 0 },
        Utxo { txid: [h as u8; 32], is_coinbase: h == 9, output: Output { addr_version: ver, addr_hash: hash, amount: amt } });
    let a0 = a.keys[0].addr_hash().unwrap();
    let b0 = b.keys[0].addr_hash().unwrap();
    let coins = vec![mk(5, 2, h(2), 70_000), mk(9, 2, h(4), 50_000), mk(7, 2, h(6), 9_000)];
    let mut dmap = BTreeMap::new();
    for i in [2u32, 4, 6] { dmap.insert(h(i), v.descriptor_at(i).unwrap()); }
    for (name, amt, rate, fee, explicit) in [("m1", Some(60_000u64), 1u64, None, false), ("m2", None, 3, None, false),
                                              ("m3", Some(100_000), 1, Some(20_000u64), true), ("m4", Some(129_000), 1, None, false)] {
        match PartialTx::propose_multi_with_fee_rate(&dmap, h(3), &coins, 1, b0, amt, rate, fee, explicit) {
            Ok((p, pv)) => {
                std::fs::write(o(&format!("{name}.json")), serde_json::to_string_pretty(&p).unwrap()).unwrap();
                println!("{name} {} {} {} {} {} {}", pv.fee, pv.exact_bytes, pv.send_amount, pv.change_amount,
                         pv.change_absorbed_as_fee, hex::encode(p.txid()));
            }
            Err(e) => println!("{name} ERR {e}"),
        }
    }
    let mut mixed = PartialTx::new_custom(&[coins[0].clone(), mk(3, 1, a0, 40_000)],
        vec![Output { addr_version: 1, addr_hash: b0, amount: 100_000 }], vec![v.descriptor_at(2).unwrap()]).unwrap();
    std::fs::write(o("mixed.json"), serde_json::to_string_pretty(&mixed).unwrap()).unwrap();
    println!("mixed {}", hex::encode(mixed.txid()));
    println!("sign_a {}", mixed.sign_with_wallet(&aw).unwrap());
    println!("sign_a_again {}", mixed.sign_with_wallet(&aw).unwrap());
    println!("progress {:?}", mixed.signature_progress().unwrap());
    println!("ephemeral_c {}", mixed.sign_with_ephemeral_mnemonic(&phrase(&c), &v).unwrap());
    println!("progress {:?}", mixed.signature_progress().unwrap());
    std::fs::write(o("mixed-signed.json"), serde_json::to_string_pretty(&mixed).unwrap()).unwrap();
    println!("finalized {}", hex::encode(mixed.finalize().unwrap().txid()));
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
        // vault <a.json> <b.json> <c.json> <outdir>: multisig vault / backup / recovery / PartialTx vectors
        "vault" => vault_vectors(&a[2], &a[3], &a[4], &a[5]),
        _ => panic!("usage: hd|keygen|sign|verify|tx"),
    }
}
