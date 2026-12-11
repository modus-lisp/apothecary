`rust.out` is the reference node's verdict for every line of `corpus.txt`, produced by
a scratch crate holding verbatim copies of `canonical_ip`, `is_loopback_ip`,
`ipv4_subnet_key`, `is_globally_routable_ip`, `is_valid_gossip_addr`,
`inferred_feeler_addr` and `is_valid_persisted_peer_addr` from p2p.rs plus Rust's own
`SocketAddr` parsing and Display. Columns (tab-separated): parsed address with
routable flag and subnet key; gossip validity against six sender IPs (127.0.0.1,
8.8.8.8, 192.168.1.5, 2001:db8::1, ::ffff:1.2.3.4, ::1); feeler candidate per sender;
persisted-peer validity. test/p2p.lisp checks the CL functions line by line.
