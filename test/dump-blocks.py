#!/usr/bin/env python3
"""Dump every block from a running reference Scruple node as test fixtures.

usage: test/dump-blocks.py DATA-DIR [RPC-PORT] > blocks.txt
Each line: HEIGHT HASH RAW_HEX TXID,TXID,...
Needs the node's unpruned bodies for every height (true below --prune N).
"""
import base64, json, sys, urllib.request

data_dir = sys.argv[1]
port = int(sys.argv[2]) if len(sys.argv) > 2 else 18332
cookie = open(f"{data_dir}/.cookie").read().strip()
auth = base64.b64encode(f"__cookie__:{cookie}".encode()).decode()

def rpc(method, params):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/",
        data=json.dumps({"id": 1, "method": method, "params": params}).encode(),
        headers={"content-type": "application/json", "authorization": "Basic " + auth})
    return json.load(urllib.request.urlopen(req))["result"]

tip = rpc("info", {})["height"]
for h in range(tip + 1):
    b = rpc("get_block", {"height": h})
    print(h, b["hash"], b["raw_hex"], ",".join(b["txids"]))
