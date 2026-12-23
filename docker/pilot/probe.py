"""Run inside the controller. Use only the same forwarded RPC that operators use."""
import copy
import json
import os
from pathlib import Path
import sys
import time

from beta_cluster import (NETWORKS, advance, command, deploy, endpoint, inspect, load,
                          prepare, recover, require, rpc)

ROOT = Path.home() / "lab"
BETA = "dezon-beta"
HOSTS = [f"v{i}" for i in range(5)]


def wait_live(doc, count):
    deadline = time.monotonic() + 60
    while True:
        live = inspect(doc)
        if len(live) == count:
            return live
        require(time.monotonic() < deadline, f"expected {count} healthy peers, got {live}")
        time.sleep(.25)


def check_heads(doc, count, sequence):
    live = wait_live(doc, count)
    require(len(set(live.values())) == 1, "disagreement on certified head")
    require(all(v[0] == sequence for v in live.values()), "unexpected sequence")
    checkpoints = [rpc(url, "core_getCheckpoint") for url in live]
    require(all(c == checkpoints[0] for c in checkpoints), "different certificates")
    first = checkpoints[0]
    require(len(first["precommits"]) >= 4, "missing precommits")
    return {"replicas":count, "certificate_votes":len(first["precommits"]), "height":sequence,
            "state_root":first["header"]["state_root"],"graph_root":first["header"]["graph_root"]}


def finalize(doc, count):
    for r in range(64):
        try:
            result = advance(doc, BETA, r)
        except RuntimeError as err:
            if "no proposer available" in str(err):
                continue
            raise
        require(result["replicas"] == count, "partial commit")
        return
    raise TimeoutError("no live proposer")


def deploy_all(network, hotstuff=False, quic=False):
    require(network in NETWORKS, "not a pilot network")
    doc = prepare(ROOT, BETA, network, HOSTS, 18600, hotstuff=hotstuff, quic=quic,
                  endpoints=HOSTS, regions=["docker"]*5)
    for i in range(5):
        deploy(ROOT,doc,i,container=True)
    try:
        deploy(ROOT,doc,0,container=True)
    except ValueError as err:
        require("redeploy" in str(err),"wrong redeployment error")
    else:
        raise RuntimeError("duplicate deployment allowed")
    # Discard the temporary fixture signing copies once each bundle has arrived.
    for i in range(5):
        (ROOT/f"node-{i}"/f"{i}.key").unlink()
        if quic:
            (ROOT/f"node-{i}"/f"{i}.p2p").unlink()
        if hotstuff:
            for ext in ("hs","fence"):
                (ROOT/f"node-{i}"/f"{i}.{ext}").unlink()
    return dict(network=network, genesis=doc["domain"]["genesis"], installed=5,
                duplicate_install_refused=True)


def verify_transfer(urls):
    saved = json.loads((ROOT/"transfer.json").read_text())
    for url in urls:
        receipt = rpc(url,"core_getReceipt",{"id":saved["id"]})
        require(receipt["accepted"] and receipt["sequence"] == 2, "transfer not committed")
        now = int(rpc(url,"core_getBalance",{"key":saved["to"]})["balance"])
        require(now == saved["before"] + 10**18, "transfer missing or duplicated")
        c = rpc(url,"core_getColony",{"by":"colony_id","value":saved["colony"]})
        require(c["access_mode"] == "published", "lost Colony")


def exercise(action):
    doc = load(ROOT)
    urls = [endpoint(p) for p in doc["peers"]]
    if action == "initial":
        wait_live(doc,5)
        for field in ("version","network","genesis","key"):
            wrong = copy.deepcopy(doc)
            if field == "key":
                wrong["peers"][0]["key"]=doc["peers"][1]["key"]
            else:
                wrong["domain"][field]="incompatible"
            try:
                inspect(wrong)
            except ValueError as err:
                require("misrouted" in str(err), "unexpected inventory error")
            else:
                raise RuntimeError("incompatible peer accepted")
        reg = command(BETA,"register-colony",ROOT/"wallet",urls[0],"5",
                      "--hive","north","--access","published","--salt","af"*32,"--cap",str(10**18))
        finalize(doc,5)
        receipt = rpc(urls[0],"core_getReceipt",{"id":reg["id"]})
        require(receipt["accepted"],"registration failed")
        (ROOT/"colony").write_text(receipt["result"])
        return dict(check_heads(doc,5,1), inventory_mismatches_refused=4)
    if action == "minority":
        live = wait_live(doc,3)
        require(set(live)==set(urls[:3]), "unexpected surviving replicas")
        recipient=json.loads((ROOT/"wallet/public.json").read_text())[6]
        before=int(rpc(urls[0],"core_getBalance",{"key":recipient})["balance"])
        tx=command(BETA,"wallet",ROOT/"wallet",urls[0],"5",json.dumps({
            "Transfer":{"to":recipient,"amount":str(10**18)}}))
        (ROOT/"transfer.json").write_text(json.dumps(dict(id=tx["id"],to=recipient,before=before,
                                                 colony=(ROOT/"colony").read_text())))
        # Exercise the actual voting protocol even though the controller refuses 3/5.
        try:
            advance(doc,BETA,0)
        except ValueError as exc:
            require("fewer than four" in str(exc), "unexpected coordinator error")
        else:
            raise RuntimeError("coordinator allowed a minority")
        for r in range(64):
            try:
                command(BETA,"step","--round",str(r),*live)
            except RuntimeError as exc:
                if "no proposer available" in str(exc):
                    continue
                require("no verified checkpoint committed" in str(exc), "unexpected vote error")
                break
            raise RuntimeError("three validators committed")
        proposal=rpc(urls[0],"peer_locked")
        require(proposal and len(proposal["transactions"])==1,"missing vote lock")
        require(all(rpc(u,"peer_locked")==proposal for u in live), "lock mismatch")
        (ROOT/"lock.json").write_text(json.dumps(proposal))
        return dict(check_heads(doc,3,1),pending_locks=3,minority_halted=True)
    if action == "restart":
        wait_live(doc,3)
        require(rpc(urls[0],"peer_locked")==json.loads((ROOT/"lock.json").read_text()),
                "restart lost vote lock")
        require(rpc(urls[0],"peer_pending")==[], "volatile queue survived restart")
        return dict(check_heads(doc,3,1), lock_survived=True)
    if action == "quorum":
        wait_live(doc,4)
        finalize(doc,4)
        require(rpc(urls[0],"core_getCheckpoint")["header"]==
                json.loads((ROOT/"lock.json").read_text())["header"],"changed proposal")
        verify_transfer(urls[:4])
        return dict(check_heads(doc,4,2), original_proposal_committed=True)
    if action == "catchup":
        live=wait_live(doc,5)
        require(live[urls[4]][0]==1 and all(live[u][0]==2 for u in urls[:4]),"missing lag")
        recover(doc,BETA)
        check_heads(doc,5,2)
        verify_transfer(urls)
        finalize(doc,5)
        return dict(check_heads(doc,5,3),replayed=1)
    if action == "rebuild":
        live=wait_live(doc,5)
        require(live[urls[4]][0]==0, "replica did not start at genesis")
        # A mismatched signed checkpoint must fail without modifying the new store.
        invalid=rpc(urls[0],"core_getCheckpoint",{"sequence":1})
        invalid["header"]["state_root"]="00"*32
        try:
            rpc(urls[4],"peer_commit",invalid)
        except ValueError:
            require(rpc(urls[4],"core_getNetwork")["sequence"]==0,"invalid checkpoint installed")
        else:
            raise RuntimeError("modified checkpoint accepted")
        recover(doc,BETA)
        verify_transfer(urls)
        return dict(check_heads(doc,5,3), replayed=3,modified_checkpoint_refused=True)
    if action == "final":
        check_heads(doc,5,3)
        finalize(doc,5)
        verify_transfer(urls)
        return dict(check_heads(doc,5,4), transfer_count=1, controller_recovered=True)
    raise ValueError("unknown probe")


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1] in ("deploy","deploy-hs","deploy-quic"):
        result = deploy_all(sys.argv[2], sys.argv[1]!="deploy", sys.argv[1]=="deploy-quic")
    else:
        result = exercise(sys.argv[1])
    print(json.dumps(result))
