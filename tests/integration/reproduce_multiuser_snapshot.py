"""Deterministic stale-counter experiment using the unchanged P1/P2 code.

Only booleans and public counts are reported; no f values or keys are exported.
Exit 2 means an acknowledged upload could not be queried correctly.

This deliberately calls the internal P1/P2 functions without the session's
snapshot precondition. It documents why that precondition is necessary, even
after the public API is fixed. Public API regressions live in
project/tests/test_protocol_sessions_20261023.py; this is a negative experiment,
not the acceptance test for the fixed session boundary.
"""
from pathlib import Path
import argparse
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT),str(ROOT/'project')]
from dbshield import p1p2
from dbshield.domain import AttributeDomain
from dbshield.multiclient import setup_database
from dbshield.roles import Schema
from primitive.sme import scalar_to_point


def experiment(stale):
    schemas = [Schema('snapshot_'+x,('id','value'),'id') for x in ('a','b')]
    domains = {c:AttributeDomain(c,0,255) for c in schemas[0].columns}
    db = setup_database(schemas,clients={'A':schemas[:1],'B':schemas[1:]},domains=domains)
    try:
        a,b = [db.client(c) for c in ('A','B')]
        wa,wb = [db.table(s) for s in schemas]
        va,vb = a._views[wa.table_id],b._views[wb.table_id]
        row = dict(id=1,value=7)
        req_a = p1p2.client_submit_p1(va,wa.host,row)
        req_b = p1p2.client_submit_p1(vb,wb.host,row) if stale else None
        cr_before = wb.secret.sme_counter.cr
        own_counter_before = wb.enclave.counter
        p1p2.enclave_accept_p1(wa.enclave,wa.host,req_a,client_id='A')
        p1p2.enclave_p2_maintain(wa.enclave,wa.host)
        changed = cr_before != wb.secret.sme_counter.cr
        own_unchanged = wb.enclave.counter == own_counter_before
        if not stale:
            req_b = p1p2.client_submit_p1(vb,wb.host,row)
        update = p1p2.enclave_accept_p1(wb.enclave,wb.host,req_b,client_id='B')
        expected = scalar_to_point(vb._f1.eval_constrained(vb._k_C,vb.table_id,vb._registry))
        recovered_correctly = update.f_point == expected
        p1p2.enclave_p2_maintain(wb.enclave,wb.host)
        result_a = a.query_equal(schemas[0],'id',1)
        result_b = b.query_equal(schemas[1],'id',1)
        return dict(stale_snapshot=stale,global_cr_changed_by_other_table=changed,
                    own_table_counter_unchanged_before_p1=own_unchanged,
                    recovered_f_matches_client=recovered_correctly,
                    counters=[wa.enclave.counter,wb.enclave.counter],stored_rows=len(wb.public.emm.entries),
                    counter_invariant_errors=p1p2.check_counter_invariant(wb.enclave,wb.host),
                    a_query_correct=result_a==[row],b_query_correct=result_b==[row],
                    b_returned_rows=len(result_b))
    finally:
        db.close()


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    results=dict(fresh=experiment(False),stale=experiment(True))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(results,indent=2)+'\n')
    print(json.dumps(results))
    raise SystemExit(0 if all(r['a_query_correct'] and r['b_query_correct'] for r in results.values()) else 2)
