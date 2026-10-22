"""Offline operation count for repeated P2 node derivations; no runtime changes."""
from pathlib import Path
import argparse
import gzip
import json
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'project'),str(ROOT)]
from lake.schema import ocean_domains


def analyze(path,batch):
    with gzip.open(path,'rt',encoding='utf-8') as stream:
        rows=[json.loads(line)['record'] for line in stream]
    domains=ocean_domains(0)
    append=max(1,len(rows)//20)
    splits=(0,len(rows)-2*append,len(rows)-append,len(rows))
    counts={col:dict(current_derivations=0,distinct_batch_nodes=0) for col in domains}
    batches=0
    for start,stop in zip(splits,splits[1:]):
        for left in range(start,stop,batch):
            batches+=1
            chunk=rows[left:min(left+batch,stop)]
            for col,domain in domains.items():
                nodes=[node for row in chunk for node in domain.path(row[col])]
                counts[col]['current_derivations']+=len(nodes)
                counts[col]['distinct_batch_nodes']+=len(set(nodes))
    total=sum(v['current_derivations'] for v in counts.values())
    unique=sum(v['distinct_batch_nodes'] for v in counts.values())
    return dict(records=len(rows),batch_size=batch,batches=batches,columns=counts,
                current_derivations=total,distinct_batch_nodes=unique,
                removable_repeated_derivations=total-unique,
                removable_fraction=(total-unique)/total,
                measured_runtime_speedup=False,
                note='Counts only five public source columns. Random Lake locators are absent from the source manifest and excluded. Same domain/path functions as production; no cryptographic outputs, indexes or query answers are cached.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',type=Path,required=True)
    parser.add_argument('--batch',type=int,default=128)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.batch<1:
        parser.error('--batch must be positive')
    result=analyze(args.input,args.batch)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2))
