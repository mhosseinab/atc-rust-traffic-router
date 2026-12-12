"""Offline integrity check. Pass the Apache Traffic Control repository root."""
import csv, hashlib, struct, sys
from pathlib import Path
here=Path(__file__).resolve().parent
def rows(name):
 with (here/name).open(encoding='utf8',newline='') as f: yield from csv.DictReader(f)
def verify(root):
 errors=[]
 entries=list(rows('inventory.csv'))
 for r in entries:
  p=root/'traffic_router'/r['path']
  if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest()!=r['sha256']: errors.append(r['path'])
 for row in rows('hash-smoke.csv'):
  digest=hashlib.md5(bytes.fromhex(row['utf8_hex']),usedforsecurity=False).digest()
  bits=struct.pack('>d',float(int.from_bytes(digest,'big'))).hex()
  if bits!=row['binary64_hex'] or digest.hex()!=row['md5_hex']:errors.append(row['label'])
 if errors:raise SystemExit('Missing or different: '+', '.join(errors))
 print('Verified',len(entries),'tracked files and Python hash examples. Extra files ignored.')
if __name__=='__main__':
 if len(sys.argv)!=2:raise SystemExit('python3 verify.py /path/to/trafficcontrol')
 verify(Path(sys.argv[1]))
