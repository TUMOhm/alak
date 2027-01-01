# full.py <i/n>: fetches each recording whole, judges it, throws it away
import json,os,subprocess,sys,time
from urllib.parse import quote
import urllib.request as u
i,n=map(int,sys.argv[1].split('/')); CAP=150_000_000; J=json.load(open(os.environ.get('LIST','cut.json')))[i::n]; out=open('out.tsv','w',encoding='utf-8'); os.makedirs('w',exist_ok=True)
def flush(B):
    json.dump([[f,r,p,s] for f,r,p,s in B],open('w/index.json','w'))
    e=dict(os.environ,PACKS=os.path.abspath('../../decoder-packs'),CAP='40000',DIGEST='1'); q=subprocess.run(['dotnet','bin/Tum.Log.Tests.dll','../../rules','real','w/index.json','0/1'],env=e,capture_output=True,encoding='utf-8',errors='replace',timeout=1500)
    assert q.stdout.startswith('rules ') and 'decoder packs 0' not in q.stdout.split(chr(10))[0], q.stdout[:200]; print(q.stdout.split(chr(10))[0])
    out.write(q.stdout); out.flush(); print(time.strftime('%X'),len(B),'judged',q.returncode,q.stderr[-400:],flush=True)
    for l in q.stdout.split(chr(10)):
        if l.startswith('REAL'): c=l.split(chr(9)); print(A[c[2]],c[1],c[2],c[3],c[4],c[5],c[7][:200],sep=' | ',flush=True)
    for f,*_ in B: os.remove('w/'+f)
B=[]; z=0; A={x[2]:x[0] for x in J}
for k,(a,r,p,_) in enumerate(J):
    for base in ('https://media.githubusercontent.com/media/','https://raw.githubusercontent.com/'):
        try:
            d=u.urlopen(f"{base}{r}/{'master' if 'splunk' in r else 'main'}/{quote(p)}",timeout=120).read(CAP+1)
            if d.startswith(b'version https://git-lfs'): continue
            if len(d)>CAP: d=d[:d.rindex(b'\n')]; print('STILL CUT',p)
            open(f'w/{k}.log','wb').write(d); B.append((f'{k}.log',r,p,len(d))); z+=len(d); break
        except Exception as e: print('ERR',p,e)
    if z>120_000_000: flush(B); B=[]; z=0
if B: flush(B)
