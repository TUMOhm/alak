import struct,sys
d=open('/sys/kernel/btf/vmlinux','rb').read()
magic,ver,fl,hl,to,tl,so,sl=struct.unpack_from('<HBBIIIII',d); assert magic==0xeb9f
S=d[hl+so:hl+so+sl]; name=lambda o:S[o:S.index(0,o)].decode()
extra={1:4,3:12,14:4,17:4}; each={4:12,5:12,6:8,13:8,15:12,19:12}
T=[None]; p=hl+to
while p<hl+to+tl:
    n,i,s=struct.unpack_from('<III',d,p); k=i>>24&31; v=i&0xffff; assert 1<=k<=19
    T.append((n,k,v,i>>31,s,p+12)); p+=12+extra.get(k,0)+each.get(k,0)*v
def find(t,f):
    while T[t] and T[t][1] in(8,9,10,11,18): t=T[t][4]
    if not T[t] or T[t][1] not in(4,5): return None
    for j in range(T[t][2]):
        n,mt,o=struct.unpack_from('<III',d,T[t][5]+12*j); o=(o&0xffffff if T[t][3] else o)//8
        r=find(mt,f) if n==0 else None if name(n)!=f[0] else 0 if len(f)==1 else find(mt,f[1:])
        if r is not None: return o+r
def off(st,*f):
    for t in range(1,len(T)):
        if T[t][1]==4 and T[t][0] and name(T[t][0])==st:
            r=find(t,f)
            if r is not None: return r
v=dict(PARENT=off('task_struct','real_parent'),TGID=off('task_struct','tgid'),COMM=off('task_struct','comm'),MM=off('task_struct','mm'),ARG_START=off('mm_struct','arg_start'),ARG_END=off('mm_struct','arg_end'),EXE=off('mm_struct','exe_file'),DENTRY=off('file','f_path','dentry'),NAME=off('dentry','d_name','name'))
print(v,len(T),file=sys.stderr)
s=open(sys.argv[1]).read()
for k,x in v.items(): s=s.replace('{'+k+'}',str(x))
print(s)
