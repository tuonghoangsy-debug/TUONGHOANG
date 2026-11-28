import csv,sys,collections
import numpy as np
import os
D=os.environ.get("BLOCK_DIR","reproducibility/raw-data/supplementary/block-sizes/")
def load(f): return [(int(r["block_num"]),int(r["size_bytes"])) for r in csv.DictReader(open(D+f))]
def classify(data,a,c,s,tol=60,N=40):
    out=[]
    for b,x in data:
        best=None
        for nc in range(N):
            for ns in range(N):
                r=x-(a+nc*c+ns*s)
                if best is None or abs(r)<abs(best[0]): best=(r,nc,ns)
        out.append((b,x)+best[1:]+(best[0],))
    return out
def fit(cl):
    X=np.array([[1,nc,ns] for b,x,nc,ns,r in cl],float); y=np.array([x for b,x,*_ in cl],float)
    beta,res,rk,sv=np.linalg.lstsq(X,y,rcond=None)
    e=y-X@beta; n,p=X.shape; s2=e@e/(n-p); cov=s2*np.linalg.inv(X.T@X)
    return beta,np.sqrt(np.diag(cov)),e
for f,s0 in [("mldsa65_blocks.csv",19753),("app_ecdsa_blocks.csv",7125)]:
    d=load(f); a,c,s=1190,5366,s0
    for it in range(4):
        cl=classify(d,a,c,s)
        good=[t for t in cl if abs(t[4])<=60]
        beta,se,e=fit(good); a,c,s=beta
    bad=[t for t in cl if abs(t[4])>60]
    print("==",f,"blocks",len(d),"classified",len(good),"unclassified",len(bad))
    print(" a=%.1f±%.1f  c(Create)=%.1f±%.2f  s(Sign)=%.1f±%.2f  resid sd=%.1f"%(beta[0],se[0],beta[1],se[1],beta[2],se[2],e.std()))
    print(" 95%% CI s: [%.1f, %.1f]"%(s-1.96*se[2],s+1.96*se[2]))
    for t in bad: print("  unclassified",t)
    act=[t for t in cl if t[1]>15000]
    print(" active>15KB:",len(act)," sum nc=",sum(t[2] for t in act)," sum ns=",sum(t[3] for t in act),
          " blocks pure-create=",sum(1 for t in act if t[3]==0)," pure-sign=",sum(1 for t in act if t[2]==0 and t[3]>0)," mixed=",sum(1 for t in act if t[2]>0 and t[3]>0))
    print(" mean active=%.1f"%np.mean([t[1] for t in act]))
    sb=[t for t in cl if t[3]>0 and t[2]==0]
    print(" sign-only blocks:",len(sb)," mean ns/block=%.2f"%np.mean([t[3] for t in sb]), " mean size=%.1f"%np.mean([t[1] for t in sb]))
    print(" tx/block distribution sign-only:",sorted(collections.Counter(t[3] for t in sb).items()))
    print(" all blocks totals: nc=",sum(t[2] for t in cl)," ns=",sum(t[3] for t in cl))
    print(" dist (nc,ns) active:",sorted(collections.Counter((t[2],t[3]) for t in act).items()))
