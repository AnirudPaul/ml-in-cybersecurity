"""Practical 1 - Intrusion Detection (owner: Yash)
Is the 100% real? This module tries to break it.

The Random Forest scores F1 1.0000 with zero false positives and zero false
negatives. A perfect score is far more often a leak than a triumph, so rather
than defend it, this runs the four tests that would expose one:

  1. BASELINE          the score as shipped, for reference.
  2. DEDUPLICATED      CIC-IDS2017 contains exact duplicate flows - 799 of the
                       5,897 attack rows. On a random split the same row can sit
                       in train and test, which is memorisation, not learning.
  3. NO SSH FEATURES   `src_ssh_per_min` is derived from the destination port,
                       which was deliberately dropped as an identifier. Does it
                       smuggle the label back in?
  4. HARD NEGATIVES    the decisive one. Comparing brute force against *all*
                       traffic is easy. Restrict the task to port 22 only -
                       legitimate SSH versus attacker SSH - and see if anything
                       is left.

Result: the score survives all four (test 4 stays at 1.0000). The separation is
real, and it comes from machine-regularity - Patator opens ~96 connections/minute
with a standard deviation of 10, while human SSH traffic has a standard deviation
larger than its own mean. See docs/WHY_THESE_SCORES.md.

Run:  python -m practicals.p1_intrusion.audit_leakage
"""
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import f1_score, accuracy_score, confusion_matrix

df = pd.read_parquet("artifacts/features/p1_ssh_bruteforce.parquet")
feat = [c for c in df.columns if c != "label" and not c.startswith("ctx_")]
dp = pd.to_numeric(df["ctx_Destination_Port"], errors="coerce")

def run(tag, d, cols):
    X = d[cols].to_numpy(np.float32); y = d["label"].to_numpy()
    if len(np.unique(y)) < 2 or min(np.bincount(y)) < 5:
        print(f"  {tag:<44} skipped"); return
    Xtr,Xte,ytr,yte = train_test_split(X,y,test_size=.3,stratify=y,random_state=42)
    m = RandomForestClassifier(n_estimators=200,min_samples_leaf=2,n_jobs=-1,
                               random_state=42,class_weight="balanced_subsample").fit(Xtr,ytr)
    p = m.predict(Xte)
    cm = confusion_matrix(yte,p)
    print(f"  {tag:<44} acc={accuracy_score(yte,p):.4f}  F1={f1_score(yte,p):.4f}  cm={cm.tolist()}")

print("1) BASELINE (as shipped)")
run("all flows, all features", df, feat)

print("\n2) DEDUPLICATED (kill near-duplicate memorisation)")
dd = df.loc[~df[feat].round(6).duplicated()]
print(f"   {len(df):,} -> {len(dd):,} rows after dropping exact duplicates")
run("deduplicated, all features", dd, feat)

print("\n3) WITHOUT the SSH-derived rate features (port-22 proxy)")
no_ssh = [c for c in feat if c not in ("src_ssh_per_min","src_ssh_share")]
run("all flows, no src_ssh_* features", df, no_ssh)

print("\n4) HARD NEGATIVES: only port-22 traffic (real SSH vs attacker SSH)")
ssh_only = df[dp == 22]
print(f"   {int((ssh_only.label==0).sum()):,} benign SSH vs {int((ssh_only.label==1).sum()):,} attack SSH")
run("port 22 only, all features", ssh_only, feat)
run("port 22 only, no src_ssh_* features", ssh_only, no_ssh)
dd22 = ssh_only.loc[~ssh_only[feat].round(6).duplicated()]
run("port 22 only, deduplicated", dd22, feat)
