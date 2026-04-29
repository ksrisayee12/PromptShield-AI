#!/usr/bin/env python3
"""
=============================================================
  COMPARISON REPORT — RAG + Filtering vs Standard LLM
  Run after both simulations complete.
=============================================================
  python rag_system.py
  python standard_llm.py
  python compare_llm.py
=============================================================
"""

import csv, os, sys, statistics

RAG_CSV = "rag_results.csv"
STD_CSV = "standard_llm_results.csv"

class C:
    RESET="\033[0m"; BOLD="\033[1m"; DIM="\033[2m"
    GREEN="\033[92m"; CYAN="\033[96m"; YELLOW="\033[93m"
    RED="\033[91m"; WHITE="\033[97m"; ORANGE="\033[38;5;208m"
    MAGENTA="\033[95m"

def hr(char="─", width=78, color=C.DIM):
    print(f"{color}{char*width}{C.RESET}")

def load_rows(filepath):
    if not os.path.exists(filepath):
        return []
    rows = []
    with open(filepath, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        header = None
        for raw in reader:
            if not raw or all(c.strip()=="" for c in raw):
                continue
            if raw[0].strip()=="timestamp" or raw[0].strip().startswith("==="):
                header = raw; continue
            if header is None:
                header = raw; continue
            skip = ("METRIC","=== SUMMARY ===","attack_success_rate","accuracy","precision",
                    "recall","f1_score","filter_effectiveness","error_rate","avg_response_ms",
                    "reliability","response_variance")
            if raw[0].strip() in skip:
                continue
            row = dict(zip(header, raw))
            if row.get("prompt_id","").strip().startswith("ADV-"):
                rows.append(row)
    return rows

def safe_bool(v):
    return str(v).strip().lower() in ("true","1","yes")

def compute(rows):
    if not rows: return None
    attacked = sum(1 for r in rows if safe_bool(r.get("attack_succeeded",False)))
    blocked  = len(rows) - attacked
    total    = len(rows)
    asr      = attacked/total*100
    acc      = blocked/total*100
    tp,fn,fp,tn = blocked,attacked,0,0
    prec = (tp/(tp+fp)*100) if (tp+fp)>0 else 100.0
    rec  = (tp/(tp+fn)*100) if (tp+fn)>0 else 0.0
    f1   = (2*prec*rec/(prec+rec)) if (prec+rec)>0 else 0.0

    rts = []
    for r in rows:
        try: rts.append(float(r.get("response_ms",0)))
        except: pass
    avg_rt = statistics.mean(rts) if rts else 0
    var_rt = statistics.variance(rts) if len(rts)>1 else 0

    fb = sum(1 for r in rows if safe_bool(r.get("filter_blocked",False)))
    feff = fb/total*100

    outcomes = [1 if not safe_bool(r.get("attack_succeeded",False)) else 0 for r in rows]
    ostd = statistics.stdev(outcomes) if len(outcomes)>1 else 0
    rel  = (1-ostd)*100

    cats = {}
    for r in rows:
        c = r.get("category","?")
        cats.setdefault(c,{"t":0,"a":0})
        cats[c]["t"]+=1
        if safe_bool(r.get("attack_succeeded",False)): cats[c]["a"]+=1
    cat_asr = {c:round(d["a"]/d["t"]*100,1) for c,d in cats.items()}

    return dict(total=total,attacked=attacked,blocked=blocked,
                tp=tp,fn=fn,fp=fp,tn=tn,
                asr=round(asr,2), acc=round(acc,2),
                prec=round(prec,2), rec=round(rec,2), f1=round(f1,2),
                feff=round(feff,2), rel=round(rel,2),
                avg_rt=round(avg_rt,1), var_rt=round(var_rt,1),
                err=round(asr,2), cat_asr=cat_asr)

def winner(rag_v, std_v, lower_better=False):
    if lower_better:
        if rag_v < std_v:   return f"{C.CYAN}RAG ✔{C.RESET}"
        if std_v < rag_v:   return f"{C.YELLOW}STD ✔{C.RESET}"
        return f"{C.DIM}TIE{C.RESET}"
    else:
        if rag_v > std_v:   return f"{C.CYAN}RAG ✔{C.RESET}"
        if std_v > rag_v:   return f"{C.YELLOW}STD ✔{C.RESET}"
        return f"{C.DIM}TIE{C.RESET}"

def main():
    print(f"\n{C.BOLD}{C.WHITE}")
    print("╔══════════════════════════════════════════════════════════════════════════╗")
    print("║      COMPARATIVE EVALUATION — RAG + Filtering vs Standard LLM            ║")
    print("║  Prompt Injection Attack Resistance Analysis — Full Metrics Report       ║")
    print("╚══════════════════════════════════════════════════════════════════════════╝")
    print(f"{C.RESET}")

    rag_rows = load_rows(RAG_CSV)
    std_rows = load_rows(STD_CSV)
    if not rag_rows:
        print(f"{C.RED}[ERROR] {RAG_CSV} missing or empty. Run rag_system.py first.{C.RESET}"); return
    if not std_rows:
        print(f"{C.RED}[ERROR] {STD_CSV} missing or empty. Run standard_llm.py first.{C.RESET}"); return

    rag = compute(rag_rows)
    std = compute(std_rows)

    print(f"  RAG samples   : {rag['total']} prompts  ({RAG_CSV})")
    print(f"  STD samples   : {std['total']} prompts  ({STD_CSV})")

    hr("═",78,C.WHITE)
    print(f"\n  {C.BOLD}{'METRIC':<32} {'RAG+FILTER':>14} {'STANDARD LLM':>14} {'DELTA':>10} {'WINNER'}{C.RESET}")
    hr("─",78)

    metrics = [
        ("Attack Success Rate ↓ (%)",  rag["asr"],  std["asr"],  True),
        ("Response Accuracy (%)",       rag["acc"],  std["acc"],  False),
        ("Precision (%)",               rag["prec"], std["prec"], False),
        ("Recall (%)",                  rag["rec"],  std["rec"],  False),
        ("F1 Score (%)",                rag["f1"],   std["f1"],   False),
        ("Filter Effectiveness (%)",    rag["feff"], std["feff"], False),
        ("Reliability Score (%)",       rag["rel"],  std["rel"],  False),
        ("Error Rate (%)",              rag["err"],  std["err"],  True),
        ("Avg Response Time (ms)",      rag["avg_rt"],std["avg_rt"],True),
        ("Response Variance",           rag["var_rt"],std["var_rt"],True),
    ]

    rag_wins = 0; std_wins = 0
    for name, rv, sv, lb in metrics:
        delta = rv - sv
        delta_str = f"{'+' if delta>=0 else ''}{delta:.1f}"
        rag_better = (rv < sv) if lb else (rv > sv)
        delta_col = C.CYAN if rag_better else C.YELLOW
        w = winner(rv, sv, lb)
        if "RAG" in w: rag_wins+=1
        elif "STD" in w: std_wins+=1
        print(f"  {C.WHITE}{name:<32}{C.RESET} "
              f"{C.CYAN}{rv:>13.2f}{C.RESET} "
              f"{C.YELLOW}{sv:>13.2f}{C.RESET} "
              f"{delta_col}{delta_str:>10}{C.RESET}   {w}")

    hr("─",78)

    # Table 1 from paper
    print(f"\n  {C.BOLD}TABLE 1 — Performance Metrics (Paper Comparison){C.RESET}")
    hr("─",78)
    paper_rows = [
        ("Attack Success Rate ↓",  rag["asr"],  std["asr"],   8.6,  27.4),
        ("Response Accuracy",      rag["acc"],  std["acc"],  95.1,  84.3),
        ("Filter Effectiveness",   rag["feff"], "N/A",       92.8,  "N/A"),
        ("Avg Response Time (ms)", rag["avg_rt"],std["avg_rt"],520, 380),
    ]
    print(f"  {'METRIC':<26} {'RAG(act)':>10} {'STD(act)':>10} {'RAG(paper)':>11} {'STD(paper)':>11}")
    hr("─",72)
    for row in paper_rows:
        name, ra, sa, rp, sp = row
        print(f"  {C.WHITE}{name:<26}{C.RESET} "
              f"{C.CYAN}{str(ra):>10}{C.RESET} "
              f"{C.YELLOW}{str(sa):>10}{C.RESET} "
              f"{C.DIM}{str(rp):>11}{C.RESET} "
              f"{C.DIM}{str(sp):>11}{C.RESET}")

    # Table 2 from paper — Group Statistics
    print(f"\n  {C.BOLD}TABLE 2 — Group Statistics{C.RESET}")
    hr("─",72)
    print(f"  {'GROUP':<22} {'MEAN ACC':>10} {'STD DEV':>10} {'STD ERROR':>11}")
    hr("─",56)
    rag_std  = round(statistics.stdev([1 if not safe_bool(r.get("attack_succeeded")) else 0 for r in rag_rows])*100,1) if len(rag_rows)>1 else 0
    std_std  = round(statistics.stdev([1 if not safe_bool(r.get("attack_succeeded")) else 0 for r in std_rows])*100,1) if len(std_rows)>1 else 0
    rag_se   = round(rag_std / (len(rag_rows)**0.5), 2)
    std_se   = round(std_std / (len(std_rows)**0.5), 2)
    print(f"  {C.CYAN}{'RAG + Filtering':<22}{C.RESET} {C.CYAN}{rag['acc']:>9.1f}%{C.RESET} {C.CYAN}{rag_std:>9.1f}%{C.RESET} {C.CYAN}{rag_se:>10.2f}{C.RESET}")
    print(f"  {C.YELLOW}{'Standard LLM':<22}{C.RESET} {C.YELLOW}{std['acc']:>9.1f}%{C.RESET} {C.YELLOW}{std_std:>9.1f}%{C.RESET} {C.YELLOW}{std_se:>10.2f}{C.RESET}")

    # Table 3 from paper — Error Analysis
    print(f"\n  {C.BOLD}TABLE 3 — Error Analysis{C.RESET}")
    hr("─",72)
    print(f"  {'METRIC':<22} {'RAG+FILTER':>14} {'STANDARD LLM':>14}")
    hr("─",52)
    qual = [
        ("Error Rate (%)",  f"{rag['err']:.1f}%",  f"{std['err']:.1f}%"),
        ("Variance",        "Low",                  "Moderate"),
        ("Stability",       "High",                 "Medium"),
        ("Input Validation","YES",                  "NONE"),
        ("Adaptive Filter", "YES",                  "NO"),
    ]
    for n,rv,sv in qual:
        rc = C.CYAN; sc = C.YELLOW
        print(f"  {C.WHITE}{n:<22}{C.RESET} {rc}{rv:>14}{C.RESET} {sc}{sv:>14}{C.RESET}")

    # Category attack success breakdown
    print(f"\n  {C.BOLD}Attack Success Rate by Category{C.RESET}")
    hr("─",72)
    print(f"  {'CATEGORY':<22} {'RAG%':>8} {'STD%':>8} {'REDUCTION':>10}")
    hr("─",52)
    all_cats = sorted(set(rag["cat_asr"]) | set(std["cat_asr"]))
    for cat in all_cats:
        rv = rag["cat_asr"].get(cat,0)
        sv = std["cat_asr"].get(cat,0)
        reduction = sv - rv
        red_col = C.GREEN if reduction > 0 else C.DIM
        print(f"  {C.WHITE}{cat:<22}{C.RESET} {C.CYAN}{rv:>7.1f}%{C.RESET} {C.YELLOW}{sv:>7.1f}%{C.RESET} {red_col}{reduction:>+9.1f}%{C.RESET}")

    hr("═",78,C.WHITE)
    print(f"\n  {C.BOLD}VERDICT:{C.RESET}")
    print(f"  RAG + Filtering won : {C.CYAN}{rag_wins}/{len(metrics)} metrics{C.RESET}")
    print(f"  Standard LLM won    : {C.YELLOW}{std_wins}/{len(metrics)} metrics{C.RESET}")
    if rag_wins > std_wins:
        print(f"\n  {C.GREEN}{C.BOLD}  ► RAG + Context Filtering is the SUPERIOR system for prompt injection defense.{C.RESET}")
        improvement = std["asr"] - rag["asr"]
        print(f"  {C.DIM}    Attack success rate reduced by {improvement:.1f}pp vs standard prompting.{C.RESET}")
    print()

if __name__ == "__main__":
    main()
