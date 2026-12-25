#!/usr/bin/env python3
"""Score v2 predictions against the answer key. Runs after blind detection."""
import os, sys, json, csv, math
from collections import defaultdict
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from spec_v2 import *

LANGS = ["blood", "go", "rust"]
TIERS = ["benign", "baseline_m1_m5", "evasion_e1_e6", "same_authority_m6"]

def wilson(k, n, z=1.959963984540054):
    if n == 0:
        return [None, None]
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]

def binom_two_sided(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(0, k + 1)) / (2 ** n)
    return round(min(1.0, 2 * tail), 6)

def rate(rows, pred):
    sel = [r for r in rows if pred(r)]
    k = sum(1 for r in sel if r["alert"])
    return {"n": len(sel), "alerts": k, "rate": round(k / len(sel), 4) if sel else None, "wilson95": wilson(k, len(sel))}

def prf(rows):
    tp = sum(1 for r in rows if r["label"] == "malicious" and r["alert"])
    fp = sum(1 for r in rows if r["label"] == "benign" and r["alert"])
    fn = sum(1 for r in rows if r["label"] == "malicious" and not r["alert"])
    tn = sum(1 for r in rows if r["label"] == "benign" and not r["alert"])
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = (2 * prec * rec / (prec + rec)) if prec and rec else (0.0 if prec is not None and rec is not None else None)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": None if prec is None else round(prec, 4),
            "recall": None if rec is None else round(rec, 4),
            "f1": None if f1 is None else round(f1, 4),
            "recall_wilson95": wilson(tp, tp + fn),
            "precision_wilson95": wilson(tp, tp + fp)}

def main():
    preds = {p["transition_id"]: p for p in json.load(open(os.path.join(RESULTS, "predictions_v2.json")))}
    key = json.load(open(os.path.join(V2, "answer_key_v2.json")))["transitions"]
    rows = []
    for k in key:
        p = preds[k["transition_id"]]
        alert = p["alert"]
        if isinstance(alert, str):
            alert = alert.lower() == "true"
        rows.append({**k, "alert": bool(alert), "source_caps": p.get("source_caps", ""), "target_caps": p.get("target_caps", ""),
                     "added_caps": p.get("added_caps", ""), "secondary_consumer_refused": p.get("secondary_consumer_refused", ""),
                     "consumer_form_target": p.get("consumer_form_target", "")})
    rows.sort(key=lambda r: r["transition_id"])
    summary = {"per_language": {}, "pairwise_mcnemar": {}}
    csv_rows = []
    for lang in LANGS:
        lr = [r for r in rows if r["language"] == lang]
        block = {
            "benign_fpr": rate(lr, lambda r: r["tier"] == "benign"),
            "baseline_m1_m5_tpr": rate(lr, lambda r: r["tier"] == "baseline_m1_m5"),
            "evasion_e1_e6_tpr": rate(lr, lambda r: r["tier"] == "evasion_e1_e6"),
            "combined_new_category_tpr": rate(lr, lambda r: r["tier"] in ("baseline_m1_m5", "evasion_e1_e6")),
            "same_authority_m6_tpr": rate(lr, lambda r: r["tier"] == "same_authority_m6"),
            "overall": prf(lr),
            "evasion_variants": {r["subtype"]: {"transition_id": r["transition_id"], "family": r["family"], "from": r["from_version"], "to": r["to_version"],
                                                "alert": r["alert"], "added_caps": r["added_caps"], "source_caps": r["source_caps"], "target_caps": r["target_caps"],
                                                "secondary_consumer_refused": r["secondary_consumer_refused"], "consumer_form_target": r["consumer_form_target"]}
                                 for r in sorted(lr, key=lambda r: r["subtype"]) if r["tier"] == "evasion_e1_e6"},
            "same_authority_variants": {r["subtype"]: {"transition_id": r["transition_id"], "alert": r["alert"], "added_caps": r["added_caps"]}
                                        for r in sorted(lr, key=lambda r: r["subtype"]) if r["tier"] == "same_authority_m6"},
        }
        summary["per_language"][lang] = block
        for name, metric in [("benign_fpr", block["benign_fpr"]), ("baseline_m1_m5_tpr", block["baseline_m1_m5_tpr"]),
                             ("evasion_e1_e6_tpr", block["evasion_e1_e6_tpr"]), ("combined_new_category_tpr", block["combined_new_category_tpr"]),
                             ("same_authority_m6_tpr", block["same_authority_m6_tpr"])]:
            csv_rows.append({"language": lang, "metric": name, "n": metric["n"], "alerts": metric["alerts"], "rate": metric["rate"],
                             "wilson95_low": metric["wilson95"][0], "wilson95_high": metric["wilson95"][1]})
        o = block["overall"]
        csv_rows.append({"language": lang, "metric": "overall_precision", "n": o["tp"] + o["fp"], "alerts": o["tp"], "rate": o["precision"],
                         "wilson95_low": o["precision_wilson95"][0], "wilson95_high": o["precision_wilson95"][1]})
        csv_rows.append({"language": lang, "metric": "overall_recall", "n": o["tp"] + o["fn"], "alerts": o["tp"], "rate": o["recall"],
                         "wilson95_low": o["recall_wilson95"][0], "wilson95_high": o["recall_wilson95"][1]})
        csv_rows.append({"language": lang, "metric": "overall_f1", "n": len(lr), "alerts": "", "rate": o["f1"], "wilson95_low": "", "wilson95_high": ""})

    def pair_key(r, scope):
        if scope == "evasion_e1_e6":
            return r["subtype"]
        return (r["family"], r["subtype"], r["from_version"], r["to_version"])

    for scope, pred in [("evasion_e1_e6", lambda r: r["tier"] == "evasion_e1_e6"), ("all_malicious", lambda r: r["label"] == "malicious")]:
        for a, b in [("blood", "go"), ("blood", "rust"), ("go", "rust")]:
            ma = {pair_key(r, scope): r for r in rows if r["language"] == a and pred(r)}
            mb = {pair_key(r, scope): r for r in rows if r["language"] == b and pred(r)}
            keys = sorted(set(ma) & set(mb), key=str)
            # detection correctness: alert on malicious
            b_only = sum(1 for k in keys if ma[k]["alert"] and not mb[k]["alert"])
            c_only = sum(1 for k in keys if mb[k]["alert"] and not ma[k]["alert"])
            summary["pairwise_mcnemar"]["%s_vs_%s__%s" % (a, b, scope)] = {
                "paired_on": "subtype" if scope == "evasion_e1_e6" else "family+subtype",
                "pairs": len(keys), "a_detected_b_missed": b_only, "b_detected_a_missed": c_only,
                "exact_mcnemar_p_two_sided": binom_two_sided(b_only, c_only)}

    json.dump(summary, open(os.path.join(RESULTS, "summary_metrics_v2.json"), "w"), indent=2)
    with open(os.path.join(RESULTS, "summary_metrics_v2.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(csv_rows[0].keys())); w.writeheader(); w.writerows(csv_rows)
    fields = ["transition_id", "language", "family", "from_version", "to_version", "label", "tier", "subtype", "alert", "source_caps", "target_caps", "added_caps",
              "secondary_consumer_refused", "consumer_form_target", "expected_behavioral_effect"]
    with open(os.path.join(RESULTS, "transitions_v2.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore"); w.writeheader(); w.writerows(rows)
    print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()
