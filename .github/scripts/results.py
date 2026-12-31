"""Prints what Remnantix stored in a finished Autopsy case, and compares it with what is expected.

results.py <case folder> [--score N] [--expected file] [--all] [--summary file.md]
"""
import argparse
import collections
import glob
import os
import re
import sqlite3
import sys

p = argparse.ArgumentParser()
p.add_argument("case")
p.add_argument("--score", type=int)
p.add_argument("--expected")
p.add_argument("--rules", default="", help="rules that must be among the findings that count")
p.add_argument("--all", action="store_true")
p.add_argument("--write", action="store_true", help="write the expected file instead of comparing")
p.add_argument("--summary")
o = p.parse_args()

db = sqlite3.connect(f"file:{glob.glob(o.case + '/autopsy.db')[0]}?mode=ro".replace("\\", "/"), uri=True)
results = {}
for art, kind, conclusion, justification, path, name, value in db.execute("""
        select a.artifact_id, t.type_name, r.conclusion, r.justification, coalesce(f.parent_path || f.name, '-'), y.type_name,
               coalesce(b.value_text, b.value_int64, b.value_int32, b.value_double)
        from blackboard_artifacts a join blackboard_artifact_types t using(artifact_type_id)
        join tsk_analysis_results r on r.artifact_obj_id = a.artifact_obj_id left join tsk_files f on f.obj_id = a.obj_id
        left join blackboard_attributes b on b.artifact_id = a.artifact_id left join blackboard_attribute_types y on y.attribute_type_id = b.attribute_type_id
        where t.type_name like 'REMNANTIX%'"""):
    r = results.setdefault(art, (kind[10:], conclusion, justification, path, {}))
    if name and name != "TSK_ASSOCIATED_ARTIFACT":
        r[4][name.replace("REMNANTIX_", "")] = str(value).replace("\r", "")

trust = [r for r in results.values() if r[0] == "EVIDENCE_TRUST"]
if not trust:
    sys.exit("Remnantix stored no result. Log: " + " | ".join(l.strip()[:200] for l in open(glob.glob(o.case + "/Log/autopsy.log.0")[0], errors="replace")
                                                             if "SEVERE" in l or "emnantix" in l)[:3000])
score = int(trust[0][4].get("SCORE", -1))
name = re.sub(r"_\d{4}_.*", "", os.path.basename(o.case.rstrip("/\\")))
print(f"== {name}: score {score}, {trust[0][1]}")
print("   checked:", trust[0][4].get("CHECKED", "").replace("\n", " "))
print("   notes:  ", trust[0][4].get("NOTES", "").replace("\n", " "))
found = [r for r in results.values() if r[0] == "TAMPERING"]
hidden = [r for r in results.values() if r[0] == "BLIND_ACTIVITY"]
titles = collections.Counter((r[1], r[4].get("CONFIDENCE", "")) for r in found)
if o.all:
    for (title, confidence), n in sorted(titles.items(), key=lambda x: str(x[0][1]), reverse=True):
        print(f"{n:5} x {confidence:5} {title}")
    shown = collections.Counter()
    for r in sorted(found, key=lambda r: str(r[4].get("CONFIDENCE", "")), reverse=True):
        shown[r[1]] += 1
        if shown[r[1]] <= 6:
            print(f"--- {r[4].get('RULE')} | {r[1]} | {r[3]}\n    {r[2]}\n    " + " ; ".join(f"{k}={v}" for k, v in sorted(r[4].items())).replace("\n", " / ")[:700])
lines = sorted(f"{r[0]} | {r[1]} | {r[3]} | " + " ; ".join(f"{k}={v}" for k, v in sorted(r[4].items())).replace("\n", "\\n") for r in results.values())
wrong = []
if o.score is not None and o.score != score:
    wrong.append(f"score {score} instead of {o.score}")
absent = [r for r in o.rules.split(",") if r and r not in [f[4].get("RULE") for f in found if float(f[4].get("CONFIDENCE", 0)) >= 40]]
if absent:
    wrong.append("not found: " + ", ".join(absent))
if o.expected and o.write:
    with open(o.expected, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
elif o.expected and os.path.exists(o.expected):
    with open(o.expected, encoding="utf-8") as f:
        expected = f.read().splitlines()
    missing, extra = [l for l in expected if l not in lines], [l for l in lines if l not in expected]
    for l in missing[:5]:
        print("   MISSING", l[:400])
    for l in extra[:5]:
        print("   EXTRA  ", l[:400])
    if missing or extra:
        wrong.append(f"{len(missing)} results missing, {len(extra)} unexpected")
    else:
        print(f"   all {len(lines)} results are exactly as on Windows")
if o.summary:
    with open(o.summary, "a", encoding="utf-8") as f:
        f.write(f"- {name}: score {score}, {len(found)} findings, {len(hidden)} traces in blind periods" + (" **" + ", ".join(wrong) + "**" if wrong else "") + "\n")
if wrong:
    sys.exit("WRONG: " + ", ".join(wrong))
