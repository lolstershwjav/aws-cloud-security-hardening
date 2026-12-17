"""Offline Terraform JSON plan security assessment."""
import argparse,json
from pathlib import Path
from html import escape
from .controls import evaluate,compare

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--before",type=Path,default=Path("fixtures/before.json"))
    p.add_argument("--after",type=Path,default=Path("fixtures/after.json"))
    p.add_argument("--output",type=Path,default=Path("out"))
    args=p.parse_args()
    before=evaluate(json.loads(args.before.read_text()))
    after=evaluate(json.loads(args.after.read_text()))
    summary=compare(before,after)
    args.output.mkdir(parents=True,exist_ok=True)
    for name,obj in [("baseline",before),("hardened",after),("summary",summary)]:
        (args.output/f"{name}.json").write_text(json.dumps(obj,indent=2)+"\n")
    table="".join("<tr>"+"".join(f"<td>{escape(str(r[k]))}</td>" for k in ("control","resource","title","severity","status","remediation"))+"</tr>" for r in after)
    stats="".join(f"<div><small>{escape(k)}</small><strong>{v}</strong></div>" for k,v in summary["after"].items())
    (args.output/"dashboard.html").write_text(f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>AWS hardening control results</title><style>body{{font:15px system-ui;color:#193448;background:#f4f7fa;margin:0}}header{{background:#16324b;color:#fff;padding:30px}}main{{padding:24px}}section{{display:flex;gap:12px}}section div{{padding:16px;border:1px solid #dce4ed;background:white;border-radius:10px;min-width:120px}}strong{{display:block;font-size:30px}}table{{border-collapse:collapse;background:white;width:100%}}td,th{{padding:10px;text-align:left;border-bottom:1px solid #dce4ed}}th{{background:#e6eef4}}</style><header><h1>Cloud security | Control verification</h1><p>Offline Terraform plan assessment · no cloud deployment</p></header><main><section>{stats}</section><h2>Control results</h2><table><tr><th>Control</th><th>Resource</th><th>Objective</th><th>Severity</th><th>Result</th><th>Recommendation</th></tr>{table}</table></main></html>""")
    print(json.dumps(summary,indent=2))
if __name__=="__main__":main()
