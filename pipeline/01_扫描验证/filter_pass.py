#!/usr/bin/env python3
import json
OUR = "43.134.56.104"
out = set()
for line in open("/opt/scandata/verify_raw.json"):
    line = line.strip()
    if not line:
        continue
    try:
        d = json.loads(line)
    except Exception:
        continue
    for mod, r in d.get("results", {}).items():
        data = r.get("data") or {}
        answers = data.get("answers") or []
        for a in answers:
            if a.get("answer") == OUR:
                out.add(data.get("resolver", "").split(":")[0])
                break
with open("/opt/scandata/resolvers_pass.csv", "w") as f:
    f.write("\n".join(sorted(out)) + "\n")
print(f"通过验证的开放解析器: {len(out)} 个 -> resolvers_pass.csv")
