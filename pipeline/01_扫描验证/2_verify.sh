#!/bin/bash
# 阶段②-2: 合并所有分段并 zdns 验证（约 1-2 小时）
cd /opt/scandata
cat scan_part_*.csv > scan_full.csv
echo "合并完成: $(wc -l < scan_full.csv) 个候选 IP"
sed 's/^/probe.example-cp.me,/' scan_full.csv > zdns_input.txt
./zdns A --input-file zdns_input.txt --prefix RANDOM --threads 2000 \
  --network-timeout 3 --retries 1 > verify_raw.json 2>zdns_err.log
python3 filter_pass.py
