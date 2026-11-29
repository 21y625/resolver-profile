#!/bin/bash
# 阶段②-1: 全 IPv4 分段扫描
# 用法: ./1_scan.sh <速率pps> <总段数> <第几段(从0开始)>
# 例:   ./1_scan.sh 20000 4 0   → 4段中的第1段（约13小时）
# 速率参考: 20M 带宽 → 20000（安全值，30k 会撞带宽上限导致假完成）
set -e
cd /opt/scandata
RATE=${1:-20000}
SHARDS=${2:-4}
SHARD=${3:-0}
HEX=$(python3 -c "import dns.message; print(dns.message.make_query('probe.example-cp.me','A').to_wire().hex())")
sudo -n zmap -p 53 --probe-module=udp --probe-args="hex:$HEX" \
  -r "$RATE" --shards "$SHARDS" --shard "$SHARD" --seed 20261007 \
  --max-sendto-failures 1000 \
  --output-fields=saddr -o scan_part_${SHARD}.csv 2>&1 | tee scan_part_${SHARD}.log
# 真完成校验: zmap 正常跑完会打印 "completed"；提前退出（如发送失败）则报错
if grep -q "completed" scan_part_${SHARD}.log; then
  echo "第 ${SHARD} 段完成: $(wc -l < scan_part_${SHARD}.csv) 个活跃 IP -> scan_part_${SHARD}.csv"
else
  echo "!! 第 ${SHARD} 段未正常完成（zmap 提前退出），请检查日志后重跑本段"
  exit 1
fi
