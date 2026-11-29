#!/bin/bash
# 阶段②全自动: 顺序跑完全部分段 + 自动验证
# 用法: ./run_all.sh [速率pps] [总段数]
# 例:   ./run_all.sh 20000 4
# 中断后重跑: 已完成段跳过（以 zmap 的 completed 标记为准），半截段自动清掉重跑
set -e
cd /opt/scandata
RATE=${1:-20000}
SHARDS=${2:-4}
for i in $(seq 0 $((SHARDS-1))); do
  if grep -q "completed" scan_part_${i}.log 2>/dev/null; then
    echo "== 第 ${i} 段已完成，跳过 =="
    continue
  fi
  rm -f scan_part_${i}.csv scan_part_${i}.log
  echo "== 开始第 ${i}/${SHARDS} 段 =="
  ./1_scan.sh "$RATE" "$SHARDS" "$i"
done
echo "== 全部分段完成，自动开始验证（约1-2小时）=="
./2_verify.sh
echo "== 全部完成！合格解析器名单: resolvers_pass.csv =="
