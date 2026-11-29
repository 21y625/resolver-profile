#!/bin/bash
# 三过滤器串联: ①IP编码域名法 ②RD=0非递归测试 ③9档TTL阶梯+ASN排除
# 前置: 阶段②已完成(resolvers_pass.csv 存在); BIND zone 已更新并 reload;
#       query.log 已开启(见 deploy/bind/named.conf.local)
# 用法: ./filters_run.sh [输入名单] [TTL间隔秒]
set -e
cd /opt/scandata
IN=${1:-resolvers_pass.csv}
INT=${2:-60}

echo "== 过滤器① IP编码域名法 (排除转发器) =="
python3 filter1_ipencoded.py "$IN" f1
echo "== 过滤器② RD=0 非递归测试 =="
python3 filter2_rd0.py f1_pass.csv f2
echo "== 过滤器③ 9档TTL阶梯 + 大供应商ASN =="
python3 filter3_ttl.py f2_pass.csv f3 "$INT"
echo "== 三过滤器全部完成! 最终可用解析器名单: f3_pass.csv =="
wc -l f1_pass.csv f2_pass.csv f3_pass.csv
