# CAPE 接口契约（前端开发唯一依据）

> 本文件是前后端协作的"合同"。**任何字段变更必须先改这里，再改代码。**
> 前端开发请对照本文 + `backend/sample.json`，不必依赖真实后端。

## 一、接口定义

```
GET /api/portrait?ip=<解析器IP>

成功：HTTP 200，返回 JSON（结构见第二节）
失败：
  该 IP 无探测数据      → HTTP 404  {"error": "no data for this ip"}
  参数缺失/格式错误      → HTTP 422  {"error": "invalid ip"}
```

## 二、返回 JSON 结构

```json
{
  "ip": "121.101.135.1",
  "metrics": {
    "total_probes": 534225,
    "total_hits": 503024,
    "hit_rate": 94.16,
    "hit_domains": 9360
  },
  "composition": [
    {"category": "科技工具", "domains": 1141, "hits": 36849, "ratio": 12.2}
  ],
  "top_domains": [
    {"domain": "gamepass.com", "category": "游戏", "hits": 48, "days": 11}
  ]
}
```

## 三、字段说明

| 字段 | 类型 | 说明 |
|---|---|---|
| ip | string | 查询的解析器 IP（原样回传） |
| metrics.total_probes | int | 总探测次数 |
| metrics.total_hits | int | 总缓存命中次数 |
| metrics.hit_rate | float | 整体命中率（百分比数值，如 94.16 表示 94.16%，前端自行加 % 符号） |
| metrics.hit_domains | int | 有缓存命中的域名个数 |
| composition | array | 功能类别构成，**已按域名数降序排列**，包含"未分类" |
| composition[].category | string | 类别名（14 种：12 个业务类 + 基础设施 + 未分类） |
| composition[].domains | int | 该类别的命中域名数 |
| composition[].hits | int | 该类别的命中次数合计 |
| composition[].ratio | float | 域名数占比（百分比数值，同 hit_rate 约定） |
| top_domains | array | 高频命中域名，**按命中次数降序，最多 20 条** |
| top_domains[].domain | string | 域名 |
| top_domains[].category | string | 该域名的分类结果 |
| top_domains[].hits | int | 命中次数 |
| top_domains[].days | int | 命中天数 |

## 四、约定（避免联调扯皮）

1. 所有百分比都是**数值不带 % 号**（94.16 而不是 "94.16%"），前端负责格式化
2. composition **始终包含全部出现过的类别**（包括"未分类"），前端不必处理缺失
3. 数组**已排序**，前端直接渲染，不要自己排序
4. 字段名全部小写 + 下划线（snake_case），不要驼峰
5. 前端本地调试后端地址：`http://127.0.0.1:8000`（可改）

## 五、本地起假后端（后端未完成时）

```bash
pip install fastapi uvicorn
cd backend
uvicorn app:app --reload
# 浏览器打开 http://127.0.0.1:8000/api/portrait?ip=121.101.135.1
```

假后端对**任何 IP** 都返回 sample.json 里的数据（联调前的行为）。
