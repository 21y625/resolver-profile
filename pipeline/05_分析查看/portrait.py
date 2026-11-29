#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""解析器画像管线 v0 —— 对单个解析器: 探测结果 -> 分类 -> 画像报告

数据流(管线):
  res_<IP>.bin(10天探测) -> 提取命中域名 -> 分类 -> 聚合 -> 画像报告
    分类: 恶意域名查名单类别表(malware/phishing/...);
          良性域名走三级规则(后缀->子域名->关键词->未分类)

用法:
  python portrait.py 121.101.135.1        # 生成该解析器的画像报告
  python portrait.py                      # 交互模式, 反复输入 IP
输出:
  屏幕打印画像; 同目录生成 portrait_report_<IP>.txt(带BOM, 记事本可看)
零依赖, 只需 Python 3; 从任意目录运行均可(路径自动定位)。
"""
import os
import struct
import sys
from array import array

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))  # 01_代码/05_分析查看 -> 项目根
MAGIC = b"CP4B"

# ---- ML 功能分类器(可选): 模型文件在旁且装了 sklearn 时自动启用 ----
# 三级分类策略: ML 高置信度 -> 规则版命中 -> 未分类
try:
    import joblib
    import numpy as _np
    import re as _re
    from scipy.sparse import hstack as _hstack, csr_matrix as _csr
    _MODEL_PATH = os.path.join(HERE, "func_classifier.joblib")
    _BUNDLE = joblib.load(_MODEL_PATH) if os.path.exists(_MODEL_PATH) else None
except Exception:
    _BUNDLE = None
ML_CONF = 0.30     # 置信度阈值: 低于此值的预测不采用, 回退规则版
                   # 集成模型, 覆盖率优先: 0.30=DMOZ口径69%准/覆盖50%

# 类别顺序与训练时一致(数字标签 -> 中文类别)
ML_CATS = ["视频", "电商", "游戏", "新闻", "金融",
           "社交", "机构", "体育", "健康", "娱乐", "科技工具", "企业"]
# 品牌词根表(与训练脚本相同, ML 特征 B 组要用同一套)
ML_BRAND_KW = {
    "视频": ["bilibili", "iqiyi", "youku", "douyin", "kuaishou", "youtube", "mgtv", "video", "movie", "tv", "douyu", "qidian", "zongheng", "changba", "tangdou", "yinyuetai", "lmfestival", "ilmfestiva", "filmfestiv", "themovie", "theatre", "cinema", "movies", "rivein", "films", "efilm", "tfilm"],
    "电商": ["taobao", "tmall", "pinduoduo", "amazon", "ebay", "alibaba", "shop", "mall", "buy", "store", "yougou", "furniture", "gallery", "jewelry", "antique", "flowers", "niature", "stitch", "potter", "gifts", "quilt", "stamp", "cloth", "wear", "doll", "bead", "soap", "toys"],
    "游戏": ["steam", "game", "mihoyo", "hoyoverse", "nintendo", "xbox", "playstation", "arcade", "gaming", "17173", "4399", "miyoushe", "sanguosha", "xoyo", "tgbus", "a9vg", "minecraft", "ridgeclu", "bridgec", "egames", "gamers", "chessc", "cheats", "-games", "ogames", "tgame", "rgame", "sgame", "ygame", "ngame", "gamec", "clan", "quiz", "sims", "rcad", "cgam"],
    "新闻": ["news", "sina", "sohu", "toutiao", "xinhua", "ifeng", "bbc", "cnn", "daily", "press", "media", "thepaper", "qstheory", "cankaoxiaoxi", "dzwww", "newspaper", "observer", "journali", "reporter", "tribune", "gazette", "courier", "herald", "tynews", "ntimes", "nnews", "anews"],
    "金融": ["bank", "pay", "alipay", "paypal", "fund", "invest", "finance", "money", "credit", "loan", "icbc", "abchina", "ccb", "cmbchina", "pingan", "insurance", "financial", "capital", "mortg", "tgage", "rtga"],
    "社交": ["weibo", "wechat", "douban", "zhihu", "facebook", "twitter", "chat", "forum", "social", "bbs", "tieba", "xiaohongshu", "sogou", "fanfou", "eastday", "weddings", "ewedding", "awedding", "weddingc", "marriage", "nwedding", "celebra", "singles", "ceremon", "dating", "lawyer", "bridal", "bride"],
    "机构": ["edu", "gov", "school", "university", "college", "institute", "academy", "library", "cnki", "wanfangdata", "sciencenet", "kaoyan", "fenbi", "homeschool", "universit", "colleges", "ncollege", "teacher", "spanish", "waldorf", "scholar", "alumni", "study"],
    "体育": ["sport", "fifa", "nba", "football", "soccer", "golf", "tennis", "fitness", "gym", "race", "hupu", "hoopchina", "dongqiudi", "zhibo8", "golfclub", "athletic", "racing", "horse", "ikido", "arat", "aiki", "bike", "egol"],
    "健康": ["health", "med", "doctor", "clinic", "hospital", "pharma", "dental", "care", "diet", "dxy", "boohee", "kq88", "animalhosp", "lhospital", "alhospi", "therapy", "surge", "heal"],
    "娱乐": ["music", "fun", "radio", "mp3", "band", "star", "idol", "ktv", "entertain", "vineyards", "charters", "guitars", "winery", "cruise", "wines", "yacht", "ewine", "brew", "sail", "jazz", "chor", "hony", "symp"],
    "科技工具": ["software", "app", "download", "tech", "code", "dev", "tool", "cloud", "data", "database", "github", "gitlab", "python", "linux", "opensource", "webdesign", "-software", "computer", "hosting", "website", "inux"],
    "企业": ["corp", "inc", "ltd", "group", "company", "holding", "industries", "enterprise", "global", "intl", "llc", "architects", "equipment", "engineer", "textile"],
}


def _manual_features(d):
    """与训练脚本完全相同的 A+B 组特征(18 个数字)"""
    d = d.lower()
    length = len(d)
    labels = d.count(".") + 1
    has_hyphen = 1 if "-" in d else 0
    digits = sum(c.isdigit() for c in d)
    digit_ratio = digits / length if length else 0
    runs = _re.findall(r"\d+", d)
    max_consec = max((len(r) for r in runs), default=0)
    switches = sum(1 for i in range(1, length)
                   if d[i].isdigit() != d[i - 1].isdigit())
    vowels = sum(d.count(v) for v in "aeiou")
    vowel_ratio = vowels / length if length else 0
    feats = [length, labels, has_hyphen, digits, digit_ratio,
             max_consec, switches, vowel_ratio]
    # A2 组: TLD 布尔特征(与训练脚本完全一致)
    for tld in ["com", "net", "org", "edu", "gov", "cn",
                "de", "ru", "jp", "io", "co", "info"]:
        feats.append(1 if d.endswith("." + tld) else 0)
    for cat in ML_CATS:
        feats.append(sum(1 for kw in ML_BRAND_KW[cat] if kw in d))
    return feats


def ml_classify(d):
    """ML 分类: 返回 (类别, 置信度); 无模型或特征失败返回 (None, 0)"""
    if _BUNDLE is None:
        return None, 0
    try:
        m = _np.array([_manual_features(d)])
        t = _BUNDLE["tfidf"].transform([d])
        X = _hstack([_csr(m), t]).tocsr()
        proba = _BUNDLE["clf"].predict_proba(X)[0]
        i = int(proba.argmax())
        return ML_CATS[i], float(proba[i])
    except Exception:
        return None, 0

# 按轮次配置: (名称, bin目录, 良性列表, 恶意类别列表) —— 与 query_ip.py 一致
ROUNDS = [
    ("第二轮", os.path.join("03_数据", "第二轮_1031-1109", "探测数据", "out_g2b"),
     os.path.join("03_数据", "第二轮_1031-1109", "域名列表", "lists2", "domains_g2_benign.csv"),
     os.path.join("03_数据", "第二轮_1031-1109", "域名列表", "lists2_enriched", "domains_g2_mal_cat.csv")),
    ("第一轮", os.path.join("03_数据", "第一轮_1012-1021", "探测数据", "out_g2"),
     os.path.join("03_数据", "第一轮_1012-1021", "域名列表", "lists", "domains_g2_benign.csv"),
     os.path.join("03_数据", "第一轮_1012-1021", "域名列表", "lists_enriched", "domains_g2_mal_cat.csv")),
]

# ---- 功能分类规则表(与 解析器画像/classify.py 同款, 内嵌保持自包含) ----
SUFFIX_CAT = [
    (".tv", "视频"), (".games", "游戏"), (".shop", "电商"), (".store", "电商"),
    (".news", "新闻"), (".edu", "机构"), (".gov", "机构"), (".mil", "机构"),
]
SUB_CAT = [
    ("mail", "基础设施"), ("smtp", "基础设施"), ("imap", "基础设施"),
    ("cdn", "基础设施"), ("static", "基础设施"), ("img", "基础设施"),
    ("api", "基础设施"),
]
KEYWORD_CAT = [
    ("bilibili", "视频"), ("iqiyi", "视频"), ("youku", "视频"),
    ("douyin", "视频"), ("kuaishou", "视频"), ("youtube", "视频"),
    ("mgtv", "视频"), ("video", "视频"), ("tv", "视频"),
    ("pinduoduo", "电商"), ("taobao", "电商"), ("tmall", "电商"),
    ("jingdong", "电商"), ("jd", "电商"), ("1688", "电商"),
    ("amazon", "电商"), ("ebay", "电商"), ("suning", "电商"),
    ("mall", "电商"), ("shop", "电商"),
    ("mihoyo", "游戏"), ("hoyoverse", "游戏"), ("steam", "游戏"),
    ("nintendo", "游戏"), ("playstation", "游戏"), ("xbox", "游戏"),
    ("game", "游戏"),
    ("toutiao", "新闻"), ("xinhuanet", "新闻"), ("people", "新闻"),
    ("ifeng", "新闻"), ("sina", "新闻"), ("sohu", "新闻"),
    ("163", "新闻"), ("cnn", "新闻"), ("bbc", "新闻"), ("news", "新闻"),
    ("alipay", "金融"), ("paypal", "金融"), ("icbc", "金融"),
    ("abchina", "金融"), ("ccb", "金融"), ("fund", "金融"),
    ("bank", "金融"), ("pay", "金融"),
    ("weixin", "社交"), ("wechat", "社交"), ("qq", "社交"),
    ("weibo", "社交"), ("douban", "社交"), ("zhihu", "社交"),
    ("tiktok", "社交"), ("facebook", "社交"), ("instagram", "社交"),
    ("twitter", "社交"), ("reddit", "社交"), ("telegram", "社交"),
    ("discord", "社交"),
]


# ---- 无信息域名(CDN/广告/跟踪/统计等): 优先于一切判断, 归"基础设施" ----
# 这些域名字符串不携带功能语义, ML 会把它们硬塞进 10 类之一(错误)
INFRA_SUB = ["cdn", "static", "img", "api", "mail", "smtp", "imap",
             "ads", "ad", "track", "tracker", "stats", "stat",
             "analytics", "pixel", "beacon", "telemetry", "metrics",
             "ns1", "ns2", "assets", "smetrics", "click", "log"]
INFRA_KW = ["hittail", "intellitxt", "doubleclick", "googlesyndication",
            "taboola", "outbrain", "adserver", "adsense", "adservice",
            "cloudfront", "fastly", "akamai", "ampproject",
            "scorecardresearch", "quantserve", "casalemedia",
            "adnxs", "criteo", "pubmatic", "rubiconproject",
            "omtrdc", "demdex", "everesttech"]


def is_infra(d):
    """无信息域名判断: 子域名标签相等 -> 知名服务商词根子串"""
    labels = d.split(".")
    for sub in INFRA_SUB:
        if sub in labels:
            return True
    for kw in INFRA_KW:
        if kw in d:
            return True
    return False


def rule_classify(d):
    """规则版分类(兜底): 后缀 -> 功能子域名 -> 关键词 -> 未分类"""
    for suf, cat in SUFFIX_CAT:
        if d.endswith(suf):
            return cat
    labels = d.split(".")
    for sub, cat in SUB_CAT:
        if sub in labels:
            return cat
    for label in labels:
        for kw, cat in KEYWORD_CAT:
            if kw in label:
                return cat
    return "未分类"


def classify_func(d):
    """四级分类: 基础设施 -> ML 高置信度 -> 规则版命中 -> 未分类"""
    if is_infra(d):
        return "基础设施"
    cat, conf = ml_classify(d)
    if cat is not None and conf >= ML_CONF:
        return cat
    return rule_classify(d)


# ---- bin 读取与列表加载(与 resolver_viewer.py 同一格式) ----
def read_bin(path):
    with open(path, "rb") as f:
        b = f.read(17)
        if len(b) < 17 or b[:4] != MAGIC:
            return None
        _, _, day0, n, nd = struct.unpack("=4sBIII", b)
        size = 4 + 6 * n
        out = {i: [0, 0, 0, 0, {}] for i in range(n)}
        for k in range(nd):
            f.seek(17 + k * size)
            blk = f.read(size)
            if len(blk) < size or blk[:4] == b"\0" * 4:
                continue
            day, = struct.unpack("=I", blk[:4])
            if day == 0:
                continue
            probes = array("H"); probes.frombytes(blk[4:4 + 2 * n])
            hits = array("H"); hits.frombytes(blk[4 + 2 * n:4 + 4 * n])
            tmo = array("H"); tmo.frombytes(blk[4 + 4 * n:4 + 6 * n])
            for i in range(n):
                out[i][0] += probes[i]
                out[i][1] += hits[i]
                out[i][2] += tmo[i]
                out[i][4][day] = (probes[i], hits[i], tmo[i])
                if hits[i]:
                    out[i][3] += 1
        return out, day0, nd


def load_domains(benign_csv, mal_csv):
    """按 id 定位拼出 [域名, 类别, TTL组]; 类别只认恶意表的第4列"""
    doms = {}
    for fn, has_cat in ((benign_csv, False), (mal_csv, True)):
        for ln in open(fn, encoding="utf-8", errors="ignore"):
            p = ln.strip().split(",")
            if len(p) >= 3 and p[0].isdigit():
                cat = p[3] if has_cat and len(p) > 3 else "-"
                doms[int(p[0])] = (p[1], cat, int(p[2]))
    return [doms.get(i + 1, ("?", "-", 0)) for i in range(max(doms))]


# ---- 聚合 ----
def aggregate(data, doms):
    """输入 bin 数据与域名表, 输出画像各维度统计
    返回 dict: 总览/安全维度/行为维度/高频列表"""
    func = {}    # 功能类别 -> [域名数, 命中数]
    rows = []    # (命中数, 命中天数, 域名, 类别, TTL组)
    for i, v in data.items():
        if v[1] == 0:
            continue
        d, cat, g = doms[i] if i < len(doms) else ("?", "?", 0)
        if cat != "-":
            continue                  # 有恶意标签的域名: 纯功能画像不统计
        cat = classify_func(d)
        e = func.setdefault(cat, [0, 0])
        e[0] += 1
        e[1] += v[1]
        rows.append((v[1], v[3], d, cat, g))
    tot_p = sum(v[0] for v in data.values())
    tot_h = sum(v[1] for v in data.values())
    tot_t = sum(v[2] for v in data.values())
    n_hit = sum(1 for v in data.values() if v[1] > 0)   # 全部命中域名数
    return {
        "tot_p": tot_p, "tot_h": tot_h, "tot_t": tot_t, "n_hit": n_hit,
        "func": sorted(func.items(), key=lambda x: -x[1][1]),
        "rows": sorted(rows, key=lambda r: (-r[0], -r[1], r[2])),
    }


def render(ip, round_name, agg):
    L = []
    w = L.append
    w("=" * 68)
    w("  解析器画像报告 · %s （%s探测）" % (ip, round_name))
    w("=" * 68)
    w("")
    w("【基础指标】")
    w("  有缓存命中的域名 %d 个 | 总命中 %d 次 | 总探测 %d" % (
        agg["n_hit"], agg["tot_h"], agg["tot_p"]))
    w("  整体命中率 %.2f%% | 总超时 %d" % (
        100.0 * agg["tot_h"] / agg["tot_p"] if agg["tot_p"] else 0, agg["tot_t"]))
    w("")
    w("【功能维度】访问构成（域名数 / 命中次数）")
    fn = sum(n for _, (n, _) in agg["func"])
    for cat, (n, h) in agg["func"]:
        w("  %-10s %6d 个域名(%4.1f%%)   %8d 次命中" % (
            cat, n, 100.0 * n / fn if fn else 0, h))
    w("")
    w("【高频域名 Top 15】")
    w("  %-40s %-10s %8s %6s" % ("域名", "类别", "命中", "天数"))
    for hits, days, d, cat, _ in agg["rows"][:15]:
        w("  %-40s %-10s %8d %6d" % (d[:40], cat, hits, days))
    return "\n".join(L)


def portrait(ip):
    for name, binrel, benrel, malrel in ROUNDS:
        binpath = os.path.join(ROOT, binrel, "res_" + ip + ".bin")
        if not os.path.exists(binpath):
            continue
        r = read_bin(binpath)
        if r is None:
            print("[!] %s 的 bin 损坏" % ip)
            return False
        data, day0, ndays = r
        doms = load_domains(os.path.join(ROOT, benrel), os.path.join(ROOT, malrel))
        agg = aggregate(data, doms)
        text = render(ip, name, agg)
        print(text)
        out = "portrait_report_%s.txt" % ip
        with open(out, "w", encoding="utf-8-sig") as f:
            f.write(text + "\n")
        print("\n报告已写出 -> %s" % os.path.abspath(out))
        return True
    print("[!] 没找到 %s 的探测数据（不在这两轮的 1000 台解析器里）" % ip)
    return False


def main():
    if len(sys.argv) > 1:
        portrait(sys.argv[1])
        return
    print("==== 缓存潜望镜 · 解析器画像 ====")
    print("输入 IP 回车生成画像报告；输入 q 退出")
    print("现成示例: 121.101.135.1 (第二轮·命中率94%)")
    while True:
        try:
            ip = input("\nIP> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not ip:
            continue
        if ip.lower() in ("q", "quit", "exit"):
            break
        portrait(ip)


if __name__ == "__main__":
    main()
