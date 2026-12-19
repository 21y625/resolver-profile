#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAPE 分类核心(自包含, 从 portrait.py 提取): ML三级分类 + 规则表
模型与数据路径全部指向本目录下的 data/ 子目录
"""
import os
import struct
import sys
from array import array

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))  # 01_代码/05_分析查看 -> 项目根
MAGIC = b"CP4B"
DATA_DIR = os.path.join(HERE, "data")


# ---- ML 功能分类器(可选): 模型文件在旁且装了 sklearn 时自动启用 ----
# 三级分类策略: ML 高置信度 -> 规则版命中 -> 未分类
try:
    import joblib
    import numpy as _np
    import re as _re
    from scipy.sparse import hstack as _hstack, csr_matrix as _csr
    _MODEL_PATH = os.path.join(DATA_DIR, "func_classifier_small.joblib")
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
