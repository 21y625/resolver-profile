#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""第③④步: 特征提取 + 随机森林训练 + 评估

输入:  dmoz_train.csv (域名,类别 10 类, 约 10.3 万条)
输出:  func_classifier.joblib   (训练好的模型, portrait.py 加载用)
       train_report.txt         (评估报告)

特征体系(约 3000 维):
  A. 手工结构/统计特征(8 个): 长度/标签数/连字符/数字个数/数字占比/
     最长连续数字/字符-数字转换次数/元音占比
  B. 品牌词根特征(10 个): 每个类别一组品牌词根, 特征值=组内命中个数
     (规则版 classify.py 的关键词知识数值化)
  C. TF-IDF 字符 n-gram(3000 维): 域名按 . - 分词后提取 2-4 字符片段
     的加权词袋 —— 让模型自己发现"哪些字符片段有区分力"
"""
import csv
import joblib
import numpy as np
import re
from scipy.sparse import hstack, csr_matrix
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import classification_report, accuracy_score
from sklearn.model_selection import train_test_split

# ---- B. 品牌词根表: 每个类别一组关键词(继承自规则版 classify.py) ----
BRAND_KW = {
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
CATEGORIES = list(BRAND_KW.keys())   # 10 个类别, 顺序固定


def manual_features(domain):
    """A+B 手工特征: 输入域名字符串, 输出 18 个数字的列表"""
    d = domain.lower()
    # A 组: 结构/统计特征
    length = len(d)
    labels = d.count(".") + 1
    has_hyphen = 1 if "-" in d else 0
    digits = sum(c.isdigit() for c in d)
    digit_ratio = digits / length if length else 0
    # 最长连续数字: 用正则找所有数字段取最长
    runs = re.findall(r"\d+", d)
    max_consec = max((len(r) for r in runs), default=0)
    # 字符-数字转换次数: 相邻两位"数字变非数字"或反向, 计一次
    switches = sum(1 for i in range(1, length)
                   if d[i].isdigit() != d[i - 1].isdigit())
    vowels = sum(d.count(v) for v in "aeiou")
    vowel_ratio = vowels / length if length else 0
    feats = [length, labels, has_hyphen, digits, digit_ratio,
             max_consec, switches, vowel_ratio]
    # A2 组: TLD 布尔特征(常见后缀各一位)
    for tld in ["com", "net", "org", "edu", "gov", "cn",
                "de", "ru", "jp", "io", "co", "info"]:
        feats.append(1 if d.endswith("." + tld) else 0)
    # B 组: 每个类别词根命中个数
    for cat in CATEGORIES:
        feats.append(sum(1 for kw in BRAND_KW[cat] if kw in d))
    return feats


def load_data(path):
    """读训练集, 返回 (域名列表, 类别数字标签列表)"""
    domains, cats = [], []
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            domains.append(row["domain"])
            cats.append(row["category"])
    cat_to_id = {c: i for i, c in enumerate(CATEGORIES)}
    y = np.array([cat_to_id[c] for c in cats])
    return domains, y


def main():
    print("[1/3] 读数据...")
    domains, y = load_data("dmoz_train.csv")
    print("      样本 %d 条" % len(domains))

    print("[2/3] 提取特征...")
    # A+B 手工特征: 每个域名算 18 个数字 -> 二维数组
    X_manual = np.array([manual_features(d) for d in domains])
    # C TF-IDF 字符 n-gram: 按 . 和 - 分词, 统计 2-4 字符片段
    tfidf = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4),
                            max_features=3000, sublinear_tf=True,
                            token_pattern=r"[^.\-]+")
    X_tfidf = tfidf.fit_transform(domains)
    # 合并: 稠密数组 + 稀疏矩阵 -> 稀疏矩阵(横向拼接, 即加列)
    X = hstack([csr_matrix(X_manual), X_tfidf]).tocsr()
    print("      特征维度 %d" % X.shape[1])

    print("[3/3] 训练随机森林并评估...")
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42)
    clf = RandomForestClassifier(
        n_estimators=200, class_weight="balanced",
        n_jobs=-1, random_state=42)
    clf.fit(X_tr, y_tr)
    y_pred = clf.predict(X_te)

    acc = accuracy_score(y_te, y_pred)
    report = classification_report(
        y_te, y_pred, target_names=CATEGORIES, digits=3)
    print("准确率: %.3f" % acc)
    print(report)
    with open("train_report.txt", "w", encoding="utf-8") as f:
        f.write("测试集准确率: %.3f\n\n" % acc)
        f.write(report)

    # 保存模型 + 训练时用的 TF-IDF 向量器(预测新域名时必须用同一个)
    joblib.dump({"clf": clf, "tfidf": tfidf}, "func_classifier.joblib")
    print("模型已保存 -> func_classifier.joblib")


if __name__ == "__main__":
    main()
