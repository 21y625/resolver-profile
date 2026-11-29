#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""模型对比: RF vs LinearSVC, 并测试"高置信度过滤"策略

同 train_classifier.py 的特征, 换模型对比, 看:
  1. 整体准确率
  2. 高置信度子集(预测概率>=阈值)的准确率与覆盖率
     —— 画像场景要的是"有把握才标", 高置信子集准才是真准
"""
import csv
import joblib
import numpy as np
from scipy.sparse import hstack, csr_matrix
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split

from train_classifier import manual_features, CATEGORIES, BRAND_KW


def load_data(path):
    domains, cats = [], []
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            domains.append(row["domain"])
            cats.append(row["category"])
    cat_to_id = {c: i for i, c in enumerate(CATEGORIES)}
    y = np.array([cat_to_id[c] for c in cats])
    return domains, y


def conf_threshold_report(clf, X_te, y_te, thresholds=(0.3, 0.5, 0.7)):
    """高置信度过滤: 只统计'有把握'的预测"""
    proba = clf.predict_proba(X_te)
    conf = proba.max(axis=1)          # 每个样本的最大类别概率
    pred = proba.argmax(axis=1)
    for t in thresholds:
        mask = conf >= t              # 只看有把握的样本
        n = mask.sum()
        if n == 0:
            continue
        acc = accuracy_score(y_te[mask], pred[mask])
        print("  置信度>=%.1f: 准确率 %.3f | 覆盖 %.1f%% 样本" % (
            t, acc, 100.0 * n / len(y_te)))


def main():
    domains, y = load_data("dmoz_train.csv")
    X_manual = np.array([manual_features(d) for d in domains])
    tfidf = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4),
                            max_features=3000, sublinear_tf=True)
    X_tfidf = tfidf.fit_transform(domains)
    X = hstack([csr_matrix(X_manual), X_tfidf]).tocsr()
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42)

    models = {
        "RandomForest": RandomForestClassifier(
            n_estimators=200, class_weight="balanced",
            n_jobs=-1, random_state=42),
        "LinearSVC": CalibratedClassifierCV(
            LinearSVC(class_weight="balanced", random_state=42, max_iter=5000),
            cv=3),
        "Ensemble(RF+SVC)": VotingClassifier(
            [("rf", RandomForestClassifier(
                n_estimators=200, class_weight="balanced",
                n_jobs=-1, random_state=42)),
             ("svc", CalibratedClassifierCV(
                 LinearSVC(class_weight="balanced", random_state=42,
                           max_iter=5000), cv=3))],
            voting="soft"),
    }
    best = None
    for name, m in models.items():
        print("=== %s ===" % name)
        m.fit(X_tr, y_tr)
        print("  整体准确率: %.3f" % accuracy_score(y_te, m.predict(X_te)))
        conf_threshold_report(m, X_te, y_te)
        if best is None or accuracy_score(y_te, m.predict(X_te)) > \
                accuracy_score(y_te, best.predict(X_te)):
            best = m
            best_name = name

    print("\n保存最优模型 %s" % best_name)
    joblib.dump({"clf": best, "tfidf": tfidf}, "func_classifier.joblib")
    print("已更新 -> func_classifier.joblib")


if __name__ == "__main__":
    main()
