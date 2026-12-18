// 共享样本：由原控制台 PRESETS 原样提取，供离线演示。
      window.CAPE_SAMPLES = {
        "121.101.135.1": {
          ip: "121.101.135.1",
          tag: "实测样本",
          archetype: "综合骨干节点 · 实测样本",
          probeNote: "第二轮 10 天连续探测",
          metrics: {
            total_probes: 534225,
            total_hits: 503024,
            hit_rate: 94.16,
            hit_domains: 9360
          },
          composition: [
            { category: "未分类",   domains: 5131, hits: 168175, ratio: 54.8 },
            { category: "科技工具", domains: 1141, hits: 36849,  ratio: 12.2 },
            { category: "机构",     domains: 701,  hits: 23219,  ratio: 7.5 },
            { category: "企业",     domains: 662,  hits: 21089,  ratio: 7.1 },
            { category: "电商",     domains: 392,  hits: 11565,  ratio: 4.2 },
            { category: "健康",     domains: 347,  hits: 11661,  ratio: 3.7 },
            { category: "娱乐",     domains: 269,  hits: 8619,   ratio: 2.9 },
            { category: "体育",     domains: 193,  hits: 6376,   ratio: 2.1 },
            { category: "金融",     domains: 170,  hits: 5930,   ratio: 1.8 },
            { category: "视频",     domains: 114,  hits: 3660,   ratio: 1.2 },
            { category: "游戏",     domains: 110,  hits: 3745,   ratio: 1.2 },
            { category: "新闻",     domains: 101,  hits: 3367,   ratio: 1.1 },
            { category: "社交",     domains: 18,   hits: 504,    ratio: 0.2 },
            { category: "基础设施", domains: 11,   hits: 351,    ratio: 0.1 }
          ],
          top_domains: [
            { domain: "gamepass.com",         category: "游戏",     hits: 48, days: 11, source: "ML集成",   conf: 0.91, roots: ["game", "pass"], top3: [{category:"游戏",prob:91.2},{category:"娱乐",prob:5.4},{category:"科技工具",prob:2.1}] },
            { domain: "internetwarriors.net", category: "科技工具", hits: 48, days: 11, source: "ML集成",   conf: 0.84, roots: ["internet", "net"] },
            { domain: "arizona.edu",          category: "机构",     hits: 48, days: 11, source: "规则兜底", conf: 0.96, roots: [".edu", "arizona"] },
            { domain: "blismedia.com",        category: "科技工具", hits: 48, days: 11, source: "ML集成",   conf: 0.78, roots: ["blis", "media"] },
            { domain: "emarsys.net",          category: "科技工具", hits: 48, days: 11, source: "ML集成",   conf: 0.82, roots: ["emarsys", "net"] },
            { domain: "colostate.edu",        category: "机构",     hits: 48, days: 11, source: "规则兜底", conf: 0.95, roots: [".edu", "state"] },
            { domain: "mtv.com",              category: "视频",     hits: 48, days: 11, source: "ML集成",   conf: 0.93, roots: ["mtv", "tv"] },
            { domain: "uky.edu",              category: "机构",     hits: 48, days: 11, source: "规则兜底", conf: 0.95, roots: [".edu", "uky"] },
            { domain: "bmwgroup.com",         category: "企业",     hits: 48, days: 11, source: "ML集成",   conf: 0.88, roots: ["bmw", "group"] },
            { domain: "pinklion.io",          category: "科技工具", hits: 48, days: 11, source: "ML集成",   conf: 0.74, roots: [".io", "lion"] },
            { domain: "jd.com",               category: "电商",     hits: 44, days: 11, source: "ML集成",   conf: 0.94, roots: ["jd", "shop"] },
            { domain: "dxy.cn",               category: "健康",     hits: 41, days: 10, source: "ML集成",   conf: 0.87, roots: ["dxy", "med"] },
            { domain: "eastmoney.com",        category: "金融",     hits: 39, days: 10, source: "ML集成",   conf: 0.90, roots: ["money", "fin"] },
            { domain: "hupu.com",             category: "体育",     hits: 37, days: 9,  source: "ML集成",   conf: 0.83, roots: ["hupu", "sport"] },
            { domain: "thepaper.cn",          category: "新闻",     hits: 36, days: 10, source: "ML集成",   conf: 0.86, roots: ["paper", "news"] },
            { domain: "douban.com",           category: "娱乐",     hits: 34, days: 9,  source: "ML集成",   conf: 0.79, roots: ["douban", "film"] },
            { domain: "weibo.com",            category: "社交",     hits: 31, days: 8,  source: "ML集成",   conf: 0.89, roots: ["weibo", "sns"] },
            { domain: "akadns.net",           category: "基础设施", hits: 45, days: 11, source: "L1基础设施", conf: 0.98, roots: ["aka", "dns"] },
            { domain: "doubleclick.net",      category: "基础设施", hits: 42, days: 11, source: "L1基础设施", conf: 0.99, roots: ["click", "ad"] },
            { domain: "shopify.com",          category: "电商",     hits: 35, days: 9,  source: "ML集成",   conf: 0.88, roots: ["shop", "ify"] },
            { domain: "webmd.com",            category: "健康",     hits: 33, days: 9,  source: "规则兜底", conf: 0.92, roots: ["web", "md"] },
            { domain: "reuters.com",          category: "新闻",     hits: 32, days: 8,  source: "ML集成",   conf: 0.91, roots: ["reuters", "news"] },
            { domain: "x92k-edge.net",        category: "未分类",   hits: 24, days: 6,  source: "ML集成",   conf: 0.24, roots: ["edge", "net"], top3: [{category:"科技工具",prob:24.1},{category:"企业",prob:19.6},{category:"基础设施",prob:14.2}] }
          ],
          insights: [
            { title: "科技工具与机构类呈双核领跑", desc: "在已分类域名中，科技工具 (12.2%, 1,141 域名) 与机构 (7.5%, 701 域名) 合计贡献近半数有效缓存信号，兼具开发运维与高校/研究流量特征。" },
            { title: "高留存骨干缓存与长尾特征并存", desc: "整体命中率达 94.16%（503,024 / 534,225），高频 Top 域名连续 11 天保持 100% 留存，同时存在 54.8% 国际化长尾未分类域名。" },
            { title: "基础设施噪音占比极低且已精准剔除", desc: "L1 规则过滤 11 个 CDN / 广告追踪域名，有效防止背景遥测请求扭曲主体网络用户功能画像。" }
          ]
        },

        "202.112.14.151": {
          ip: "202.112.14.151",
          tag: "高校科研网示例",
          archetype: "CERNET 高校科研网",
          probeNote: "教育网典型节点 10 天探测",
          metrics: {
            total_probes: 482600,
            total_hits: 428549,
            hit_rate: 88.80,
            hit_domains: 7840
          },
          composition: [
            { category: "机构",     domains: 2227, hits: 91307,  ratio: 28.4 },
            { category: "科技工具", domains: 1693, hits: 72799,  ratio: 21.6 },
            { category: "未分类",   domains: 1458, hits: 41890,  ratio: 18.6 },
            { category: "视频",     domains: 533,  hits: 21853,  ratio: 6.8 },
            { category: "企业",     domains: 423,  hits: 14805,  ratio: 5.4 },
            { category: "新闻",     domains: 361,  hits: 12996,  ratio: 4.6 },
            { category: "电商",     domains: 329,  hits: 10857,  ratio: 4.2 },
            { category: "娱乐",     domains: 251,  hits: 8785,   ratio: 3.2 },
            { category: "社交",     domains: 204,  hits: 7548,   ratio: 2.6 },
            { category: "健康",     domains: 133,  hits: 4123,   ratio: 1.7 },
            { category: "体育",     domains: 94,   hits: 3102,   ratio: 1.2 },
            { category: "金融",     domains: 71,   hits: 2272,   ratio: 0.9 },
            { category: "游戏",     domains: 47,   hits: 1739,   ratio: 0.6 },
            { category: "基础设施", domains: 16,   hits: 512,    ratio: 0.2 }
          ],
          top_domains: [
            { domain: "ieee.org",        category: "机构",     hits: 48, days: 11, source: "规则兜底", conf: 0.97, roots: ["ieee", ".org"] },
            { domain: "github.com",      category: "科技工具", hits: 48, days: 11, source: "ML集成",   conf: 0.96, roots: ["git", "hub"] },
            { domain: "icourse163.org",  category: "机构",     hits: 47, days: 11, source: "规则兜底", conf: 0.95, roots: ["course", "edu"] },
            { domain: "cnki.net",        category: "机构",     hits: 46, days: 11, source: "规则兜底", conf: 0.96, roots: ["cnki", "acad"] },
            { domain: "bilibili.com",    category: "视频",     hits: 45, days: 11, source: "ML集成",   conf: 0.94, roots: ["bili", "video"] },
            { domain: "arxiv.org",       category: "机构",     hits: 44, days: 11, source: "规则兜底", conf: 0.95, roots: ["arxiv", ".org"] },
            { domain: "stackoverflow.com", category: "科技工具", hits: 43, days: 10, source: "ML集成", conf: 0.92, roots: ["stack", "dev"] },
            { domain: "overleaf.com",    category: "科技工具", hits: 41, days: 10, source: "ML集成",   conf: 0.88, roots: ["leaf", "tex"] },
            { domain: "tsinghua.edu.cn", category: "机构",     hits: 40, days: 11, source: "规则兜底", conf: 0.98, roots: [".edu.cn", "uni"] },
            { domain: "zhihu.com",       category: "社交",     hits: 38, days: 10, source: "ML集成",   conf: 0.85, roots: ["zhihu", "qa"] },
            { domain: "springer.com",    category: "机构",     hits: 37, days: 9,  source: "ML集成",   conf: 0.89, roots: ["spring", "pub"] },
            { domain: "csdn.net",        category: "科技工具", hits: 36, days: 10, source: "ML集成",   conf: 0.91, roots: ["csdn", "code"] },
            { domain: "jd.com",          category: "电商",     hits: 31, days: 8,  source: "ML集成",   conf: 0.93, roots: ["jd", "shop"] },
            { domain: "nature.com",      category: "新闻",     hits: 30, days: 9,  source: "ML集成",   conf: 0.84, roots: ["nature", "sci"] },
            { domain: "cloudflare-dns.com", category: "基础设施", hits: 42, days: 11, source: "L1基础设施", conf: 0.99, roots: ["cloud", "dns"] }
          ],
          insights: [
            { title: "极强学术科研与高校教学信号", desc: "机构类占比高达 28.4%（2,227 域名），ieee.org、cnki.net、arxiv.org 与 icourse163.org 全周期满勤留存，呈现典型校园网画像。" },
            { title: "开发者工具链访问密度突出", desc: "科技工具占比 21.6%，github.com、overleaf.com、stackoverflow.com 连续 10~11 天命中，反映密集的理工科研与论文写作活动。" },
            { title: "伴随年轻群体知识视频偏好", desc: "视频类 (6.8%) 以 bilibili.com 领衔，呈现课后网课学习与泛知识内容消费融合特征，游戏与金融类占比极低。" }
          ]
        },

        "114.114.114.114": {
          ip: "114.114.114.114",
          tag: "企业办公网示例",
          archetype: "综合企业办公专线",
          probeNote: "政企办公网段 10 天探测",
          metrics: {
            total_probes: 618400,
            total_hits: 564228,
            hit_rate: 91.24,
            hit_domains: 11240
          },
          composition: [
            { category: "企业",     domains: 2720, hits: 106080, ratio: 24.2 },
            { category: "科技工具", domains: 2079, hits: 85239,  ratio: 18.5 },
            { category: "未分类",   domains: 1956, hits: 54768,  ratio: 17.4 },
            { category: "金融",     domains: 1360, hits: 57120,  ratio: 12.1 },
            { category: "机构",     domains: 809,  hits: 29124,  ratio: 7.2 },
            { category: "电商",     domains: 629,  hits: 21386,  ratio: 5.6 },
            { category: "新闻",     domains: 506,  hits: 17710,  ratio: 4.5 },
            { category: "社交",     domains: 360,  hits: 12960,  ratio: 3.2 },
            { category: "视频",     domains: 281,  hits: 8992,   ratio: 2.5 },
            { category: "健康",     domains: 214,  hits: 6634,   ratio: 1.9 },
            { category: "娱乐",     domains: 135,  hits: 4050,   ratio: 1.2 },
            { category: "体育",     domains: 101,  hits: 3131,   ratio: 0.9 },
            { category: "游戏",     domains: 56,   hits: 1624,   ratio: 0.5 },
            { category: "基础设施", domains: 34,   hits: 1088,   ratio: 0.3 }
          ],
          top_domains: [
            { domain: "aliyun.com",       category: "科技工具", hits: 48, days: 11, source: "ML集成",   conf: 0.95, roots: ["ali", "yun"] },
            { domain: "feishu.cn",        category: "企业",     hits: 48, days: 11, source: "ML集成",   conf: 0.93, roots: ["feishu", "oa"] },
            { domain: "cmbchina.com",     category: "金融",     hits: 47, days: 11, source: "ML集成",   conf: 0.96, roots: ["cmb", "bank"] },
            { domain: "dingtalk.com",     category: "企业",     hits: 47, days: 11, source: "ML集成",   conf: 0.94, roots: ["ding", "talk"] },
            { domain: "huaweicloud.com",  category: "科技工具", hits: 45, days: 11, source: "ML集成",   conf: 0.92, roots: ["huawei", "cloud"] },
            { domain: "icbc.com.cn",      category: "金融",     hits: 44, days: 11, source: "规则兜底", conf: 0.97, roots: ["icbc", "bank"] },
            { domain: "wps.cn",           category: "企业",     hits: 43, days: 11, source: "ML集成",   conf: 0.90, roots: ["wps", "doc"] },
            { domain: "eastmoney.com",    category: "金融",     hits: 41, days: 10, source: "ML集成",   conf: 0.91, roots: ["east", "money"] },
            { domain: "gitlab.com",       category: "科技工具", hits: 40, days: 10, source: "ML集成",   conf: 0.94, roots: ["git", "lab"] },
            { domain: "gov.cn",           category: "机构",     hits: 38, days: 10, source: "规则兜底", conf: 0.98, roots: [".gov.cn", "gov"] },
            { domain: "caixin.com",       category: "新闻",     hits: 36, days: 9,  source: "ML集成",   conf: 0.88, roots: ["caixin", "fin"] },
            { domain: "jd.com",           category: "电商",     hits: 33, days: 9,  source: "ML集成",   conf: 0.92, roots: ["jd", "b2b"] },
            { domain: "wechat.com",       category: "社交",     hits: 32, days: 10, source: "ML集成",   conf: 0.90, roots: ["we", "chat"] },
            { domain: "cdn-static.cn",    category: "基础设施", hits: 44, days: 11, source: "L1基础设施", conf: 0.98, roots: ["cdn", "static"] }
          ],
          insights: [
            { title: "企业协同 SaaS 与云基础设施高度集中", desc: "企业类 (24.2%) 与科技工具 (18.5%) 合计超过 42%，feishu.cn、dingtalk.com、aliyun.com、wps.cn 呈工作日强周期驻留特征。" },
            { title: "金融与财税办公流量显著高于均值", desc: "金融类达 12.1%（1,360 域名），cmbchina.com、icbc.com.cn、eastmoney.com 命中频次稳定，符合商务与企业财务结算场景。" },
            { title: "娱乐与游戏类流量明显受限", desc: "游戏 (0.5%) 与娱乐 (1.2%) 处于全样本最低区间，体现标准办公网络策略与工作日访问纪律。" }
          ]
        },

        "223.5.5.5": {
          ip: "223.5.5.5",
          tag: "商业宽带网示例",
          archetype: "居民商业宽带接入网",
          probeNote: "家庭宽带汇聚节点 10 天探测",
          metrics: {
            total_probes: 590840,
            total_hits: 549068,
            hit_rate: 92.93,
            hit_domains: 10580
          },
          composition: [
            { category: "视频",     domains: 2370, hits: 104280, ratio: 22.4 },
            { category: "社交",     domains: 1566, hits: 67338,  ratio: 14.8 },
            { category: "未分类",   domains: 1502, hits: 45060,  ratio: 14.2 },
            { category: "电商",     domains: 1227, hits: 50307,  ratio: 11.6 },
            { category: "游戏",     domains: 995,  hits: 42785,  ratio: 9.4 },
            { category: "娱乐",     domains: 825,  hits: 31350,  ratio: 7.8 },
            { category: "科技工具", domains: 656,  hits: 22960,  ratio: 6.2 },
            { category: "新闻",     domains: 434,  hits: 15190,  ratio: 4.1 },
            { category: "健康",     domains: 296,  hits: 9768,   ratio: 2.8 },
            { category: "金融",     domains: 254,  hits: 8636,   ratio: 2.4 },
            { category: "企业",     domains: 190,  hits: 6080,   ratio: 1.8 },
            { category: "体育",     domains: 148,  hits: 5032,   ratio: 1.4 },
            { category: "机构",     domains: 85,   hits: 2635,   ratio: 0.8 },
            { category: "基础设施", domains: 32,   hits: 992,    ratio: 0.3 }
          ],
          top_domains: [
            { domain: "iqiyi.com",       category: "视频",     hits: 48, days: 11, source: "ML集成",   conf: 0.96, roots: ["iqiyi", "video"] },
            { domain: "bilibili.com",    category: "视频",     hits: 48, days: 11, source: "ML集成",   conf: 0.95, roots: ["bili", "tv"] },
            { domain: "taobao.com",      category: "电商",     hits: 47, days: 11, source: "ML集成",   conf: 0.97, roots: ["taobao", "mall"] },
            { domain: "pinduoduo.com",   category: "电商",     hits: 46, days: 11, source: "ML集成",   conf: 0.94, roots: ["pdd", "shop"] },
            { domain: "qq.com",          category: "社交",     hits: 48, days: 11, source: "ML集成",   conf: 0.96, roots: ["qq", "im"] },
            { domain: "wechat.com",      category: "社交",     hits: 47, days: 11, source: "ML集成",   conf: 0.95, roots: ["we", "chat"] },
            { domain: "douyin.com",      category: "视频",     hits: 46, days: 11, source: "ML集成",   conf: 0.93, roots: ["douyin", "live"] },
            { domain: "mihoyo.com",      category: "游戏",     hits: 44, days: 11, source: "ML集成",   conf: 0.92, roots: ["mihoyo", "game"] },
            { domain: "xiaohongshu.com", category: "社交",     hits: 43, days: 10, source: "ML集成",   conf: 0.90, roots: ["xhs", "note"] },
            { domain: "jd.com",          category: "电商",     hits: 42, days: 10, source: "ML集成",   conf: 0.95, roots: ["jd", "shop"] },
            { domain: "youku.com",       category: "视频",     hits: 40, days: 10, source: "ML集成",   conf: 0.94, roots: ["youku", "tv"] },
            { domain: "meituan.com",     category: "电商",     hits: 39, days: 10, source: "ML集成",   conf: 0.89, roots: ["meituan", "o2o"] },
            { domain: "weibo.com",       category: "社交",     hits: 38, days: 10, source: "ML集成",   conf: 0.91, roots: ["weibo", "sns"] },
            { domain: "netease.com",     category: "娱乐",     hits: 37, days: 9,  source: "ML集成",   conf: 0.87, roots: ["163", "music"] },
            { domain: "alipay.com",      category: "金融",     hits: 35, days: 9,  source: "ML集成",   conf: 0.94, roots: ["ali", "pay"] },
            { domain: "adservice.cn",    category: "基础设施", hits: 43, days: 11, source: "L1基础设施", conf: 0.99, roots: ["ad", "srv"] }
          ],
          insights: [
            { title: "音视频与即时社交主导大众消费流量", desc: "视频 (22.4%) 与社交 (14.8%) 位居前二，iqiyi.com、bilibili.com、douyin.com、qq.com 全时段高频驻留，呈现鲜明家庭宽带娱乐属性。" },
            { title: "电商购物与泛娱乐游戏活跃度双高", desc: "电商 (11.6%)、游戏 (9.4%) 与娱乐 (7.8%) 合计接近三成，taobao.com、pinduoduo.com 与 mihoyo.com 留存率稳定。" },
            { title: "高中文有效覆盖与低办公占比", desc: "中文主流消费域名覆盖率达 85.8%，而机构 (0.8%) 与企业 (1.8%) 占比极低，与高校/政企网络形成清晰分层。" }
          ]
        }
      };
