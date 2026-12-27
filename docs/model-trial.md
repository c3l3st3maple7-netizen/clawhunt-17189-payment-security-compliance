# 模型试做记录 · #17189

- **目的**：交付前验证 `instruction.md` 足以让模型从零实现任务并通过判分（AC5）。
- **试做模型**：`claude`（任务作者同系列模型；在隔离目录 `.trial-17189/` 中仅依据 `instruction.md` 与 `starter/` 桩重新实现，不参考 `solution/` 代码）。
- **试做时间**：2026-12-27T01:40:00Z（UTC）。
- **环境**：Python 3.12.16 · sqlite3 · 无网络（pytest 夹具禁用 socket）。
- **输入**：`instruction.md`（14,604 字符）+ `starter/app/*`（192 字符）；估算 `tokens_in = ceil(chars/4) = 3699`。
- **产出**：`.trial-17189/app/clearing_security.py`（444 行，16,845 字符）；估算 `tokens_out = ceil(chars/4) = 4212`。
- **判分（全量）**：`HARBOR_WORKDIR=.trial-17189 python3 -m pytest tests/test_outputs.py` → **53 passed in 0.15s**（exit 0，实测 0.381 秒）。
- **结论**：`instruction.md` 中的 5 个常量、1 个 frozen dataclass、12 个异常（含基类）、17 个函数、6 张表列、判定顺序、HMAC 公式与整数时间戳规范化、宽限与时间窗的含等号边界、canonical JSON 的确切结构（`{"action","actor","at","payload"}` + `sort_keys` + `separators=(",",":")` + `ensure_ascii=False`）足以复现判分行为；无需查看参考解。
- **对抗性 QA 暴露的题面缺口（已在试做前修复）**：初版题面仅 6 条概述，未列公共符号、表结构、异常基类、判定顺序、`canonical_json` 字段结构、时间戳规范化与等号边界，且 `mask_phone` 与测试口径不一致 —— 见 `docs/PROVENANCE.md`。
- **局限**：不是第三方盲测模型；tokens 为字符数估算（未接真实分词器）。
