# 运行环境 · #17189 支付清结算权限与合规加固：双人复核退款、渠道密钥轮换、回调验签防重放与哈希链审计

- **运行时**：Python 3.12.x（开发/判分实测 Python 3.12.16），仅标准库 + `sqlite3`（SQLite 单文件数据库，实测 SQLite 3.46.1）；无第三方运行时依赖。
- **网络**：无网络访问（no network access；判分测试用 autouse 夹具禁用 `socket.socket` / `socket.create_connection`）。不需要任何账号、密钥、外网或付费服务，无需 GPU 或容器权限。
- **操作系统**：Linux / macOS（任意有 Python 3.12 + sqlite3 的系统）。金额统一为整数分（cents），时间戳统一为 Unix 秒（float，callback 的 `timestamp` 为整数秒）；时区无关；所有时间由调用方以 `now` 传入。

## 开发/判分依赖（仅这些包）

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r environment/requirements-dev.txt
```

`environment/requirements-dev.txt` 列出 `pytest`、`ruff`、`mypy`、`PyYAML`（均为 MIT/BSD 系许可），仅在开发/判分阶段使用，不随被测模块导入。

## 自检

```sh
python3 environment/check_env.py
```

检查 Python 版本 ≥ 3.12、`sqlite3` 可用及其版本、关键文件是否齐全、判分工具是否就绪。

## 一键复现 gates

```sh
sh scripts/run.sh
```

依次执行：版本 → 结构校验 → 空提交必失败 → 参考解注入 → 变异测试 → 参考解 pytest -v → ruff → mypy。
退出码 0 且最后一行输出 `ALL GATES PASSED` 表示环境可稳定复现。

## 里程碑遥测回放

```sh
python3 scripts/run_milestones.py
```

按拓扑序回放 6 个里程碑检查命令并写 `docs/run-telemetry.jsonl`。
