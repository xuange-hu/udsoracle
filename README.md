# udsoracle


[![ci](https://github.com/xuange-hu/udsoracle/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/udsoracle/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/udsoracle/releases/tag/v1)

> **汽车安全 / UDS 诊断** · 零依赖 · 证据式输出 · 两种格式同一结论

## 定位（一句话）
从 ISO-TP/UDS 报文 trace 反推 ECU 会话与安全等级状态机，自动抓出「未解锁就写数据」等状态违规。

## 市场痛点
UDS 攻击链依赖会话/安全等级顺序，人工逐帧读 trace 极慢；状态机错了整条链就废。

## 三步跑通

```bash
cd udsoracle
python -m pip install "udsoracle @ git+https://github.com/xuange-hu/udsoracle@v1"
python -m udsoracle demo --dir demo-out --format json
```

第一条命令输出：

```text
udsoracle report
  frames parsed       : 12
  final session       : default
  final security lvl  : 0
  state events        : 6
  findings            : 1
  [session_change] L1 SessionControl -> extended (security reset)  raw=1003
  [seed          ] L3 SecurityAccess requestSeed level 0x01  raw=2701
  [key           ] L5 SecurityAccess sendKey -> unlocked 0x02  raw=270212345678
  [write         ] L7 WriteDataByIdentifier WriteDataByIdentifier  raw=2EF1900102
  [session_change] L9 SessionControl -> default (security reset)  raw=1001
  [write         ] L11 WriteDataByIdentifier WriteDataByIdentifier  raw=2EF190DEAD
  [critical] UO001 L11 write attempted in default session with no security access  raw=2EF190DEAD
  note: state machine inferred from observed frames only; unobserved branches are unknown
```

不传 `--format` 默认 text；传 `--format json` 得到结构化结果，两种格式**共用同一 Report**，结论一致。
`--fail-on` 可设门禁（默认 none，不拦截）；有发现时按严重级返回 exit 1。

## 配置文件
`config/example.yaml` 给出关键可调参数（本工具本体零依赖，配置示例用于说明可调维度与集成方式）。

## 验证标准

```bash
PYTHONPATH=src python -m pytest -q -o addopts=
```

- 全部测试通过（本仓 10 项）
- text 与 json 的 finding 数与规则号一致
- demo 在干净目录可复现，输出含真实证据行
- 空输入必须产出可见 note（「无发现 ≠ 安全」）

## 设计身份

1. **证据可复核**：每条结论带行号 + 原始证据行，能自己验证而非被信任。
2. **静默即失败**：无命中时显式说明检测边界，不让用户误以为通过即安全。
3. **异常兜底宽**：解析失败给明确错误，不吞掉、不裸栈。

## 可扩展方向
支持 Seed-Key 算法识别；导入 candump 格式；与 vehsec 的 UDS Lab 联动出题

## 许可
MIT · xuange-hu
