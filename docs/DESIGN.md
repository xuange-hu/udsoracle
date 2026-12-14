# udsoracle · 设计说明

## 定位
从 ISO-TP/UDS 报文 trace 反推 ECU 会话与安全等级状态机，自动抓出「未解锁就写数据」等状态违规。

## 核心机制
11 帧回放：10 03→扩展会话，27 01/02→解锁 level 2；default 会话下 2E 写入被判 UO001 critical

## 数据流
输入 → 解析/归一 → 规则匹配/状态机 → Report（单一数据源） → text/json 两种渲染。

## 约定
- 两格式同结论：渲染层只读同一个 Report，不各自判断。
- 静默可见：无 finding 时写 note 说明检测边界。
- 零第三方依赖：全部用 Python 标准库实现解析器。

## 后续
支持 Seed-Key 算法识别；导入 candump 格式；与 vehsec 的 UDS Lab 联动出题
