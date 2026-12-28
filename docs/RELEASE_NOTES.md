# Release 发布说明

## versionCode 方案

- 格式 `YYYYMMDDNN`：发布日期 + 当日序号（01–99），共 10 位，
  单调递增，小于 int32 上限。例：2026-12-29 当天第一个版本
  为 `2026122901`。
- `module.prop` 是 version 与 versionCode 的唯一真源。发版前先
  在本地改好 `module.prop` 的 `version` 与 `versionCode` 并推送，
  再触发 release workflow；tag 必须与 `module.prop` 的 version
  完全一致（无 v 前缀，如 `1.2.8-mcp13`）。
- workflow 只校验不改写：tag 与 version 不一致、versionCode
  不是 10 位 `YYYYMMDDNN`、或不大于上一个 Release tag 的
  versionCode 时 CI 直接失败。`update.json` 用同一个
  versionCode 生成，不再写回更小的值。debug workflow 同样不
  改 versionCode。
- 过渡：1.2.8-mcp12 已发布不重发。本地包 versionCode 为
  20261239，Release zip 与 update.json 为 20261228（旧 workflow
  按日期写回）。下一个版本起用新方案，`2026122901` 起步即大于
  两者，自更新判断不错乱。

## 触发 Release

1. 本地 bump `module.prop`（version + versionCode 按上方案），
   更新 CHANGELOG，推送到 master（workflow 文件改动走 ci-tmp
   重命名法，其余 snapshot 推送）。
2. Actions → release → Run workflow：分支 master，tag 填新
   version（如 `1.2.8-mcp13`），changelog 按下面格式手填或留空。
3. 成功后核对 Release zip 与 master 上 `update.json` 的
   version/versionCode/zipUrl 一致。

## changelog 手填格式

workflow 输入框里用 `|` 分隔条目，每条一行生成 `- 条目`。
例（下次触发可参考）：

```
match_rule 自动补 IP/端口默认值|mrs 规则集本地解析|维护工具 update_subscription/update_geo/update_cnip
```

留空则自动生成：取上一个 Release tag（形如 `1.2.8-mcp12`）
以来、非 merge 的提交标题，排除 `ci:`、`Delete `、
`chore(release):` 开头的仓库维护提交。手填优先，自动生成
只作兜底。
