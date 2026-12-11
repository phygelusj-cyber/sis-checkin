# SIS 论坛自动打卡

- **每天通过 GitHub Actions 定时运行（每天 8 个时间窗口）**
- **Python 3.11**
- **支持多个账号**
- 抢首签：23:50 预登录全部账号，0 点过后提交第 1 次卡
- 冗余机制：第 2/3 卡各有 3 个时间窗口，错过自动用下一个
- 管理员专属打卡（staffcheckin）：普通账号自动跳过
- WxPusher 结果推送：逐账号明细（登录 / 今日各次打卡时间 / 本次动作 / 管理打卡）

## 使用说明

### 1. 检查仓库设置

在 `Settings` → `Actions` → `General` → `Workflow permissions` 中选择 **Read and write permissions**，以便自保活工作流使用 `GITHUB_TOKEN` 提交更新时间。

同时确认仓库未被归档；归档状态可在 `Settings` → `General` → `Danger Zone` 中检查。

### 2. 配置账号

在 `Settings` → `Secrets and variables` → `Actions` → `New repository secret` 添加以下 Repository secrets：

| Name | Value |
|---|---|
| `SIS_USER_1` | 账号 1 用户名 |
| `SIS_PASS_1` | 账号 1 密码 |
| `SIS_QUESTION_1` | 账号 1 安全提问关键字（母亲/爷爷/出生/老师/计算机/餐馆/驾照） |
| `SIS_ANSWER_1` | 账号 1 安全提问答案 |
| `SIS_TOTP_1` | 账号 1 两步验证密钥（未开启则不建此项） |
| `SIS_USER_2` ~ `SIS_USER_4` | 账号 2~4，格式同上 |
| `WXPUSHER_SPT` | WxPusher 的 SPT 码，用于结果推送 |

- 账号按序号自动发现：配了 `_1` 到 `_4` 就跑 4 个号，少配就少跑。
- 不要把账号密码直接写入代码或工作流。
- **提问 Secret 必须填中文关键字**（如 `老师`），填单个数字会导致日志中该字符被掩码成 `***`。

### 3. 启用 GitHub Actions

打开仓库上方的 **Actions**。第一次使用时，可能需要点击 **I understand my workflows, go ahead and enable them**。

### 4. 触发运行

工作流按北京时间定时自动运行：

| 北京时间 | 任务 |
|---|---|
| 23:50 | 预登录全部账号 → 等待 0 点首签 |
| 00:10 | 首签兜底（已成功则自动跳过） |
| 05:10 / 06:40 / 08:10 | 第 2 次打卡（三重冗余） |
| 11:00 / 12:30 / 16:00 | 第 3 次打卡（三重冗余） |

手动触发：Actions 页面选择工作流 → **Run workflow**。

### 5. 查看结果

打开 **Actions**，选择对应的工作流运行记录查看日志（时间戳为北京时间）。

每次运行结束后，WxPusher 会推送汇总：每个账号是否登录成功、当日 3 次打卡各自的状态与时间、本次执行了第几次打卡、管理打卡结果。

## 运行环境

- GitHub Actions：`ubuntu-latest`
- Python：`3.11`
- 定时任务：每天 8 次打卡运行 + 1 次保活检查

## 注意事项

- 凭据通过 GitHub Actions Repository secrets 注入。
- 自保活工作流每天检查一次，距上次提交满 30 天才自动更新仓库，避免定时任务因长期无活动而被停用。
- 本地 `.env` 仅用于本地测试，已被 `.gitignore` 忽略，**永远不要手动提交**。
- 论坛侧改密码 / 重绑两步验证后，需同步更新对应的 Secrets。
- 提交前务必 `git status` 检查，确认无敏感文件（.env、*.html、*.log）混入。
