# 云桥 · Cloud Bridge

<img src="plugin/assets/icon.png" width="80" height="80" alt="云桥">

在 Gemini 或 ChatGPT 里讨论方案，让本机 Cindy 在独立会话中执行。云端可以查看你共享的历史、代码和改动，继续原任务，取回结果。

**[许可条款](LICENSE) · [使用指南](docs/guide.md) · [权限与数据流](SECURITY.md) · [核对安装包](#核对安装包) · [开发与测试](#开发与测试)**

## 使用许可

Copyright 2026 myczh-1。自 v1.3.1 起，云桥采用 [Apache License 2.0 加 Commons Clause 1.0](LICENSE)，源码公开，限制转售。

- 可以个人使用、在公司内部使用、修改和免费分享。分发时请按许可保留声明和署名，并标明改动。
- 未经另行授权，不得向第三方有偿提供全部或主要价值来自云桥功能的产品或服务，例如换名转卖插件或以云桥为主体的收费托管。
- 将云桥用于开发其他产品并不自动触发上述限制。具体范围以 [完整条款](LICENSE) 为准。

## 怎么用

- **接着讨论已有项目**　从 Cindy 的任务菜单选择「共享给云端」和「参与讨论」。在云端让它查找这个项目，阅读最近的对话和 Git 差异。无需复制整段聊天。
- **启动一个新任务**　在允许执行的客户端里交代目标和验收条件。云桥创建独立的 Cindy 任务。继续修改时沿用原任务 ID，避免重复执行。

需要 Cindy 0.1.174 或以上版本，以及能添加自定义 MCP 服务器的云端账号。托管隧道依赖本机的 `cloudflared`。首次安装仅监听本机，公网、会话共享和直接写文件默认关闭。

> 建议首次只共享一个不含敏感数据的测试项目。两个客户端共用共享范围。允许协同执行后，本地 Agent 可以按自身权限操作，即使直接写文件开关已关闭。

## 源码导航

| 要检查的问题 | 对应文件与入口 |
| --- | --- |
| 插件向 Cindy 申请了哪些能力？ | [plugin/ghost.json](plugin/ghost.json) 的 `agent`、`node` 和 `tools` |
| 谁能访问、客户端能做什么？ | [plugin/node/worker.cjs](plugin/node/worker.cjs) 的 `startConsent`、`exchange`、`authorized`、`permitted` |
| 文件能读到哪里？ | 同一文件的 `resolveWorkdir`、`resolveWithin` 和 `toolWriteFile` |
| 任务在哪执行？ | [plugin/main.js](plugin/main.js) 中的 `cindy.tasks` 调用 |
| 怎么启动和恢复通道？ | `startTunnel`、`stopTunnel` 和 `bootstrapTunnel` |
| 密钥如何复制、重置和撤销？ | [plugin/clients.js](plugin/clients.js) 和 worker 的 `manageClient` |

## 核对安装包

本仓库从 **v1.3.0** 建立版本记录。拿到安装包后，使用对应版本的源码，在仓库根目录执行以下命令。验证过程只读取 ZIP 内容，不会执行插件。

```sh
python3 tests/verify_package.py /path/to/cloud-bridge-1.3.1.cindy
```

脚本比较文件清单和每个文件的字节内容。它会拒绝多余文件、缺失文件和重复路径。结果一致说明安装包内容与当前检出的源码相同。还需自行确认源码来源与授权范围。

此前发布的首份 1.3.0 安装包的 SHA-256 为 `f717b562e080497bf4af5fd52b9718eb065f8d4861e1ff113d084077ad7a8524`。重新打包可能因 ZIP 时间戳得到不同摘要。

## 开发与测试

插件源码在 [plugin/](plugin/) 下，无需安装 npm 依赖。用 Cindy 的插件打包工具 `ghost_forge_pack` 选择该子目录。使用生成的 `.cindy` 安装前，先运行上面的比对。

在 macOS 或 Linux 使用 Node.js 22 或以上版本，从仓库根目录执行以下测试。测试使用临时用户目录、模拟会话和临时密钥。OAuth 与子进程测试会监听本机随机端口，无需公网域名。

```sh
node tests/sharing.cjs
node tests/sharing-paths.cjs
node tests/oauth.cjs
node tests/recovery.cjs
node tests/child.cjs
```

`tests/sharing-paths.cjs` 覆盖 Windows 下正斜杠 / 反斜杠项目目录的共享校验，也可在 macOS、Linux 上运行。

可选的 `node tests/ui.cjs` 使用本机 Chrome 和可供 Node 加载的 `playwright-core`，以模拟数据检查深浅色及窄屏。以上测试未覆盖真实云端客户端与所有网络环境。

## 反馈

一般问题请提供版本、操作系统、通道模式、复现步骤和脱敏错误。安全问题请参阅 [安全说明](SECURITY.md)。请勿上传密钥、完整日志、会话记录或个人配置目录。
