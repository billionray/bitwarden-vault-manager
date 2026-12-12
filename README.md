# Bitwarden Vault Manager

在浏览器中管理 Bitwarden 和 Vaultwarden 个人密码库。支持官方 US、EU 及自托管服务。登录页选择「体验演示」即可用示例数据试用，刷新后重置。

## 运行

使用 Node.js 22.12+。在项目根目录执行以下命令。

```bash
npm ci
npm test
npm run build
npm start
```

浏览器打开 [本机服务](http://127.0.0.1:8080/)。`HOST` 和 `PORT` 默认为 `127.0.0.1` 和 `8080`。开发时可用 `npm run dev`。Vite 的开发和预览代理可以访问内网，仅限本机调试。

## 自托管

在「自托管 / Vaultwarden」中填 Web Vault 根地址，保留端口、子路径，省略 `/api` 和 `/identity`。点击「检测连接」检查 API。登录需邮箱、个人 API Key 的 `client_id`、`client_secret` 和主密码。主密码用于浏览器本地解密，API 凭证和访问令牌经部署的代理转发。请只使用信任的部署。

Node、Docker 和 Cloudflare Pages 默认只启用官方服务。设置 `SELF_HOSTED_BASES` 添加允许访问的根地址，多个地址用英文逗号分隔。登录地址需与配置一致。

```bash
# Node
SELF_HOSTED_BASES=https://vault.example.com/vault npm start

# Docker Compose
SELF_HOSTED_BASES=https://vault.example.com/vault docker compose up -d --build
```

- Docker 默认将容器端口映射到本机 `127.0.0.1:8080`。可用 `BIND_ADDRESS` 和 `PORT` 调整。容器内的 `localhost` 指向容器自身。
- 远程访问面板请通过 HTTPS 反向代理，转发整个站点及 `/bw-` 前缀的请求。关闭代理对 API 请求体、凭证和响应的日志与缓存。浏览器的 Web Crypto 需要安全上下文。
- 上游优先使用 HTTPS。Node 和 Docker 可显式放行隔离内网中的 HTTP 地址。自签 CA 可通过 `NODE_EXTRA_CA_CERTS` 指定证书路径，Docker 需挂载证书并传入该变量。
- Cloudflare Pages 以 `npm run build` 构建，输出目录为 `dist`。从仓库根目录部署并包含 `functions/`。在 Pages 环境变量中设置 `SELF_HOSTED_BASES` 后重新部署，仅支持允许列表中的公网 HTTPS 地址。仅上传静态文件无法代理登录请求。

## 使用与数据保护

| 版本 | 功能 |
| --- | --- |
| v1.1 | 原条目更新、写入前版本检查、合并回读校验、回收站确认和失败重试 |
| v1.2 | 密码及口令生成、TOTP、密码历史、快捷复制和高级搜索 |
| v1.3 | 合并时选择字段、批量修改网址和匹配规则、按域名或账号归类、健康分析和加密备份 |
| v1.4 | Node 与 Docker 部署、连接诊断、可选账号配置和持续集成 |
| v1.5 | 长列表按需渲染、紧凑视图、键盘导航、可调整宽度的侧栏和详情面板 |

- 用 `Ctrl/⌘ K` 打开工具，`/` 聚焦搜索。可组合 `type:login domain:example.com`、`account:alice`、`folder:"Work Mail"`、`health:weak-pw`。`older:90` 按最后修改时间筛选。`unused:90` 仅匹配开启本机记录后有已知使用时间的条目。
- 个人条目可编辑。组织条目和解密不完整的条目不参与合并。合并前核对保留项及差异。用户名、密码或 TOTP 冲突、含附件或多条记录含通行密钥时停止合并。其他条目移入回收站，永久删除不可撤销。操作记录仅保留在当前会话。
- 闲置 5 分钟自动锁定，未保存的编辑会丢失。刷新或锁定后需要主密码解锁。当前标签页的加密会话最多可用 1 小时，上游令牌可能提前过期。退出或切换账号会清除该会话。
- 「记住邮箱和地址」把这两项保存在当前浏览器。可选的本机使用记录加密保存复制登录信息及打开网址的时间，关闭即清除。站点图标和 URL 检测默认关闭，启用会由浏览器直接访问相关站点。检测失败也可能是网络或浏览器限制。
- `.bwcred` 登录文件包含服务器、邮箱、API 凭证和主密码。旧版固定密钥文件应按明文凭证保护，请用 API Key 登录后重新导出。
- `vault-backup-*.json` 是本工具的加密快照，包含个人条目、回收站和文件夹，不含组织条目及附件文件。无法解密的条目和通行密钥仅保留原始密文。可在本机只读查看，暂不支持自动还原。重要操作前请另用官方客户端导出并核验可恢复的备份。

两类文件均需至少 12 个字符的独立口令，请妥善保管文件和口令，勿提交到仓库。

## 许可

基于 [perfhelf/bitwarden-vault-manager](https://github.com/perfhelf/bitwarden-vault-manager)，遵循 [MIT 许可证](LICENSE)。
