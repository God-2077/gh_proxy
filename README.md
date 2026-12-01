# gh_proxy — GitHub 本地代理（Windows / C++）

`gh_proxy.exe` 在 Windows 本机把 `github.com` 透明地指向构建时配置的默认镜像（例如 `gh.example.com`）。可选配置下，还会代理 GitHub 的静态资源、头像和图片域名：`github.githubassets.com`、`avatars.githubusercontent.com`、`camo.githubusercontent.com`。

| 本机端口 | 行为 |
|---|---|
| 80 | 明文 HTTP 反向代理：读取请求头，把 `Host` 改写为默认镜像后转发到镜像 80 端口 |
| 443 | 本地 TLS 终止（MITM）：用本地 CA 给 `github.com` 签发的叶证书与客户端握手，解密后以 HTTP/1.1 + 改写后的 Host 转发到镜像 443（真实校验镜像证书） |
| 22 | 原始 TCP 双向中继到真实 `github.com:22`，用绕过 hosts 的 DNS 解析真实 IP，SSH 主机密钥不变 |

hosts 中写入受管块 `127.0.0.1 github.com`，启用资产路由时还会包含 `github.githubassets.com`、`avatars.githubusercontent.com`、`camo.githubusercontent.com`；程序退出时自动恢复（可 `--keep-hosts` 保留）。

## 为什么 443 要做 TLS 终止？

默认镜像（如 `gh.example.com`）通常由 CDN 终止 TLS，证书只对该镜像域名签发；用 `github.com` 作为 SNI 做纯 TCP 转发时客户端证书校验必然失败，而且 TLS 里的 Host 头不终止加密就无法改写。因此默认模式会安装一个**本地根 CA**（仅本机、可一键卸载），签发 `CN=github.com` 叶证书完成 MITM。

如果不想安装根证书，可使用 `--transparent`：443 仅做 TCP 透传，不装证书，但 HTTPS 客户端会报证书错误，需要 `curl -k` / `git http.sslVerify=false` 才能用。

## 环境要求

- Windows 10/11 x64（已在 Windows 11 26200 验证）。
- 管理员权限（修改 hosts、安装/卸载根证书需要 UAC 确认）。
- 构建：MinGW-w64 g++（C++17），已在 g++ 16.2.0 验证；不需要 MSVC/CMake。
- 构建/运行：Windows PowerShell 5.1（生成本地构建配置、证书管理脚本）、Windows Schannel。

## 构建

首次构建前，把 `.env.example` 复制为 `.env` 并填入默认镜像与 Token：

```bat
copy .env.example .env
```

```ini
# 必填：编译进二进制的默认上游镜像（不含协议和端口）
GH_PROXY_MIRROR=gh.example.com
# 可选：仅发送给默认镜像的 gh-token；留空则不注入该请求头
GH_PROXY_TOKEN=

# 可选：三个资产域名镜像；留空即关闭该路由
GH_PROXY_ASSETS_MIRROR=gh-assets.example.com
GH_PROXY_ASSETS_TOKEN=
GH_PROXY_AVATARS_MIRROR=gh-avatars.example.com
GH_PROXY_AVATARS_TOKEN=
GH_PROXY_CAMO_MIRROR=gh-camo.example.com
GH_PROXY_CAMO_TOKEN=
```

同名进程环境变量优先于 `.env`。`build.bat` 会调用 `scripts/gen-build-config.ps1` 生成 `src/build_config.h`，把镜像与 token 编译进 `gh_proxy.exe`；缺少 `GH_PROXY_MIRROR` 时构建直接失败。运行时仍可用 `--mirror-host` / `--assets-mirror` / `--avatars-mirror` / `--camo-mirror` 覆盖镜像。用命令行覆盖某个镜像后，该路由不会发送 gh-token；token 只发送给编译时默认镜像。

```bat
build.bat          :: 生成 gh_proxy.exe（静态链接，仅依赖系统 DLL），并构建可用的单元测试二进制
build.bat clean    :: 清理构建产物（含生成的 src\\build_config.h）
```

快速测试（不需要管理员）：

```bat
build\\unit_tests.exe
build\\http_tests.exe
node tests\\run_e2e.js        :: 本地 mock：Host 改写、20MB、100-continue、SSH
node tests\\run_real_e2e.js   :: 真实镜像：443 MITM + 80 改写（用户测试证书，不改系统）
```

## 快速开始

```bat
:: 1) 分步安装（推荐）：可只做其中一步，各自需要 UAC
gh_proxy.exe install-hosts     :: 只写入 hosts（github.com -> 127.0.0.1）
gh_proxy.exe install-cert      :: 只安装本地根 CA + CN=github.com 叶证书

::    或者一步完成两步
gh_proxy.exe install

:: 2) 启动代理（同样需要 UAC；保持窗口运行）
gh_proxy.exe run

:: 3) 另开终端验证
git ls-remote https://github.com/octocat/Hello-World.git HEAD
curl -sSI "https://github.com/torvalds/linux.git/info/refs?service=git-upload-pack"
curl -sSI "http://github.com/torvalds/linux.git/info/refs?service=git-upload-pack"
ssh -T git@github.com
```

停止：在代理窗口按 `Ctrl+C`（自动移除本次添加的 hosts 块）。分步卸载或合并卸载：

```bat
gh_proxy.exe uninstall-hosts   :: 只移除 hosts 受管块（保留证书）
gh_proxy.exe uninstall-cert    :: 只删除本地证书（保留 hosts）
gh_proxy.exe uninstall         :: 两者都移除
```

也可以直接 `gh_proxy.exe run`：如果还没有证书，会先询问并安装本地根 CA；hosts 在启动时自动添加、退出时恢复。

## 子命令

| 命令 | 说明 |
|---|---|
| `run` | 启动代理（默认子命令） |
| `install-hosts` | 仅写入 hosts 受管块（`127.0.0.1 github.com`），不安装证书 |
| `install-cert` | 仅安装本地根 CA + `CN=github.com` 叶证书，不修改 hosts |
| `uninstall-hosts` | 仅移除 hosts 受管块，保留证书 |
| `uninstall-cert` | 仅删除本地证书（含 Root 信任），保留 hosts |
| `install` | 分两步执行：hosts + 证书（合并便捷命令） |
| `uninstall` | 分两步执行：移除 hosts + 删除证书（合并便捷命令） |
| `status` | 查看 hosts、证书、端口占用状态 |
| `check` | 诊断镜像 TLS/HTTP、22 端口 SSH、证书状态 |

退出码：0 成功；2 用法；3 权限/UAC；4 端口占用；5 证书；6 hosts；7 已在运行。

## 常用参数

```
--http-port N / --https-port N / --ssh-port N     本机监听端口（默认 80/443/22）
--bind ADDR                                      监听地址（默认 127.0.0.1）
--mirror-host H                                  镜像主机（默认取构建时 GH_PROXY_MIRROR）
--mirror-http-port N / --mirror-https-port N     镜像端口（默认 80/443）
--assets-mirror H                                github.githubassets.com 的镜像（可选）
--avatars-mirror H                               avatars.githubusercontent.com 的镜像（可选）
--camo-mirror H                                  camo.githubusercontent.com 的镜像（可选）
--no-assets                                      禁用三个资产域名路由（含构建时默认值）
--sni NAME / --host-header NAME                  上游 SNI / 改写后的 Host（默认镜像主机，仅主路由）
--ssh-upstream H:P                               22 转发目标（默认 github.com:22）
--ssh-ip IP                                      手动指定 github.com 真实 IP
--transparent                                    443 只做 TCP 透传（不 MITM、不装证书）
--no-hosts                                       不修改 hosts
--keep-hosts                                     退出时不恢复 hosts
--hosts-file PATH                                覆盖 hosts 路径（测试/高级用法）
--state-dir PATH                                 状态/证书导出目录（默认 %ProgramData%\\gh_proxy）
--cert-store machine|user                        证书存储（默认 machine）
--insecure-upstream                              跳过镜像证书校验（仅调试）
--max-conns N / --idle-timeout SEC / --ssh-idle-timeout SEC / --connect-timeout SEC
--yes / --no-elevate / --verbose / --log-file PATH
```

资产路由按客户端请求的 `Host` 选择：`github.com` / `www.github.com` 走主镜像；三个资产域名走各自的镜像。上游连接、TLS SNI 和改写后的 `Host` 都使用对应镜像域名。资产镜像可以共用 `--mirror-http-port` / `--mirror-https-port`。`--transparent` 模式无法按 SNI 分流，因此不会把资产域名写入 hosts，也不会在 443 上使用资产路由。

## 证书与信任

安装后会在 `%ProgramData%\\gh_proxy\\` 生成：

- `gh_proxy_ca.cer` / `gh_proxy_ca.pem`：本地根 CA 公钥证书（CA 私钥在签发叶证书后即被删除）。
- `cert_state.txt`：指纹、到期时间、叶证书 SAN 列表等状态。

叶证书 Subject 为 `CN=github.com`，SAN 同时覆盖 `github.com`、`www.github.com`、`github.githubassets.com`、`avatars.githubusercontent.com`、`camo.githubusercontent.com`。旧版叶证书缺少资产域名 SAN 时，`run` / `install` 会自动重新生成。使用 `--cert-store user` 时不会隐式安装或重建证书；如使用资产路由，请重新运行 `scripts/make-certs.ps1 -Scope User -SkipTrust -Force -StateDir <目录>`。

信任矩阵：

| 客户端 | 需要做什么 |
|---|---|
| Chrome / Edge / curl（Schannel 后端） | 无需配置，自动信任 Windows Root 存储 |
| Git（Schannel 后端，本机默认） | 无需配置 |
| Git（OpenSSL 后端） | `git config --global http.sslBackend schannel`，或 `git config --global http.sslCAInfo "<pem 路径>"` |
| Firefox | 手动导入 `gh_proxy_ca.cer`（选项 → 隐私与安全 → 证书） |
| Node.js | `node --use-system-ca ...` 或设置 `NODE_EXTRA_CA_CERTS=<pem 路径>` |
| Python | 设置 `SSL_CERT_FILE=<pem 路径>` |
| 其它使用自带 CA 包的工具 | 导入 `gh_proxy_ca.pem` |

叶证书有效期约 397 天，剩余不足 7 天时 `run`/`install` 会自动重建（同时更新 Root 信任）。

## 工作原理与实现要点

- 进程模型：每个监听器一个 accept 线程，每条连接一个会话线程（默认上限 256）。
- HTTP 语义：每个客户端连接对应一次上游连接、一个请求；请求头改写为 `Host: <默认镜像>` 并强制 `Connection: close`（`Upgrade` 请求例外），随后字节级透传。因此支持请求体、chunked、`Expect: 100-continue`、大文件流式下载。代价是不复用上游 keep-alive：git clone/pull/push 无影响，浏览器每个请求会多一次握手（镜像网页本身可用性有限，见下）。
- 资产路由：按请求 `Host` 选择主镜像或资产镜像；连接目标、TLS SNI、改写后的 `Host` 均使用镜像域名。每个资产镜像可配置独立 token（`gh-token`）。
- 443 上游用 Schannel 做客户端，默认用 Windows 根存储校验证书链 + 主机名。
- 22 端口：默认用原始 UDP DNS 查询绕过 hosts 得到 `github.com` 真实 IP；失败回退 `DnsQuery(NO_HOSTS_FILE)`；可用 `--ssh-ip` 手动指定。
- hosts 写入：受管块标记 + 原子替换，保留原有内容与行尾风格；修改后刷新 DNS 缓存。
- 异常恢复：启动时若发现上次进程被强杀留下的 `run_state.txt`，会先清理残留 hosts 块再重新添加。

## 常见问题

**镜像网页 401/550？**
镜像对 GitHub 网页路径有限制，但 git 智能协议（`info/refs`、`git-upload-pack`）实测可用；本工具以 git 链路为主要目标。这是上游服务行为，不是代理故障。

**HTTPS 报证书错误？**
先运行 `gh_proxy.exe status` 确认叶证书与根 CA 均 OK；Chrome/Edge 应自动信任。Firefox/Node/Python 需按上表导入。若客户端是 Git OpenSSL 后端，按上表切换或指定 CA。

**curl 报 `CRYPT_E_NO_REVOCATION_CHECK` / `schannel: next InitializeSecurityContext failed`？**
本地 CA 没有 CRL/OCSP，curl 的 Schannel 后端默认强制吊销检查，会拒绝本地签发的叶证书。加 `--ssl-no-revoke` 即可：

```bat
curl --ssl-no-revoke -sSI "https://github.com/torvalds/linux.git/info/refs?service=git-upload-pack"
```

Git（Schannel 后端）实测默认即可用；若你的 Git 版本报同样的吊销错误，执行：

```bat
git config --global http.schannelCheckRevoke false
```

Chrome/Edge 不依赖 CRL，通常无需处理；Node/Python 使用各自 CA 包默认也不检查吊销。

**UAC 取消 / 提示需要管理员？**
修改 hosts 和安装根证书必须提权。可右键“以管理员身份运行”，或直接运行由程序弹出的 UAC。

**80/443/22 被占用？**
`gh_proxy.exe status` 会显示端口；用 `netstat -ano | findstr :443` 找到占用进程。Windows OpenSSH Server 可能占用 22 端口。

**SSH 连不上？**
先 `gh_proxy.exe check` 看 22 链路；若本机 DNS 对 `github.com` 返回了不可用地址，用 `--ssh-ip <GitHub IP>` 指定。

**hosts 残留导致 github.com 打不开？**
重新运行 `gh_proxy.exe run` 会自动清理上次残留；或执行 `gh_proxy.exe uninstall`。

**端口 80 收到 CONNECT？**
本机是反向代理（hosts 重定向），不实现正向代理 CONNECT，返回 405。

## 安全说明

- 本地根 CA 可以让本机代理解密 `github.com` 的 HTTPS 流量（这正是 MITM 的目的）。CA 私钥在签发叶证书后立即删除；卸载会移除 Root 信任与叶证书。
- 代理默认只监听 `127.0.0.1`，不要改成 `0.0.0.0` 暴露到局域网。
- 请勿在共享/公共机器上安装该根证书；不要分发 `%ProgramData%\\gh_proxy` 下的证书材料。
- 所有 github.com 的凭据（token、Cookie）都会经过该代理；代理只在本机回环转发，但仍然建议仅在你信任的机器上使用。

## 已知限制

- 仅 HTTP/1.1（不启用 ALPN，客户端回落 HTTP/1.1）；不支持 HTTP/2/QUIC。
- 不做 HTML 链接重写；镜像的网页请求可能返回 401/550。
- 上游连接每个请求重建，不复用 keep-alive。
- 监听 IPv4 回环。
- 22 端口是原始 TCP 中继，不做协议解析。
- `--transparent` 模式不支持资产域名路由：443 仍统一透传到主镜像，且不会把资产域名写入 hosts。

## 目录结构

```
gh_proxy.exe              构建产物
src/                      源码（common/log/win_util/hosts/dns/net/tls/cert_store/http/proxy/app/cli/main）
scripts/make-certs.ps1    本地 CA / 叶证书 / 信任安装与卸载（UTF-8 BOM）
tests/                    单测、mock E2E、真实镜像 E2E、管理员全链路脚本
build.bat / Makefile      构建脚本
```

## 开发与验证状态

已验证（本机 Windows 11）：

- `build.bat` 生成 `gh_proxy.exe`；
- `build\\unit_tests.exe` 全部通过；
- `build\\http_tests.exe` 62 项通过；
- `tests/run_e2e.js` 20 项通过（Host/SNI 改写、资产域名路由、20MB 校验、100-continue、SSH echo、TLS MITM）；
- `tests/run_real_e2e.js` 7 项通过（真实镜像 TLS 校验、443 MITM、80 改写、对照组 418）；
- 透明模式 + 临时 hosts 的 Ctrl+C 恢复、强杀后残留清理、单实例限制、真实 SSH banner、`check` 命令均已手工验证；
- `tests/e2e_admin.ps1` 管理员全链路 `RESULT=PASS`：分步 `install-cert`（确认未改 hosts）→ `install-hosts`（确认未重复装证书）→ 代理监听 22/80/443 → curl（`--ssl-no-revoke`）200、Git `ls-remote`、HTTP 301 指向镜像、SSH 认证成功 → 分步 `uninstall-hosts`（证书仍在）→ `uninstall-cert`（证书移除）后完全还原；
- 已知内建限制：curl 的 Schannel 后端需 `--ssl-no-revoke`（本地 CA 无 CRL/OCSP）；Git Schannel 实测默认可用。

系统级验证脚本：`tests/e2e_admin.ps1`（需要一次 UAC；会完整还原）。可直接右键“以管理员身份运行”，或执行 `powershell -ExecutionPolicy Bypass -File tests/launch_admin_e2e.ps1` 触发 UAC。
