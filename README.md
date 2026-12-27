# linux-temp-admin

<p align="center">
  <img alt="Linux amd64 and arm64" src="https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-1793D1?style=flat-square&logo=linux&logoColor=white">
  <img alt="Debian Ubuntu and RHEL compatible" src="https://img.shields.io/badge/Debian%20%7C%20Ubuntu%20%7C%20RHEL-compatible-A81D33?style=flat-square">
  <img alt="License" src="https://img.shields.io/badge/License-MIT-green?style=flat-square">
</p>

> 一条命令，为可信协作者创建一个有时限、安排到期自动撤销的临时 SSH 管理员账号。

**linux-temp-admin** 为每位协作者创建独立账号，免去共享 root 密码。它为新账号生成 SSH 密钥，并默认安排到期撤销受管账号、公钥和 sudo 授权。

程序是一个支持 glibc 和 musl 的静态二进制，适用于 amd64 和 arm64 Linux。账号、SSH 和定时任务操作仍会调用系统已有的标准管理工具。

中文 | [English](README.en.md)

## 首次安装

**管理多台 VPS 时，推荐[高保证首次安装](docs/installing.md#高保证首次安装)。** 先独立核验固定提交的安装脚本摘要，再指定已核对的发行版本。安装后先运行 `doctor`，随后按下文单独创建邀请。

若接受以 root 直接运行镜像返回的脚本，可在支持 `pipefail` 的交互式 shell 中使用以下便利入口。

```bash
set -o pipefail
curl -fsSL https://dl.ll.cd/linux-temp-admin/install.sh | /usr/bin/sudo /bin/sh &&
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo
```

工具随后会：

1. 创建一个随机命名的临时账号；
2. 为该账号生成 SSH 密钥，并在终端显示一次邀请凭据。
3. 默认授予免密 sudo，并安排在 24 小时后自动撤销；
4. 在创建前检查当前 sshd 配置：明确阻止登录就拒绝，无法完整判断则如实标记 `UNVERIFIED`。

快速入口从官方镜像取得安装脚本并交给 root shell。`set -o pipefail` 会传播 curl 失败，因此安装失败后不会继续创建邀请；它**不认证脚本本身，也不能阻止已经收到的部分脚本开始执行**。安装器启动后，下载的二进制仍会经过 SHA-256 和 ed25519 签名验证。需要在执行前认证安装脚本时，请使用[高保证首次安装流程](docs/installing.md#高保证首次安装)。

## 使用条件

- Linux 5.3 或更高版本，amd64 或 arm64；
- 主要支持 Debian、Ubuntu、RHEL、Rocky、AlmaLinux、Fedora 和常见宝塔环境；
- Alpine 和 Arch Linux 为尽力支持；
- 当前用户能够通过 `/usr/bin/sudo` 取得 root 权限；
- 安装器需要 curl、OpenSSL 3、sha256sum、timeout、sync、flock 和支持 `date -u -d @秒数` 的 date。

安装后建议先运行：

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin doctor
```

`doctor` 会检查依赖、内核能力、包管理器、sudoers、init 系统、SSH 端口和公钥登录条件。中断后可用它查找未完成的凭据交付和待重载的 sshd 配置。若删除记录与当前账号世代不符，请保留登记并核对身份，`--force` 也不能删除该账号。

## 创建和交付邀请

便利入口包含一次邀请。单独创建邀请时运行以下命令。

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo
```

确认前请核对账号、Host、端口、有效期、`managed-sudo` 和登录验证结果。终端交互默认授予免密 sudo。使用 `--yes` 或从非终端读取输入时，必须指定 `--host`，默认不新增 sudo 授权。需要授权时，还要显式提供 `--sudo`、`--user` 和同名的 `--confirm-sudo`。

终端中的有效期只需选择一次：回车使用默认 24 小时，或输入其他小时数；永久账号需明确输入 `never`。创建前会显示完整摘要并要求确认。

**私钥只显示一次，有效期内可以重复登录。** 每人每台主机单独签发。通过受控的加密渠道将私钥与连接说明分开交付。避开录屏、剪贴板同步、群聊和工单。

**由使用私钥的人操作。** 请用自己的本地账号，在接收、保存私钥并发起连接的设备上任选一种方式。复制私钥时要包含 BEGIN 和 END 两行。

**不要在创建临时账号的 VPS 终端里运行导入命令或 `ssh` 命令，也不要往里粘贴私钥。** 如果当前窗口已通过 SSH 连到这台 VPS，可以保留窗口，在接收设备上另开一个终端。

- **图形 SSH 客户端**无需运行命令。在「密钥」中选择「导入私钥」，粘贴并保存。新建连接，填写邀请中的 Host、Port、User，选择刚保存的密钥。
- **本地终端**（Linux、macOS 或 WSL，需要 Bash 和 OpenSSL）先运行可信邀请中方式二的导入命令。核对终端显示的当前用户、设备名和实际保存路径，有误就按 `Ctrl+C` 取消。确认三项都正确，且新的一行出现「核对无误后再粘贴」时，才粘贴完整私钥。输入不显示，按回车，再按 `Ctrl+D`。看到「已保存」后，在同一终端运行第 3 步的 `ssh` 命令。

方式二核对 SHA-256 后，将私钥保存到接收设备上当前用户的 `~/.ssh/<用户名>.key`，权限为 `0600`。例如邀请中的 User 为 `ops-demo`，文件就是 `~/.ssh/ops-demo.key`。

多台 VPS 使用同一用户名或为同一用户名重新签发时，保存路径相同。已有文件会让导入停止。请先核实旧密钥的用途，改名妥善保管，或用图形客户端导入新密钥。不要直接删除旧密钥。

如果命令报错或已回到命令提示符，**不要粘贴私钥**。首次连接时，通过独立渠道向管理员核对 SSH 主机指纹。

## 查看和撤销

```bash
# 查看全部已登记临时账号
/usr/bin/sudo /usr/local/sbin/linux-temp-admin status

# 从列表选择并撤销
/usr/bin/sudo /usr/local/sbin/linux-temp-admin revoke

# 直接撤销指定账号
/usr/bin/sudo /usr/local/sbin/linux-temp-admin revoke --user xxvcc-a1b2c3d4e5
```

默认会安排在 24 小时后自动撤销。正常 systemd 主机上的撤销会先移除 sudo/sshd 授权、禁用登录、清理进程和个人任务，再建立身份隔离并返回。用户名和 UID/GID 继续保留至少 65 秒，由持久化 timer 在后台复查并完成删除；systemd 不可用时仍同步等待并完成删除。即使启用了自动撤销，用完后也应立即手动撤销。

已撤权并建立隔离时，命令返回 `0`；持久化交接或旧自动删除任务清理未完整确认时，仍可能警告并返回 `0`，这不表示后台终删已经完成。若安全检查或必需清理错误导致无法安全建立隔离或完成同步撤销，命令返回非零，保留恢复所需登记，并尽力禁用仍存在的账号。请留意警告并用 `status`、`doctor` 核对后续状态；账号已消失、旧记录等恢复细节见[操作指南的撤销章节](docs/operator-guide.md#撤销账号)。

## 常用命令

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin              # 交互菜单
/usr/bin/sudo /usr/local/sbin/linux-temp-admin status       # 查看账号状态
/usr/bin/sudo /usr/local/sbin/linux-temp-admin doctor       # 检查当前主机
/usr/bin/sudo /usr/local/sbin/linux-temp-admin upgrade      # 验签升级
/usr/bin/sudo /usr/local/sbin/linux-temp-admin cleanup-expired --compact
/usr/bin/sudo /usr/local/sbin/linux-temp-admin uninstall    # 卸载并处理受管账号
```

如果确认后账号身份发生变化，卸载会拒绝处理该账号。请核对最新清单再重试。

界面默认中文。第一次交互运行时可以选择中文或 English，之后可在菜单中切换；单次运行也可以加 `--lang zh` 或 `--lang en`。

## 常见场景

指定 12 小时有效期：

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo --hours 12
```

要让本工具不新增 sudo 授权，可以使用 `--no-sudo` 或 `--sudo=false`。邀请中的 `Managed sudo: no` 只说明本次没有添加授权，主机已有策略和附加组仍需单独核对。

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --no-sudo
```

指定 Host、端口或用户名前缀：

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --host admin.example.com --port 2222 --prefix ops --sudo
```

如果 SSH 策略允许为新账号放宽限制，可以明确同意账号专属例外。先看摘要中的具体变更。例外可能让该账号单凭公钥即可登录，强制多因素认证的主机需格外谨慎。

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo --fix-sshd
```

例外只适用于本账号，成功撤销时会移除。自动化调用、密码登录、永久账号和故障处理见[管理员指南](docs/operator-guide.md)。

## 安全要点

- `--sudo` 授予的是 NOPASSWD sudo，基本等同完整 root 权限，只能发给可信对象；
- 临时管理员取得 root 后可以自行建立其他持久化，本工具无法在撤销时自动清理这些外部改动；
- 请单独保护每份邀请的私钥，用完立即撤销。
- 官方镜像 `https://dl.ll.cd/linux-temp-admin` 是默认下载源，只有传输故障才会从 GitHub 重新下载完整套件；已经取得有效镜像索引时仍固定同一版本，校验和、签名或版本失败会立即停止；
- stdout 不是终端时默认拒绝输出私钥，脚本化使用必须显式确认输出通道安全；
- 不要手工修改 `/var/lib/linux-temp-admin` 中的登记数据。

详细保证、威胁边界和故障处理见[安全模型](docs/security-model.md)。安全漏洞请按 [SECURITY.md](SECURITY.md) 私下报告。

## 文档

- [安装、升级与下载验证](docs/installing.md)
- [管理员指南](docs/operator-guide.md)
- [安全模型](docs/security-model.md)
- [版本变化](CHANGELOG.md)
- [贡献指南](CONTRIBUTING.md)
- [维护者发版流程](docs/releasing.md)

许可证：MIT，详见 [LICENSE](LICENSE)。
