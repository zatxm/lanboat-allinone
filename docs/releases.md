# 下载与运行

在[GitHub Releases](https://github.com/zatxm/lanboat-allinone/releases)选择对应系统和架构的软件包。Intel、AMD和Intel版Mac选择`amd64`或`x86_64`。ARM电脑和Apple芯片Mac选择`arm64`或`aarch64`。

| 系统 | 文件名 | 安装或运行 |
| --- | --- | --- |
| Ubuntu、Debian | `lanboat-allinone_<版本>_<架构>.deb` | `sudo apt install ./文件名.deb` |
| Fedora、openSUSE | `lanboat-allinone-<版本>-1.<架构>.rpm` | `sudo dnf install ./文件名.rpm`或`sudo zypper install ./文件名.rpm` |
| Arch Linux及衍生版 | `lanboat-allinone-<版本>-1-<架构>.pkg.tar.zst` | `sudo pacman -U ./文件名.pkg.tar.zst` |
| 其他Linux发行版 | `lanboat-allinone-<版本>-linux-<架构>.tar.gz` | 解压后运行目录里的`./bin/lanboat-allinone version` |
| Windows | `lanboat-allinone-<版本>-windows-<架构>.exe` | 在 PowerShell 直接运行 |
| macOS | `lanboat-allinone-<版本>-macos-<架构>.pkg` | 双击安装，命令路径为`/usr/local/bin/lanboat-allinone` |

Windows 可执行文件目前没有代码签名。启用 TUN 时还需准备 [Wintun 驱动](tun.md#windows)。macOS 安装包尚未公证。

## 校验下载文件

发行版的`SHA256SUMS`列出发布文件的SHA-256。计算下载文件的值，再与清单中同名文件对应的值比较。

- Linux执行`sha256sum 文件名`。
- macOS执行`shasum -a 256 文件名`。
- Windows PowerShell执行`Get-FileHash .\文件名 -Algorithm SHA256`。

## 准备配置并运行

复制[客户端配置](../examples/independent-client.json)或[服务端配置](../examples/independent-server.json)，修改服务器地址、端口和密码。把自己编辑的配置保存在独立目录。

Linux和macOS安装后可在终端运行：

```bash
lanboat-allinone check -c client.json
lanboat-allinone client -c client.json
```

Windows 在下载目录打开 PowerShell，将下面的文件名换成实际下载的文件名。按需传入配置的完整路径，按`Ctrl+C`停止。

```powershell
$binary = '.\lanboat-allinone-<版本>-windows-amd64.exe'
& $binary check -c client.json
& $binary client -c client.json
```

常规代理运行方法见[客户端与服务端](client-server.md)，系统接管所需权限见[TUN使用](tun.md)。
