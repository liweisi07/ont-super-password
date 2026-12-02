# 光猫超级密码合集提取脚本

一个脚本，自动识别光猫型号，按对应路子取 telnet 密码和超级管理员密码。
**仅用于你自己的光猫。**

## 能认哪些

| 品牌 | 用的路子 |
|---|---|
| 华为（HG8245、HN8145X6 等） | `baseinfoset.cgi` 解 ASCII 码；telnet `root/admin` 进 shell，grep `hw_ctree.xml`；默认超密 `telecomadmin / nE7jA%5m` |
| 中兴（F600、F660、F650 等） | telnet `root/Zte521`，`sendcmd 1 DB p UserInfo / DevAuthInfo` 直接读明文；telnet 没开时用标签账号调 `telnet.gch` 先开 telnet |
| 烽火（HG2201U、HG220GS 等） | `baseinfoset.cgi`；telnet `admin/admin`，`get telname / get telpwd`（超密常是 `CUAdmin` + 8 位随机数）；或 `telnetenable.cgi?key=<MAC>` 开 telnet，密码 `Fh@<MAC后6位>` |
| 九联等 .gch 系 | `telnet.gch` 开 telnet 后走中兴路子 |
| 诺基亚 | telnet `ONTUSER/SUGAR2A041`（实验性，未验证） |
| 认不出来 | 通用路子全试一遍，再试下载配置文件 |

脚本只读不写，不改光猫任何配置。唯一例外是“开 telnet”那一步——只会把 telnet 功能打开，不改密码、不改配置。

## 怎么跑

需要 Python 3，不用装任何依赖。

**在 Windows 电脑上（最方便）：**

1. 电脑连家里网（有线或 Wi-Fi 都行）。
2. 没装 Python 的先去 python.org 装一个（装的时候勾选 Add Python to PATH）。
3. 打开 cmd，切换到脚本所在目录，运行：

```
python ont_unlock.py
```

4. 按提示来。默认探测 `192.168.1.1`，如果你的光猫管理地址不是这个，运行时带上地址：

```
python ont_unlock.py 192.168.1.1
python ont_unlock.py 192.168.1.1 -u user -p "光猫标签上的密码"
python ont_unlock.py 192.168.1.1 --brand zte
python ont_unlock.py 192.168.1.1 --probe-only
```

**在飞牛 NAS 上：**

把 `ont_unlock.py` 传到 NAS，SSH 或 Docker 终端里运行：

```
python3 ont_unlock.py 192.168.1.1
```

**在手机上：** 直接跑不了，可以用 Termux 装 Python 后跑，或者在电脑/NAS 上跑。

## 连不上的排查

- 报错“连不上”：先确认光猫管理地址。Windows 在 cmd 输入 `ipconfig` 看“默认网关”；NAS 输入 `ip route` 看 `default via` 后面的地址。
- **光猫是桥接模式时**，管理地址可能和路由器（192.168.1.1）冲突，从局域网连不上是正常的。把电脑网线直接插光猫 LAN 口再跑，IP 一般还是 192.168.1.1。
- 有的型号 web 在 8080 端口：`python ont_unlock.py 192.168.1.1 --http-port 8080`。

## 没拿到的情况

- telnet 被新固件关了，且 `baseinfoset.cgi` 也被堵了：用标签账号登录光猫 web，看有没有 telnet 开关页面（烽火：`/servmngr.html`），打开后再跑。
- 超密被运营商改成了每台随机的：脚本读的是设备当下的真实密码，猜不到。打 10010 或找装维师傅，报宽带账号就能要到。
- 还是不行：把光猫型号和固件版本发给小猫，再找路子。

## 测试说明

脚本本身用本地模拟光猫实测过 5 项（华为 baseinfoset 解码、中兴 sendcmd 配对、烽火 get telpwd + 配置文件解密、华为 telnet 读 hw_ctree.xml、型号识别），全部通过。但真机固件版本很多，没法逐台测——跑出来的结果以实际输出为准。
