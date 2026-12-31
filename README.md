# ESP32-S3 USB Host ADB — 插上手机自动开 `adb tcpip 5555`

用 **ESP32-S3 当 USB Host**，完全手写 **ADB 协议**（CNXN → AUTH → OPEN，不走 adb 主机程序），
手机插上后自动完成认证并下发 `adb tcpip 5555`，把手机的**无线调试端口**打开。
烧录一次之后，只要给板子供电、手机插上 OTG 线，**全程不需要电脑**。

> 与常见的“ESP32 模拟 HID 键盘打字”方案不同：本方案让手机作为 **USB Device**、ESP32 作为 **USB Host**，
> 由 ESP32 主动持有控制权直接说 ADB 协议，而不是去模拟人打字。

| 项目 | 值 |
|---|---|
| 已实测硬件 | ESP32-S3-N16R8（GOOUUU 板）+ 华为 P40（ANA-AN00 / HarmonyOS 4.2.0.121） |
| 已实测工具链 | ESP-IDF v5.3.1 |
| 实测结果 | 握手成功 → 读出手机 IP `192.168.3.8` → 电脑侧 `adb connect 192.168.3.8:5555` 出 `device` |
| 许可 | MIT |

---

## 目录

- [快速开始](#快速开始)
- [硬件清单（数量 + 条件）](#硬件清单数量--条件)
- [接线](#接线)
- [供电条件](#供电条件)
- [手机侧条件](#手机侧条件)
- [工作原理](#工作原理)
- [仓库结构](#仓库结构)
- [编译与烧录](#编译与烧录)
- [密钥注入](#密钥注入)
- [使用与验证](#使用与验证)
- [预期串口输出](#预期串口输出)
- [实测日志](#实测日志)
- [仓库历史](#仓库历史)
- [排障表](#排障表)
- [已知限制](#已知限制)
- [安全与隐私](#安全与隐私)
- [License](#license)

---

## 快速开始

先说结论：**仓库里没有固件二进制，也没有密钥**。拿到仓库后必须做四件事——克隆、接线、注入密钥、编译烧录。

### 第 0 步：准备环境

| 依赖 | 版本 / 条件 |
|---|---|
| ESP-IDF | **v5.3.1**（组件名与 API 按此版本写，v5.4+ 未验证） |
| Python | 3.11（IDF 自带 venv） |
| Git | 任意近期版本 |
| USB 串口驱动 | CH340 / CH343（板载串口芯片） |
| adb | Android platform-tools（仅电脑侧验证用） |

### 第 1 步：克隆仓库

```powershell
git clone https://github.com/qadsrtgdt/Android-5555-by-ESP32.git
cd Android-5555-by-ESP32
```

> 别用 `--depth 1`，浅克隆会让历史不完整。已经浅克隆过的话补全一次：
> `git fetch --unshallow origin`

### 第 2 步：接线

最小接线表（详细条件见[接线](#接线)）：

| Type-C 端 | 接到板子 |
|---|---|
| VBUS | **5V 排针**（不是 3V3） |
| GND | **GND 排针**，建议并联两根 |
| D+ | **GPIO20** |
| D- | **GPIO19** |

板载 OTG 母座不能用（VBUS 只有约 3V）。

### 第 3 步：注入密钥

```powershell
py tools\inject_key.py
```

脚本读取你电脑的 `~/.android/adbkey`，生成 `main/adbkey.h`（已在 `.gitignore` 里，**不会进仓库**）。
用电脑同一把钥匙的好处：手机 `adb_keys` 里已经记着它，插上直接通过，**屏幕不弹授权框**。

### 第 4 步：编译并烧录

```powershell
$env:IDF_TOOLS_PATH="E:\esp\.espressif"
$env:IDF_PYTHON_ENV_PATH="E:\esp\.espressif\python_env\idf5.3_py3.11_env"
& "E:\esp\.espressif\frameworks\esp-idf-v5.3.1\export.ps1"

idf.py set-target esp32s3
idf.py build
idf.py -p COM3 flash monitor
```

`COM3` 换成你自己的串口号（`[System.IO.Ports.SerialPort]::GetPortNames()` 可列出来，插拔板子时编号会变）。

### 第 5 步：验证

串口（115200）依次出现 `打开 VBUS` → `设备 VID=0x12d1 PID=0x107e` → `成功`，
中间会打印 `手机 WLAN IP = x.x.x.x`。然后在电脑上：

```powershell
adb connect <打印出来的IP>:5555
adb devices
```

出现 `<IP>:5555   device` 即成功。

---

## 硬件清单（数量 + 条件）

| # | 物料 | 数量 | 规格 / 条件要求 | 不满足会怎样 |
|---|------|------|-----------------|--------------|
| 1 | ESP32-S3 开发板 | **1 块** | 必须是 **S3**（内置 USB PHY，D+=GPIO20 / D-=GPIO19）；推荐 **N16R8**（16MB flash / 8MB PSRAM）。本工程默认 VBUS 由 **GPIO4 高电平**打开，板子若没有这个开关电路，把 `VBUS_EN_GPIO` 改成 `-1` | 非 S3 芯片 / 无原生 USB 口：Host 起不来 |
| 2 | USB-C **公头** 转 4P 杜邦线 | **1 根** | 必须引出 **VBUS、GND、D+、D-** 四根；只有 VBUS/GND 的“取电板”**不能用**。长度 **≤10cm** 最佳 | 只有电源两芯：枚举不到设备 |
| 3 | 杜邦线（母对母） | **至少 4 根，建议 5 根** | 4 根是 VBUS / GND / D+ / D-；**多出的 1 根给 GND 并联第二条**（见接线）。线长 **10cm 左右**，D+ 与 D- 必须**等长并拧成麻花** | 少一根就少一路；GND 单根且接触不良时表现为 `Root port reset failed` 死循环 |
| 4 | 5V 电源 | **1 路** | 从板子 **5V 排针**取出接到 Type-C 的 VBUS。能力 **≥1A，建议 5V/2A**（手机 `bMaxPower` 就要 500mA，板子自身峰值再占几百 mA） | 供电不足：充电图标闪、枚举后几十毫秒掉线 |
| 5 | 电脑 | **1 台** | 仅用于烧录 + 看串口 + 第一次 `adb connect`。需要一路 USB 串口（板上 CH340/CH343） | 不影响板子独立运行 |
| 6 | 安卓手机 | **1 部** | 需满足[手机侧条件](#手机侧条件)：开发者选项 + USB 调试打开、屏幕解锁、连接方式选“传输文件” | 不满足：adbd 的 ADB 接口根本不存在，或授权框弹不出来 |
| 7 | 万用表 | **1 个（选配，非必需）** | 量 Type-C 端 **VBUS-GND 是否 ≥4.6V**。没有表也能做，靠“充电图标 + 串口日志”两条判据（见[供电条件](#供电条件)） | 无表时排供电问题只能靠试，多花时间 |

> **注意**：板载那颗 **OTG 母座不能用**。GOOUUU 这类板子的 OTG 座 VBUS 只有约 **3V**，
> 接任何设备都不稳定。**必须走板子的原生 USB 口（GPIO19/20）**，5V 另外从 5V 排针引。

---

## 接线

| Type-C 端 | 接到板子 | 说明 |
|-----------|----------|------|
| VBUS | **5V 排针** | 不是 3V3 |
| GND | **GND 排针** | **至少 1 根，建议 2 根并联**：一根插排针，另一根从同一 GND 点再引到转接座 |
| D+ | **GPIO20** | 与 D- 等长、拧成麻花 |
| D- | **GPIO19** | 接反不会烧，只是认不到，可对调重测 |

接线要点：

- **GND 是第一位**。实测最典型的故障就是 GND 没真正接通：串口每 5 秒刷一次
  `HUB: Root port reset failed`，从上电 942ms 就开始，设备从未上线；接上 GND 后立刻正常枚举。
- **D+/D- 拧成麻花、控制在 10cm 左右**，全速（12Mbps）下足够稳。
- **同一对 D+/D- 不能同时接电脑和手机**。原生 USB 口插着电脑（烧录 / USB-Serial-JTAG）时不能再挂手机。
- 不要在这条总线上再并 U 盘、键盘等其它设备：`CONFIG_USB_HOST_MAX_DEVICES=1`，且与手机共用同一个 PHY。

---

## 供电条件

- 5V 必须**真的有 5V、真的能出 1A**。免仪表判断法：
  插上的瞬间手机“叮”一声 + **充电图标稳定常亮** = VBUS/GND 通且电流够；
  图标闪一下就灭、或压根不响 = 供电或 GND 有问题。
- 手机声明 `bMaxPower = 500mA`（全速设备上限）。板子 5V 排针那一路要能同时喂饱板子 + 手机。
- 固件上电会主动拉高 **GPIO4** 打开 VBUS 开关（日志 `打开 VBUS (GPIO4) 给手机供电`）。
  板子没有这个开关电路就 5V 直连，并把 `main.c` 里 `VBUS_EN_GPIO` 改成 `-1`。

---

## 手机侧条件

1. 设置 → 关于手机 → 连点版本号，打开**开发者选项**。
2. 开发者选项 → 打开 **USB 调试**。
3. **屏幕点亮并解锁**。锁屏状态下授权框弹不出来，adbd 会一直挂着等答复（表现为 ESP32 侧读超时、手机侧毫无反应）。
4. 插上后下拉通知栏，USB 用途选 **传输文件（MTP）**。“仅充电”模式下部分机型不挂 ADB 接口。
5. 手机 **WLAN 连到和电脑同一个路由器**，否则最后一步 `adb connect` 连不上。
6. 首次使用会弹「是否允许 USB 调试」，勾 **一律允许** 再点允许；之后同一把钥匙不再弹。

---

## 工作原理

```
ESP32-S3 (USB Host)                                   手机 adbd (USB Device)
      │  CNXN  version=0x01000001 maxdata=262144 无 banner   │
      ├────────────────────────────────────────────────────►│
      │  A_AUTH(1) 20 字节随机 token                          │
      │◄────────────────────────────────────────────────────┤
      │  A_AUTH(3) 公钥（adb RSAPublicKey 结构 base64）        │
      ├────────────────────────────────────────────────────►│ 已记住这把钥匙 → 直接放行
      │  CNXN  device::ro.product.name=...（认证通过）         │ 没记住 → 屏幕弹一次“允许”
      │◄────────────────────────────────────────────────────┤
      │  OPEN "shell:ip -f inet addr show wlan0"             │
      ├────────────────────────────────────────────────────►│ 顺手把手机 IP 读出来
      │  OPEN "tcpip:5555"                                    │
      ├────────────────────────────────────────────────────►│ adbd 重启并监听 5555
```

三个必须在代码里守住的点（都是实测踩出来的，改之前先看这里）：

1. **24 字节头和负载必须分成两次 USB 传输发**。合成一包发，手机会在 24~50ms 内把 USB 拆掉
   （`Device gone`），且与命令内容无关，只与“是否携带负载”有关。
2. **`CNXN` 必须 `version=0x01000001 / maxdata=262144 / 不带 banner`**。用 4096 或带
   `host::features=...` 的 banner，手机会直接拒绝，连 token 都不回。
3. **只递公钥（`A_AUTH arg0=3`），不要先发签名**。用错钥匙签名会被拒，手机回新 token，
   多来几轮会在 adbd 侧攒下挂起的授权请求，之后屏幕上点“允许”也不再有反应
   （只能重启手机清状态）。先递公钥是最短路径。

另外：`adb tcpip` 会让 adbd 重启，**USB 必然断开一次**，日志里的 `设备已拔出` 属于正常现象，不是故障。

---

## 仓库结构

```
Android-5555-by-ESP32/
├── CMakeLists.txt          # 顶层工程，project(esp32_usb_adb)
├── sdkconfig.defaults      # 关键配置：控制台走 UART、bulk 4096、16MB flash
├── main/
│   ├── CMakeLists.txt      # 只编译 main.c，依赖 usb / mbedtls / esp_driver_gpio
│   ├── main.c              # 全部固件逻辑：USB Host + ADB 协议状态机
│   ├── idf_component.yml
│   └── adbkey.h            # 由 tools/inject_key.py 生成，gitignore，不入库
├── tools/
│   └── inject_key.py       # 从 ~/.android/adbkey 生成 adbkey.h（PEM + adb 公钥 blob）
├── LICENSE
└── README.md
```

---

## 编译与烧录

ESP-IDF **v5.3.1**。Windows PowerShell 下（路径按自己的改）：

```powershell
$env:IDF_TOOLS_PATH="E:\esp\.espressif"
$env:IDF_PYTHON_ENV_PATH="E:\esp\.espressif\python_env\idf5.3_py3.11_env"
& "E:\esp\.espressif\frameworks\esp-idf-v5.3.1\export.ps1"

idf.py set-target esp32s3
idf.py build
idf.py -p COM3 flash monitor
```

必须在**同一个 PowerShell 进程**里完成 export 和 build，否则会探到系统里另一个 python 而找不到 venv。

`sdkconfig.defaults` 已配好，两条不能动：

- `CONFIG_ESP_CONSOLE_UART_DEFAULT=y` + `CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG=n`
  —— USB Host 占用了 GPIO19/20，控制台必须走 UART，否则日志全丢。
- `CONFIG_USB_HOST_BULK_TRANSFER_MAX_SIZE=4096` —— 认证负载 701 字节要能一次发出去。

---

## 密钥注入

固件不含任何密钥，`main/adbkey.h` 由脚本从**你电脑的 `~/.android/adbkey`** 生成（已在 `.gitignore` 里）：

```powershell
py tools\inject_key.py
```

它默认只写**一个**符号：

- `ADB_PUBKEY` —— **adb 自己的 `RSAPublicKey` 结构（524 字节）的 base64**，等价于 `~/.android/adbkey.pub`
  的内容。注意这**不是** OpenSSH 的 `ssh-rsa AAAA...`，`A_AUTH arg0=3` 只认前者。

私钥**默认不进镜像**。手搓 ADB 走的是“递公钥”这条认证路径（`A_AUTH arg0=3`），手机认的是
`adb_keys` 里那把**公钥**，整个过程不需要签名，也就不需要私钥。只有诊断分支要做 RSA 签名时才加参数：

```powershell
py tools\inject_key.py --with-pem   # 仅在需要签名调试时用
```

用电脑同一把钥匙的好处：手机 `adb_keys` 里已经记着它，**插上直接认证通过，屏幕不弹框**。
换新钥匙也行，第一次会弹一次授权框，点允许后同样能用。

`adbkey.pub` 尾部可能粘着主机名（如 `...-8G50DK2`），脚本会自动只取第一段，不要手动去拼。

---

## 使用与验证

1. `idf.py -p COM3 flash` 烧录。
2. 照[接线](#接线)接好：VBUS→5V、GND→GND、D+→GPIO20、D-→GPIO19，Type-C 插手机。
3. 串口（115200）看日志。首次会看到 `已递公钥，请点亮并解锁手机点“允许”`，手机上点允许。
4. 认证通过后固件先跑 `ip -f inet addr show wlan0`，把手机 IP 打出来：
   ```
   手机 WLAN IP = 192.168.3.8
   电脑上执行: adb connect 192.168.3.8:5555
   ```
5. 电脑上执行：
   ```powershell
   adb connect 192.168.3.8:5555
   adb devices          # 应出现 192.168.3.8:5555   device
   ```

---

## 预期串口输出

```
I (319) adbhost: ESP32-S3 ADB Host 启动, 目标: adb tcpip 5555
I (658) adbhost: 打开 VBUS (GPIO4) 给手机供电
I (740) adbhost: 检测到 USB 设备, addr=1
I (740) adbhost: 设备 VID=0x12d1 PID=0x107e
I (740) adbhost: ADB 接口 2, ep_in=0x84, ep_out=0x03
W (746) adbhost: TX cmd=0x4e584e43 负载=0 (头/负载分两包)
W (753) adbhost: TX cmd=0x48545541 负载=701 (头/负载分两包)
W (758) adbhost: 第 1 次 token: 已递公钥，请点亮并解锁手机点“允许”
I (14042) adbhost: CNXN OK, 设备标识: device::ro.product.name=ANA-AN00;...
I (14124) adbhost: 手机 WLAN IP = 192.168.3.8
I (14300) adbhost: ================ 成功 ================
I (14300) adbhost: 任务完成，固件此后不再碰手机，也不会再弹授权框
```

---

## 可靠性修复（v1.1 / 2026-12-27）

对 v1.0 代码评审后修掉 6 个隐患，改动都在 `main/main.c` 与 `tools/inject_key.py`：

| 编号 | v1.0 的问题 | v1.1 的改法 |
|---|---|---|
| **R1** | `s_done` 是单向闩锁：成功一次后永不复位。手机重启 → `tcpip` 失效，但固件仍在“已完成”状态不再动作，只能给板子断电 | `s_done` 改成带时间戳的原子标志；新设备接入时，若距上次成功 **< 30 s** 只打日志不动作（挡住 `adb tcpip` 引起的 adbd 重启抖动），**≥ 30 s** 则清标志、清公钥节流、重跑整个流程。手机重启后拔插即可自愈，不必断电 |
| **R2** | `xfer_recover()` 超时后直接丢弃传输对象指针，每次超时泄漏 4160 B；授权框悬挂场景会持续吃堆 | 增加单一“待回收槽”：超时的对象挂槽，等它那个迟到的回调真的回来后再 `usb_host_transfer_free`；`session_cleanup()` 里兜底回收。泄漏量从“每次超时 4160 B”压成**常数 1 个对象** |
| **R3** | `s_dev_gone` / `s_done` 被 USB 回调任务和主任务同时读写，无同步 | 改成 `s_dev_gone_f` / `s_done_f`，统一走 `__atomic_load_n/store_n`（ACQUIRE/RELEASE）的 `DEV_GONE()` / `SET_DEV_GONE()` / `DONE()` / `SET_DONE()` 宏 |
| **R4** | 握手协商 `maxdata=262144`，接收缓冲只有 4096；长回包（如 `ip addr` 全量输出）超出部分处理不当会让流错位 | `adb_read_msg()` 先吃掉 24 字节头；`len > cap` 时**保留前 cap 字节、其余从 USB 读掉丢弃**，流不再串位，后续报文帧边界保持正确 |
| **R5** | 失败固定 5 s 重试，无退避、无终态，坏线材下无限刷 | 三段退避 `1000 / 2000 / 4000 ms`；`DEV_GONE()` 中断直接判 `-8` 并单独打日志；终态明确打印“本次会话终止，等下次插拔再试”，不再假装还在重试 |
| **R6** | 电脑私钥以 `ADB_KEY_PEM` 常量编进镜像：板子在手 = 钥匙在手，且无法撤销 | `tools/inject_key.py` **默认只写公钥**（`ADB_PUBKEY`），`main/adbkey.h` 从 ~4 KB 缩到 1015 B；私钥只有显式 `--with-pem` 才内嵌。`main.c` 里给 `ADB_KEY_PEM` 加了空串兜底，诊断分支不再依赖它 |

R6 要说清的残留：镜像里没有私钥后，**拿到板子的人无法导出私钥**，也就无法在电脑上长久冒充这把钥匙；
但 adb 的 `A_AUTH(3)` 递公钥路径**不验签**，所以只要手机还信任这把公钥，这块板子仍能以该钥匙身份认证。
彻底作废只能走[换钥匙流程](#安全与隐私)（手机侧撤销授权 + 换钥）。

---

## 实测日志

`docs/logs/` 下是真机（P40 / ANA-AN00 / HarmonyOS 4.2.0.121）抓的原始串口日志，115200 8N1，未做任何删改：

| 文件 | 内容 | 为什么保留它 |
|---|---|---|
| `2026-12-26-p40-success.txt` | **完整成功链路** | `CNXN OK` → 读 IP `192.168.3.8` → `OPEN tcpip:5555 已生效` → `成功` → adbd 重启后三次重连全部按预期忽略 |
| `2026-12-26-tcpip-rc3-before-fix.txt` | 修复前的误报 | 日志写 `tcpip 服务失败 (rc=-3)`，但手机 5555 实际已开、`adb connect` 能连——证明 `A_CLSE` 是 `tcpip:` 的正常收尾，不能当失败 |
| `2026-12-26-auth-silent-then-drop.txt` | 认证阶段静默掉线 | 递公钥后手机 5.2 秒无任何回应，随后 `EP 0x84 传输失败` + `Device 1 gone`；当时手机刚重启、adbd 授权状态未就绪，属“重启手机重来”那一类 |
| `2026-12-26-newkey-p40-success.txt` | **换钥匙后的完整成功链路** | 新密钥首次被手机记住后，插上 2 秒回 `CNXN OK`、全程不弹框；验证“换钥匙 → 撤销授权 → 一次授权 → 长期免弹”闭环 |
| `2026-12-31-v1.1-p40-success.txt` | **v1.1（R1~R6）修完后的完整成功链路** | 递公钥后 3.6 s 回 `CNXN OK` → IP `192.168.3.8` → `OPEN tcpip:5555 已生效` → `成功`；8 秒后 adbd 重启引起的重枚举被 R1 的 30 s 静默窗口正确忽略（`已完成 tcpip（8 秒前），忽略手机重连`） |

> 日志里含手机型号与内网 IP，按原样保留以便比对；不含序列号、账号或密钥。

---

## 仓库历史

本仓库是 **2026-12-26 重建的干净历史**（单条初始提交）。

旧仓库 `qadsrtgdt/Android-5555-by-ESP32-legacy`（原名 `Android-5555-by-ESP32`）已**归档只读**。
它的历史提交 `main/adb_auth.c` 里曾内置一把硬编码私钥，请勿从旧仓库取代码。
当前仓库从建立第一条提交起就不包含任何密钥，`main/adbkey.h` 由本地 `tools/inject_key.py` 生成。

---

## 排障表

| 症状 | 原因 | 对策 |
|------|------|------|
| 每 5 秒刷 `Root port reset failed`，设备从未出现 | **GND 没接通** | 检查 GND 是否真连到板子 GND 排针，建议并联两根 |
| 插上没“叮”声、无充电图标 | VBUS 没到手机 | 确认 VBUS 接的是 **5V**；确认 GPIO4 拉高（日志有 `打开 VBUS`）；无开关电路就设 `VBUS_EN_GPIO -1` |
| 枚举成功但 24~50ms 就 `设备已拔出` | 头+负载被合成一次传输发出 | 确认用的是本仓库 `adb_send`（头和负载两次 `usb_bulk`） |
| 发完 `CNXN` 毫无反应 | `maxdata` / `banner` 取值不对 | 必须是 `0x01000001 / 262144 / 无 banner` |
| 递了公钥，手机不弹框也不回包 | 之前反复重连攒下挂起的授权请求，或屏幕锁着 | **重启手机**清状态，解锁亮屏后再插 |
| 点完“允许”仍反复弹框 | 每次重连都重新递一次公钥 | 本仓库已内置：成功后 `s_done` 收手，公钥 45 秒节流 |
| 日志报 `tcpip 服务失败 (rc=-3)` 但 `adb connect` 其实能连上 | 旧固件把 `tcpip:` 的正常收尾（`A_CLSE`）当成失败 | 本仓库已修：`tcpip:` 收到 `A_CLSE` 即判成功，只有回显含 `error`/`cannot`/`failed` 才算失败。用旧固件时直接忽略这条报错，以 `adb connect` 结果为准 |
| `读手机 IP 失败` | 手机 WLAN 没连 | 手机连 Wi-Fi 后重启手机重来，或手动在 设置→WLAN 看 IP |
| `adb connect` 连不上 | 不在同一网段 / 5555 没开 | 核对 IP；`adb tcpip` **一次性**，手机重启后要重新跑一遍 |
| `idf.py` 报找不到 venv / 用错 python | export 与 build 不在同一进程 | 在同一次 PowerShell 会话里先跑 `export.ps1` 再 build |
| `Could not open COM3` | 串口号变了（CH34x 重新枚举） | 重新列串口，换正确端口号 |

---

## 已知限制

- `adb tcpip 5555` **重启失效**，手机每次重启都要重新跑一遍本流程。
- `adb tcpip` 会让 adbd 重启，USB 断开一次，随后 5555 开始监听——这期间手机不能再走 USB 调试。
- 要让手机回到 USB 调试模式：重启手机，或能连上时执行 `adb usb`。
- 一个 Host 只带一台设备（`CONFIG_USB_HOST_MAX_DEVICES=1`）。要多设备需自行开 hub 支持。
- 只在 **P40（HarmonyOS 4.2.0.121）** 上实测过；其它机型 VID/PID 与接口号不同，需改 `main.c` 里的匹配条件。

---

## 安全与隐私

- 工程**不含密钥**。`main/adbkey.h` 由 `tools/inject_key.py` 在你本地生成，且已进 `.gitignore`。
- **任何情况下不要把 `main/adbkey.h`、`~/.android/adbkey` 提交进仓库**。
- 自 v1.1 起，固件镜像里**只有公钥，没有私钥**（`tools/inject_key.py` 默认行为）。板子被拿走也导不出私钥。
  但 adb 递公钥（`A_AUTH arg0=3`）不验签，所以**只要手机还信任这把公钥，这块板子就能以该钥匙身份认证**——
  板子仍不外借；觉得不安全就走下面的换钥匙流程，让手机侧作废旧授权。
- 诊断分支要做 RSA 签名时才需要 `py tools\inject_key.py --with-pem`，那种镜像才重新带私钥，别外传。
- **换钥匙流程**（钥匙泄露、换电脑、或想让旧授权失效时）：
  1. 备份后删除 `~/.android/adbkey` 与 `~/.android/adbkey.pub`，执行 `adb keygen ~/.android/adbkey` 生成新对；
  2. `py tools\inject_key.py` 重新注入，`idf.py build flash` 重新烧录；
  3. 手机 开发者选项 → **撤销 USB 调试授权**，再把“USB 调试”开关关开一次（让 adbd 从 TCP 模式回到 USB 模式）；
  4. 插上板子，弹框时勾“一律允许”再点允许；之后同一把钥匙不再弹框。
  注意：换钥匙后**第一次**插上，手机重启 adbd 会导致 USB 断开 2~3 秒，这段时间固件的公钥 45 秒节流会挡住重试，属正常现象，拔插一次即可。

---

## License

MIT，见 [LICENSE](LICENSE)。
