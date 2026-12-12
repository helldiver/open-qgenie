# QNAP QG-103N (QGenie) — 軟硬體規格與韌體分析紀錄

> 最後更新:2026-12-12
> 分析對象:`QGenie_20180726-3.2.3.bin`(官方韌體 3.2.3,2018-07-26)、`QGenie_Recovery.bix`(recovery image,2014-10-19)
> 背景:原廠最後更新為 2018-08-10,已無安全性/功能更新,目的為解析原始韌體以自行維護更新。

---

## 1. 硬體規格

| 項目 | 規格 |
|------|------|
| 型號 | QNAP QG-103N(QGenie),行動無線儲存裝置 |
| SoC | Ralink / MediaTek **MT7620**(MIPS **24KEc @ 600MHz**,little-endian) |
| 記憶體 (RAM) | 64 MB |
| Flash (NOR) | 16 MB(韌體所在,分為多個 mtd 分割) |
| 內建 SSD | 32 GB |
| Wi-Fi | 802.11n 1T1R,150 Mbps |
| 有線網路 | 1 × 100 Mbit RJ-45 Ethernet |
| USB | 1 × USB 3.0 |
| 讀卡機 | 1 × SDXC |

---

## 2. 軟體 / 韌體規格

| 項目 | 內容 |
|------|------|
| 作業系統 | 以 **OpenWRT** 為基礎的客製系統("EZ Packet Product") |
| Linux 核心 | **2.6.36**(MIPS) |
| 根檔案系統 | **SquashFS 4.0**,gzip(zlib)壓縮,128 KB block |
| 無線驅動 | Ralink RT2860 系列 |
| 服務 | Samba(檔案分享)、內建 Web 管理介面(`/www`,約 155 個 `.asp`/`.cgi`) |
| 韌體版本(分析) | 3.2.3(2018-07-26) |

### 2.1 韌體容器格式(EZPacket)

對外發佈的 `.bin` 解密後、以及 recovery `.bix`,皆為 **U-Boot legacy uImage** 容器,內部為 QNAP 自訂的 "EZPacket" 多段封包:

```
uImage header (64 bytes)
  magic  = 0x27051956
  name   = "EZPacket MIPS Linux-2.6.36&M2E"
  load   = 0x80000000
  entry  = 0x8000c2f0
  os=Linux(5)  arch=MIPS(5)  type=kernel(2)  comp=LZMA(3)
─────────────────────────────────────────────
[0x40]       LZMA 壓縮核心(EZPacket 內層封包)
[padding]    0x00 補齊
[0x1d0000]   SquashFS 4.0 rootfs
[payload 尾] 64 KB trailing 資料(config/padding)
```

| 映像 | 檔案大小 | kernel | rootfs (squashfs) | 內容規模 |
|------|---------|--------|-------------------|----------|
| 3.2.3 正式韌體(解密後) | 13,238,272 B uImage + 64 KB 尾段 | 0x40–0x1d0000(~1.37 MB LZMA) | @0x1d0000,11.3 MB | 2445 檔 / 259 symlink / 31 MB |
| Recovery `.bix`(未加密) | 5,177,344 B | 0x40–~0x150000 | @0x1d0000,3.2 MB | 621 檔 / 196 symlink / 10 MB(僅基本功能) |

### 2.2 Flash 分割配置(mtd)

16 MB NOR flash（`0x1000000`）。下表由 kernel 內的 `struct mtd_partition` 陣列（vaddr `0x803c08f8`,載入基底 `0x80000000`,stride 40 bytes,`offset=0xffffffff` = `MTDPART_OFS_APPEND`）還原,共 8 筆。

**實體分割（不重疊）**

| 分割 | offset | size | 用途 |
|------|--------|------|------|
| `Bootloader` | `0x000000` | 192 KB (`0x30000`) | U-Boot |
| `Config` | `0x030000` | 64 KB (`0x10000`) | 系統設定 |
| `Factory` | `0x040000` | 64 KB (`0x10000`) | WiFi 校正 / EEPROM — **務必保留** |
| `linux` | `0x050000` | 15,936 KB (`0xf90000`) | kernel + rootfs(ezpup `mtd write - linux` 寫入目標) |
| `nvram` | `0xfe0000` | 64 KB (`0x10000`) | nvram |
| *(保留)* | `0xff0000` | 64 KB | 未列於表,保留 |

**重疊檢視（指向 `linux` 內部）**

| 分割 | offset | size | 說明 |
|------|--------|------|------|
| `ALL` | `0x000000` | 16 MB | 整顆 flash 別名 |
| `rootfs` | `0x220000` | 13,056 KB (`0xcc0000`) | `linux` 內的 SquashFS 檢視(= `0x50000 + 0x1d0000`) |
| `datafs` | `0xee0000` | 1,024 KB (`0x100000`) | SquashFS 之後的 jffs2 使用者資料(userland 稱 `rootfs_data`) |

> **重建約束**:`rootfs` 固定在 flash `0x220000` = `linux`(`0x50000`)+ payload `0x1d0000`;kernel 由此固定位址掛載 rootfs。**自製韌體的 SquashFS 必須落在 payload offset `0x1d0000`(flash `0x220000`)**,否則無法掛載。整個 uImage 寫入 `linux` 分割(上限 `0xf90000`);刷機只覆寫 `linux`,保留 `Factory` / `Config` / `nvram`。此表亦即 mainline 移植所需的 DTS flash_layout。

---

## 3. 韌體加密方式(對外發佈的 `.bin`)

對外的 `QGenie_*.bin` 為**整檔加密**(熵值約 8.0、無明文檔頭)。解密工具為 rootfs 內的 `/usr/sbin/ezpup`(MIPS ELF,使用 LibTomCrypt),經逆向還原演算法如下:

```
演算法   = 3DES-EDE(Triple DES),CTR 模式,counter 為 little-endian 遞增
金鑰     = SHA256(secret)  取前 24 bytes 作為 3DES K1‖K2‖K3
secret   = <16-byte 常數,寫死在 ezpup 內>   ← 值已遮蔽,見下方說明
IV       = 韌體檔「前 8 bytes」(= 3DES block size)
密文      = 第 8 byte 之後的全部內容
```

- **金鑰值遮蔽**:`secret`(16 bytes)及其推導出的 3DES 金鑰為 QNAP 韌體常數,本公開 repo 不刊載其值。此常數寫死在裝置 `/usr/sbin/ezpup` 內,可自任一韌體映像以本 repo 工具逆向重新萃取。實際執行時工具由 `QGENIE_SECRET` 環境變數或本機 `.env`(`cp .env.example .env` 後填入)載入;僅擁有裝置韌體者能自行取得該值。
- CTR 細節:`ctr_start` 先將 IV 加密成第一塊 keystream(IV 本身即第一個 counter,不預先 +1),其後每個 8-byte block 以 little-endian 方式對 counter +1。
- 解密後開頭即為合法 uImage header(`EZPacket MIPS Linux-2.6.36`),與 recovery image 結構一致,已驗證正確。

### 3.1 升級與驗證流程

```
web 上傳 / URL / SD / USB
        │
   upgraded  ──►  /usr/sbin/ezpup <firmware.bin>
        │
   decode(): 讀 8B IV → 3DES-CTR 解密
        │
   第一遍:decode 輸出 │ popen("mtd verify - > /tmp/mtd.verify")
        │               └─► 僅檢查 uImage 的 CRC32(header/data CRC)
        │
   若結果 != "verify:ok"  →  "Image file verify fail" 中止
        │
   第二遍:decode 輸出 │ popen("mtd write - linux")  →  寫入 "linux" mtd 分割
```

> **重要結論:整個驗證只有 uImage 的 CRC32 檢查(由 OpenWRT `mtd verify` 執行),沒有任何密碼學簽章。**
> 因此自製韌體只要「做出 CRC32 正確的 uImage → 用上述 3DES 金鑰加密並前綴 8-byte IV」即可通過正常網頁升級;或直接走 recovery 路徑(接受未加密 uImage)。

---

## 4. Recovery(緊急刷機)

- 檔案:`QGenie_Recovery.bix`——**未加密**的 uImage+squashfs,可直接解析/修改。
- 進入方式:按住 reset 並將開關撥到 Wi-Fi sharing mode。
- 操作:PC 直連乙太網,PC IP 設 `192.168.60.2` / mask `255.255.255.0` / gateway `192.168.60.1`,瀏覽器開 `http://192.168.60.1/` 上傳 `.bix` → UPGRADE。
- 說明:recovery 僅提供基本功能,完成後需再安裝正式韌體以恢復完整功能。

---

## 5. 自行更新路徑(總結)

1. **正式韌體路徑(加密)**:修改 rootfs → 重建 SquashFS 4.0(gzip)→ 以 mkimage 組 uImage(確保 CRC32 正確)→ 3DES-CTR 加密(金鑰見 §3,前綴 8-byte IV)→ 經 Web「韌體升級」上傳。
2. **Recovery 路徑(未加密)**:同樣重建 uImage,但**不加密**,直接經 recovery 網頁(192.168.60.1)刷入。適合救援或驗證自製映像。

> 刷機屬不可逆、具風險之操作。建議先在 recovery 路徑驗證自製映像可開機，並確保電量充足，再動正式分割。
