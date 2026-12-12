# QGenie 韌體工具（QNAP QG-103N）

這是一套用來**解析、解包、重新打包** QNAP QG-103N（QGenie）隨身 NAS 韌體的工具。
QNAP 已於 2018 年停止官方更新，本專案讓機主能自行研究與維護**自己手上的裝置**。

核心解密與分析工具皆以 **Python 標準函式庫**寫成，無需安裝相依套件即可執行；若要重新打包 rootfs 或加速運算，可選用 `squashfs-tools` 與 `pycryptodome`（或直接使用 [`Dockerfile`](./Dockerfile) 提供的 Linux 工具鏈）。

---

## 專案目的

- 還原官方 `.bin` 韌體的加密方式（3DES-CTR），將其解密為可讀的 uImage。
- 解包韌體內的核心（kernel）與根檔案系統（SquashFS）。
- 修改後能重新打包成可刷回裝置的韌體（CRC32 正確、可選加密）。

> ⚠️ 刷韌體有**變磚風險**，請務必先讀 [`SPEC.md`](./SPEC.md) 的分割與驗證說明。

---

## 開始使用

1. **準備金鑰設定**（金鑰值不隨本 repo 提供，需自行從你擁有的韌體還原，方法見 [`SPEC.md`](./SPEC.md) §3）：

   ```bash
   cp .env.example .env
   chmod 600 .env
   # 編輯 .env，填入 QGENIE_SECRET=<32 個 16 進位字元>
   # 或於執行期透過環境變數傳入：export QGENIE_SECRET=<32 個 16 進位字元>
   ```

2. **放入你自己的韌體**：將官方 `.bin` 放到 `source/`（此目錄不納入版控，官方下載見下方連結）。

3. **常用指令**：

   ```bash
   # 解密：.bin → 可讀的 uImage（預設輸出至 extracted/<檔名>.uImage）
   python3 tools/decrypt.py source/你的韌體.bin

   # 解包：uImage → 取出 kernel 與 rootfs（輸出至 extracted/fw323/）
   python3 tools/extract_firmware.py extracted/你的韌體.uImage

   # 重新打包：修改過的 rootfs → 可刷回的韌體（需 mksquashfs，輸出 .uImage 與加密 .bin）
   python3 tools/repack.py --rootfs extracted/fw323/rootfs --out extracted/my_firmware
   ```

   > **實機刷寫提醒**：`tools/unsquash.py` 為純 Python 分析用途，會略過裝置節點與實際檔案擁有權；若要製作可刷回實機的映像，請在 Linux 或 Docker 環境以原生 `unsquashfs` 解包再重打包（詳見 [`AGENTS.md`](./AGENTS.md)）。

4. **使用 Docker 工具鏈（建議用於完整重建與加速）**：

   [`Dockerfile`](./Dockerfile) 內含 `python3-pycryptodome`（3DES 加速）、`squashfs-tools`、MIPS 工具鏈與 `qemu-user-static`，預設以非 root 使用者執行：

   ```bash
   docker build -t qgenie-dev .
   ```

   啟動與隔離執行（透過 `--env-file .env` 傳入金鑰、避免將 `.env` 暴露給非信任二進位檔）的完整範例請見 [`Dockerfile`](./Dockerfile) 檔頭說明。

---

## 文件導覽

| 檔案 | 內容 |
|---|---|
| [`SPEC.md`](./SPEC.md) | 硬體／軟體規格、韌體格式、MTD 分割表、加密與升級流程 |
| [`AGENTS.md`](./AGENTS.md) | 專案架構、各工具用途、開發約束（給協作者／AI 代理） |
| [`Dockerfile`](./Dockerfile) | Linux 開發與逆向環境（含安全掛載與隔離執行範例） |
| [`worklog/`](./worklog/) | 開發工作紀錄（逐篇、依日期） |
| [`NOTICE.md`](./NOTICE.md) | 第三方材料聲明、使用目的與免責聲明 |

---

## 參考連結

- [QNAP 官方韌體下載](https://www.qnap.com/en/download?model=qg-103n&category=firmware)
- [QNAP QG-103N 產品資訊（第三方資料）](https://www.qnapworks.com/qg-103n.asp)

---

## 授權

本專案原創部分採 MIT 授權；QNAP 韌體與商標權利歸其所有，並未包含於本 repo。
完整授權條款請見 **[LICENSE.md](./LICENSE.md)**，第三方聲明與免責聲明請見 **[NOTICE.md](./NOTICE.md)**。
