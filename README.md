# SlewBox Archive 回转排土试车匣离线编解码与台阶堆存验签系统

`SlewBox Archive` 面向无稳定外网的露天矿大型全回转排土机联调试车场景，提供车载闪存监测卡带的二进制归档编解码、畸形字节流有界重同步恢复、跨固件协议版本转写，以及 125 米回转扇区排料堆存与趟次封签离线验签能力。

## 核心架构与目录职责

- `src/types/contracts.ts`：定义 `SBR1`（`v1` 定长粗格网）与 `SBR2`（`v2` 位打包差分流）协议常量、五类监测记录帧数据契约、结构化故障码及 `CRC-16/MODBUS`、`CRC-32` 与 `SHA-256` 校验原语。
- `src/bitpack/`：实现位级游标 `BitReader` / `BitWriter` 与 `riceSectorCodec`，支持 72 扇区（每 5 度一格覆盖 360 度回转圆周）稀疏游程掩码和 `ZigZag + Golomb-Rice` 一阶差分编码，严格拦截一元编码商跑飞、扇区越界、重叠倒退游程、尾部非零脏填充比特及非法 UTF-8 标签。
- `src/capsule/`：实现双层校验信封编解码（`envelope.ts`）、支持任意切块输入与伪魔数前瞻边界确认的流式重同步扫描器（`streamScanner.ts`），以及带规范逻辑摘要核验和亚格网精度保护的离线跨版本转写器（`transcoder.ts`）。
- `src/bench/`：实现全回转排土运动学台账（`kinematicsLedger.ts`）与趟次封签审计器（`passAuditor.ts`），管理传感器标定基准、自移步进转场坐标原点切换、未封签趟次零点回溯订正、台阶扇区累计堆存与坡顶沉降阈值，并区分原流重放、跨版本等价重复与同序号载荷篡改冲突。
- `src/cartridge/journalStore.ts`：提供基于原子文件替换与清单摘要校验的离线卡带持久化仓，支持崩溃遗留临时文件清理、进程重启确定性重放及绑定原始字节偏移切片的试车放行凭据签发与复验。
- `src/cartridge/cardChangeRegistry.ts`：实现值守员换卡接续能力。凭试车台单独下达的换卡登记（一对相接介质的 SHA-256 摘要、前后顺序、允许接续的机组/趟次与受影响台阶扇区），从前卡物理末尾与后卡物理开头提取有界待核字节（不超过两倍 SBR2 最大帧长度），相接后按原 SBR2 格式校验重构唯一一条排料帧；实收摘要不符、合帧校验失败或登记范围指向别的趟次时保留可疑接续交复核员处理，并在台账上建立待续约束，冻结接续趟次与扇区资格受影响的旁趟，待实际排料量核准后再放行。
- `src/fuzz/adversarialMutator.ts`：内置固定种子确定性畸形字节流变异、任意切块等价性比对与尾随合法哨兵帧恢复回归引擎。
- `src/cli/main.ts`：提供 `ingest`、`inspect`、`transcode`、`fuzz-verify` 与 `demo` 命令行入口。

## 构建、测试与离线验收

使用 Node.js 22+ 与预装的 TypeScript 编译器在离线环境直接执行：

```bash
npm run build
npm test
npm run acceptance
```

命令行常见用法：

```bash
node dist/src/cli/main.js demo
node dist/src/cli/main.js fuzz-verify --seed 20261211 --iterations 48
node dist/src/cli/main.js ingest --store ./runtime-store --cartridge cart-01 --input ./sample.sbx
node dist/src/cli/main.js inspect --store ./runtime-store
node dist/src/cli/main.js transcode --input ./v1.sbx --output ./v2.sbx --to 2
node dist/src/cli/main.js register-card-change --store ./runtime-store --registration handover-01 \
  --front-sha256 <前卡摘要> --rear-sha256 <后卡摘要> --rig 404 --pass 7 --sectors 4,5,6
node dist/src/cli/main.js card-change-status --store ./runtime-store --registration handover-01
```

## 换卡接续收件与复验约定

- 换卡登记由试车台单独交给值守员，登记确定一对相接介质的内容摘要、前后顺序，以及允许接续的机组、趟次和受影响台阶扇区；登记写入即建立待续约束。
- 介质实收内容与登记摘要不符、两段合起来无法通过原 SBR2 格式校验，或重构帧指向别的机组/趟次时，接续列为 `SUSPICIOUS_REVIEW` 留给复核员，系统不猜测补字节。
- 坏开头之后能单独读出、且堆存范围与待续趟次无关的其他趟次照常受理；即使旁趟封签完整，只要其活跃扇区与待续帧受影响扇区相交，就在实际排料量核准前保持 `CONTINUATION_HOLD`。
- 前卡或后卡单独送达时可通过 `card-change-status` 查询已收证据，涉事趟次在缺帧补实前拿不到正式放行凭据；后卡先到且已给后卡上的旁趟签发凭据的，前卡补到后跨卡趟次仍按设备写入时有效的标定与封签前订正核算，旁趟原凭据取证坐标继续有效。
- 实际封签后的放行凭据对跨卡帧同时记录两张原卡上的物理片段坐标（`splitSegments`，分别可在两张卡上定位）与相接流哈希，复验时分别取出两边原件相接重解码；同一对卡在进程重开后重复送达，排料仍只入账一次。
- 一次断点最多牵涉一条原协议帧，接续判定保留的待核原始字节不超过两倍 SBR2 最大帧长度（`MAX_PENDING_CONTINUATION_BYTES`）；帧头、内层位流、帧尾三类切点的合成回归覆盖同一承诺，卡带正常含完整帧时保持原有收录方式。
