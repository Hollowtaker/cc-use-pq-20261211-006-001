import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  decodeSingleFrameAt,
  encodeTelemetryArchive,
  encodeTelemetryFrame,
} from "../src/capsule/envelope.js";
import {
  scanChunkedBuffers,
  scanTelemetryBuffer,
} from "../src/capsule/streamScanner.js";
import { CapsuleTranscoder } from "../src/capsule/transcoder.js";
import {
  buildSyntheticSealedPassRecords,
  craftOversizedHeaderBomb,
  splitIntoChunks,
} from "../src/fuzz/adversarialMutator.js";
import {
  CodecFaultError,
  crc16Modbus,
  FLAG_BITPACK_RICE,
  MAGIC_SBR1,
  RecordKind,
} from "../src/types/contracts.js";

describe("段包信封防护、伪魔数重同步与任意切分等价性", () => {
  it("拦截坏魔数、版本魔数错配、v1 非法置位扩展标志及超大载荷长度声明炸弹", () => {
    const validV1 = encodeTelemetryFrame({
      revision: 1,
      rigId: 12,
      passId: 1,
      recordSeq: 1,
      payload: {
        kind: RecordKind.CALIBRATION_ANCHOR,
        anchorEpoch: 1,
        scalePermille: 1000,
        zeroOffsetKg: 0,
        maxSectorLoadKg: 400_000,
        maxCrestSettleUm: 140_000,
      },
    });

    const badFlagsV1 = Buffer.from(validV1);
    badFlagsV1.writeUInt32BE(MAGIC_SBR1 >>> 0, 0);
    badFlagsV1.writeUInt8(FLAG_BITPACK_RICE, 6);
    badFlagsV1.writeUInt16BE(crc16Modbus(badFlagsV1, 0, 20), 20);
    assert.throws(
      () => decodeSingleFrameAt(badFlagsV1, 0),
      (err: unknown) => err instanceof CodecFaultError && err.faultCode === "V1_ILLEGAL_EXTENSION_FLAG",
    );

    const revMismatch = Buffer.from(validV1);
    revMismatch.writeUInt8(2, 4);
    revMismatch.writeUInt16BE(crc16Modbus(revMismatch, 0, 20), 20);
    assert.throws(
      () => decodeSingleFrameAt(revMismatch, 0),
      (err: unknown) => err instanceof CodecFaultError && err.faultCode === "REVISION_MAGIC_MISMATCH",
    );

    const oversized = craftOversizedHeaderBomb();
    const strictRes = scanTelemetryBuffer(oversized, { recover: false });
    assert.equal(strictRes.frames.length, 0);
    assert.equal(strictRes.haltedFault?.faultCode, "PAYLOAD_LENGTH_OUT_OF_RANGE");
  });

  it("在损坏外层帧体内部夹杂完整 CRC 合法的诱饵小帧时，前瞻边界确认能跳过诱饵并恢复后续真实记录", () => {
    const leadFrame = encodeTelemetryFrame({
      revision: 2,
      rigId: 9,
      passId: 3,
      recordSeq: 1,
      payload: {
        kind: RecordKind.CALIBRATION_ANCHOR,
        anchorEpoch: 5,
        scalePermille: 1000,
        zeroOffsetKg: 0,
        maxSectorLoadKg: 500_000,
        maxCrestSettleUm: 160_000,
      },
    });

    const decoyInnerFrame = encodeTelemetryFrame({
      revision: 2,
      rigId: 999,
      passId: 999,
      recordSeq: 66,
      payload: {
        kind: RecordKind.STRIDE_RELOCATION,
        strideIndex: 9,
        stepDistanceDm: 100,
        pivotEastDm: 50,
        pivotNorthDm: 50,
        headingDeg: 90,
      },
    });

    const outerCorrupted = encodeTelemetryFrame({
      revision: 2,
      rigId: 9,
      passId: 3,
      recordSeq: 2,
      payload: {
        kind: RecordKind.SLEW_SECTOR_SWEEP,
        sweepDurationSec: 60,
        noteTag: "padding-space-for-decoy-injection-payload-holder",
        cells: [
          { sectorIndex: 1, rawDischargeKg: 30_000, inclinationMdeg: 1000, driveTorqueNm: 700_000, crestSettleUm: 12_000 },
          { sectorIndex: 2, rawDischargeKg: 31_000, inclinationMdeg: 1100, driveTorqueNm: 710_000, crestSettleUm: 12_500 },
          { sectorIndex: 3, rawDischargeKg: 32_000, inclinationMdeg: 1200, driveTorqueNm: 720_000, crestSettleUm: 13_000 },
        ],
      },
    });
    assert.equal(outerCorrupted.length > 26 + decoyInnerFrame.length + 6, true);
    const damagedEnvelope = Buffer.from(outerCorrupted);
    decoyInnerFrame.copy(damagedEnvelope, 24);
    damagedEnvelope[damagedEnvelope.length - 1] = ((damagedEnvelope[damagedEnvelope.length - 1] ?? 0) ^ 0xff) & 0xff;

    const tailSentinel = encodeTelemetryFrame({
      revision: 2,
      rigId: 9,
      passId: 3,
      recordSeq: 3,
      payload: {
        kind: RecordKind.STRIDE_RELOCATION,
        strideIndex: 2,
        stepDistanceDm: 200,
        pivotEastDm: 1600,
        pivotNorthDm: -300,
        headingDeg: 180,
      },
    });

    const stream = Buffer.concat([leadFrame, damagedEnvelope, tailSentinel]);
    const scanned = scanTelemetryBuffer(stream, { recover: true });
    assert.equal(scanned.corruptSpans.length, 1);
    assert.equal(scanned.corruptSpans[0]?.startOffset, leadFrame.length);
    assert.equal(scanned.corruptSpans[0]?.endOffset, leadFrame.length + damagedEnvelope.length);
    assert.equal(scanned.frames.length, 2);
    assert.equal(scanned.frames[0]?.recordSeq, 1);
    assert.equal(scanned.frames[1]?.rigId, 9);
    assert.equal(scanned.frames[1]?.recordSeq, 3);
  });

  it("混合 v1/v2 帧与多段损坏字节在整块、逐字节、素数切块下输出完全一致的帧序列与坏区坐标", () => {
    const v1Records = buildSyntheticSealedPassRecords({ revision: 1, rigId: 3, passId: 1 });
    const v2Records = buildSyntheticSealedPassRecords({ revision: 2, rigId: 3, passId: 2, fineSubGridPrecision: true });
    const garbage1 = Buffer.from([0x00, 0xff, 0x53, 0x42, 0x58, 0xa5, 0x13, 0x37, 0x99]);
    const garbage2 = Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x42]);
    const mixed = Buffer.concat([
      encodeTelemetryArchive(v1Records),
      garbage1,
      encodeTelemetryArchive(v2Records),
      garbage2,
    ]);

    const whole = scanTelemetryBuffer(mixed, { recover: true });
    const oneByte = scanChunkedBuffers(splitIntoChunks(mixed, [1]), { recover: true });
    const primeChunks = scanChunkedBuffers(splitIntoChunks(mixed, [7, 13, 3, 29, 2]), { recover: true });

    assert.equal(whole.frames.length, v1Records.length + v2Records.length);
    assert.equal(whole.corruptSpans.length, 2);
    assert.deepEqual(
      oneByte.frames.map((f) => [f.startOffset, f.endOffset, f.rawSha256, f.semanticDigest]),
      whole.frames.map((f) => [f.startOffset, f.endOffset, f.rawSha256, f.semanticDigest]),
    );
    assert.deepEqual(oneByte.corruptSpans, whole.corruptSpans);
    assert.deepEqual(primeChunks.corruptSpans, whole.corruptSpans);
  });

  it("超重同步跨度与超解码内存预算时可控停止，不发生未捕获异常", () => {
    const hugeNoise = Buffer.alloc(300, 0x7e);
    const tail = encodeTelemetryArchive(buildSyntheticSealedPassRecords({ revision: 1, rigId: 1, passId: 1 }));
    const res = scanTelemetryBuffer(Buffer.concat([hugeNoise, tail]), {
      recover: true,
      maxResyncSkipBytes: 64,
    });
    assert.equal(res.haltedFault?.faultCode, "RESYNC_BUDGET_EXCEEDED");
    assert.equal(res.frames.length, 0);

    const budgetRes = scanTelemetryBuffer(tail, {
      recover: true,
      maxTotalDecodedBytes: 40,
    });
    assert.equal(budgetRes.haltedFault?.faultCode, "SESSION_MEMORY_BUDGET_EXCEEDED");
  });

  it("跨版本转写器在无损升级时保持逻辑摘要一致，并在 v2 含亚格网精度降级 v1 时拒绝写坏文件", () => {
    const transcoder = new CapsuleTranscoder();
    const v1Archive = encodeTelemetryArchive(
      buildSyntheticSealedPassRecords({ revision: 1, rigId: 21, passId: 4, includeTrim: true }),
    );
    const noisyInput = Buffer.concat([Buffer.from([0xaa, 0xbb, 0xcc]), v1Archive]);

    const upgraded = transcoder.transcodeArchive(noisyInput, {
      targetRevision: 2,
      recover: true,
      attachProvenanceTagOnUpgrade: true,
    });
    assert.equal(upgraded.ok, true);
    assert.equal(upgraded.bypassedCorruptSpans.length, 1);
    assert.equal(upgraded.frameMappings.length, 5);

    const downgraded = transcoder.transcodeArchive(upgraded.outputBuffer, {
      targetRevision: 1,
      stripNoteTagOnDowngrade: true,
    });
    assert.equal(downgraded.ok, true);
    assert.equal(downgraded.frameMappings.length, 5);
    assert.deepEqual(
      downgraded.frameMappings.map((m) => m.semanticDigest),
      upgraded.frameMappings.map((m) => m.semanticDigest),
    );

    const fineV2Archive = encodeTelemetryArchive(
      buildSyntheticSealedPassRecords({ revision: 2, rigId: 21, passId: 5, fineSubGridPrecision: true }),
    );
    const refusedDowngrade = transcoder.transcodeArchive(fineV2Archive, {
      targetRevision: 1,
      stripNoteTagOnDowngrade: true,
    });
    assert.equal(refusedDowngrade.ok, false);
    assert.equal(refusedDowngrade.outputBuffer.length, 0);
    assert.equal(refusedDowngrade.rejectedRecords.length > 0, true);
    assert.equal(refusedDowngrade.rejectedRecords[0]?.faultCode, "PRECISION_LOSS_DOWNGRADE");
  });
});
