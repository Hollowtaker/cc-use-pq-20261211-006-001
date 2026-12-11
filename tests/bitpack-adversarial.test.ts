import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  BitReader,
  BitWriter,
  decodeZigZag,
  encodeZigZag,
  selectOptimalRiceK,
} from "../src/bitpack/bitcursor.js";
import {
  decodeRecordPayload,
  encodeRecordPayload,
} from "../src/bitpack/riceSectorCodec.js";
import { decodeSingleFrameAt } from "../src/capsule/envelope.js";
import {
  craftDirtyPaddingFrame,
  craftSectorOutOfBoundsFrame,
  craftUnaryOverflowBombFrame,
  sealArbitrarySbr2Payload,
} from "../src/fuzz/adversarialMutator.js";
import {
  CodecFaultError,
  FLAG_BITPACK_RICE,
  FLAG_NOTE_TAG,
  MAX_UNARY_QUOTIENT,
  RecordKind,
} from "../src/types/contracts.js";

describe("内层位流游标与差分扇区对抗编解码", () => {
  it("跨字节任意位宽读写与有符号 ZigZag 映射保持严格可逆", () => {
    const samples = [0, -1, 1, -2, 2, -15_000, 25_000, -999_999, 4_850_000];
    for (const val of samples) {
      const z = encodeZigZag(val);
      assert.equal(z >= 0, true);
      assert.equal(decodeZigZag(z), val);
    }

    const writer = new BitWriter();
    writer.writeBits(0b101, 3);
    writer.writeBits(4095, 12);
    writer.writeBits(0xdeadbeef >>> 0, 32);
    writer.writeSignedRice(-1245, 9);
    writer.writeSignedRice(3810, 9);
    const packed = writer.toBuffer();

    const reader = new BitReader(packed);
    assert.equal(reader.readBits(3), 0b101);
    assert.equal(reader.readBits(12), 4095);
    assert.equal(reader.readBits(32), 0xdeadbeef >>> 0);
    assert.equal(reader.readSignedRice(9), -1245);
    assert.equal(reader.readSignedRice(9), 3810);
    reader.verifyFullyConsumed();
  });

  it("稀疏多游程 72 扇区排料帧在 v2 位打包下精确还原全部四通道物理量", () => {
    const sweepPayload = {
      kind: RecordKind.SLEW_SECTOR_SWEEP as const,
      sweepDurationSec: 75,
      noteTag: "bench-north-02",
      cells: [
        { sectorIndex: 0, rawDischargeKg: 35_425, inclinationMdeg: -1_250, driveTorqueNm: 820_115, crestSettleUm: 14_005 },
        { sectorIndex: 1, rawDischargeKg: 36_110, inclinationMdeg: -1_180, driveTorqueNm: 835_400, crestSettleUm: 14_320 },
        { sectorIndex: 35, rawDischargeKg: 61_080, inclinationMdeg: 3_415, driveTorqueNm: 1_240_050, crestSettleUm: 31_900 },
        { sectorIndex: 70, rawDischargeKg: 44_995, inclinationMdeg: 850, driveTorqueNm: 905_000, crestSettleUm: 19_600 },
        { sectorIndex: 71, rawDischargeKg: 43_005, inclinationMdeg: 790, driveTorqueNm: 899_999, crestSettleUm: 19_100 },
      ],
    };

    const encoded = encodeRecordPayload(2, sweepPayload, 7);
    assert.equal((encoded.flags & FLAG_BITPACK_RICE) !== 0, true);
    assert.equal((encoded.flags & FLAG_NOTE_TAG) !== 0, true);
    assert.equal(encoded.declaredLogicalUnits, 5);

    const decoded = decodeRecordPayload(
      2,
      RecordKind.SLEW_SECTOR_SWEEP,
      encoded.flags,
      encoded.bytes,
      encoded.declaredLogicalUnits,
      7,
    );
    assert.deepEqual(decoded, sweepPayload);
  });

  it("即使外层帧头 CRC16 与整帧 CRC32 均合法，内层一元编码商越界仍被精准拦截", () => {
    const bombFrame = craftUnaryOverflowBombFrame();
    assert.throws(
      () => decodeSingleFrameAt(bombFrame, 0),
      (err: unknown) =>
        err instanceof CodecFaultError &&
        err.faultCode === "INNER_BITSTREAM_UNARY_OVERFLOW" &&
        err.byteOffset >= 22,
    );

    const directWriter = new BitWriter();
    assert.throws(
      () => directWriter.writeGolombRice((MAX_UNARY_QUOTIENT + 5) * 4, 2, MAX_UNARY_QUOTIENT),
      (err: unknown) => err instanceof CodecFaultError && err.faultCode === "INNER_BITSTREAM_UNARY_OVERFLOW",
    );
  });

  it("拦截内层稀疏扇区游程越过 72 扇区上界、重叠游程与倒退扇区", () => {
    const oobFrame = craftSectorOutOfBoundsFrame();
    assert.throws(
      () => decodeSingleFrameAt(oobFrame, 0),
      (err: unknown) => err instanceof CodecFaultError && err.faultCode === "INNER_BITSTREAM_SECTOR_OOB",
    );

    const overlapWriter = new BitWriter();
    overlapWriter.writeBits(40, 12);
    overlapWriter.writeBits(2, 7);
    overlapWriter.writeBits(10, 7);
    overlapWriter.writeBits(4, 7);
    overlapWriter.writeBits(13, 7);
    overlapWriter.writeBits(2, 7);
    const overlapFrame = sealArbitrarySbr2Payload(RecordKind.SLEW_SECTOR_SWEEP, 6, overlapWriter.toBuffer());
    assert.throws(
      () => decodeSingleFrameAt(overlapFrame, 0),
      (err: unknown) => err instanceof CodecFaultError && err.faultCode === "INNER_BITSTREAM_RUN_ORDER",
    );
  });

  it("拦截内层 Golomb-Rice 参数 k 超界、尾部非零脏填充比特与多余尾随字节", () => {
    const badRiceWriter = new BitWriter();
    badRiceWriter.writeBits(20, 12);
    badRiceWriter.writeBits(1, 7);
    badRiceWriter.writeBits(5, 7);
    badRiceWriter.writeBits(1, 7);
    badRiceWriter.writeBits(27, 5);
    badRiceWriter.writeBit(0);
    const badRiceFrame = sealArbitrarySbr2Payload(RecordKind.SLEW_SECTOR_SWEEP, 1, badRiceWriter.toBuffer());
    assert.throws(
      () => decodeSingleFrameAt(badRiceFrame, 0),
      (err: unknown) => err instanceof CodecFaultError && err.faultCode === "INNER_BITSTREAM_RICE_PARAM_OOB",
    );

    const dirtyPadFrame = craftDirtyPaddingFrame();
    assert.throws(
      () => decodeSingleFrameAt(dirtyPadFrame, 0),
      (err: unknown) => err instanceof CodecFaultError && err.faultCode === "INNER_BITSTREAM_DIRTY_PADDING",
    );

    const cleanCal = encodeRecordPayload(
      2,
      {
        kind: RecordKind.CALIBRATION_ANCHOR,
        anchorEpoch: 3,
        scalePermille: 1000,
        zeroOffsetKg: 0,
        maxSectorLoadKg: 300_000,
        maxCrestSettleUm: 100_000,
      },
      1,
    );
    const trailingPayload = Buffer.concat([cleanCal.bytes, Buffer.from([0x00, 0x00])]);
    const trailingFrame = sealArbitrarySbr2Payload(RecordKind.CALIBRATION_ANCHOR, 1, trailingPayload, cleanCal.flags);
    assert.throws(
      () => decodeSingleFrameAt(trailingFrame, 0),
      (err: unknown) => err instanceof CodecFaultError && err.faultCode === "INNER_BITSTREAM_TRAILING_BYTES",
    );
  });

  it("严格校验备注标签的 UTF-8 合法性与最优 Rice 参数选取", () => {
    const writer = new BitWriter();
    writer.writeBits(1, 16);
    writer.writeBits(1000, 12);
    writer.writeSignedRice(0, 8);
    writer.writeBits(300_000, 26);
    writer.writeBits(120_000, 22);
    writer.writeBits(2, 7);
    writer.writeAlignedBytes(Buffer.from([0xc3, 0x28]));
    const invalidUtf8Frame = sealArbitrarySbr2Payload(
      RecordKind.CALIBRATION_ANCHOR,
      1,
      writer.toBuffer(),
      FLAG_BITPACK_RICE | FLAG_NOTE_TAG,
    );
    assert.throws(
      () => decodeSingleFrameAt(invalidUtf8Frame, 0),
      (err: unknown) => err instanceof CodecFaultError && err.faultCode === "INVALID_UTF8_NOTE_TAG",
    );

    const chosenK = selectOptimalRiceK([0, 4_500_000, -4_200_000, 1_100_000]);
    assert.equal(chosenK >= 15 && chosenK <= 20, true);
  });
});
