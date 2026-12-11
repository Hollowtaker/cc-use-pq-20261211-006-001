import { BitReader, BitWriter, selectOptimalRiceK } from "./bitcursor.js";
import {
  CalibrationAnchorPayload, CodecFaultError, decodeStrictUtf8Tag, encodeStrictUtf8Tag,
  FLAG_BITPACK_RICE, FLAG_NOTE_TAG, MAX_NOTE_TAG_BYTES, PassSealDigestPayload,
  ProtocolRevision, RecordKind, SectorCell, SlewSectorSweepPayload,
  StrideRelocationPayload, TelemetryPayload, TOTAL_SECTORS, TrimCorrectionPayload,
  V1_UNIT_SCALE, validatePayloadSemantics,
} from "../types/contracts.js";

export interface EncodedPayloadEnvelope {
  readonly bytes: Buffer;
  readonly flags: number;
  readonly declaredLogicalUnits: number;
}

function buildContiguousRuns(cells: readonly SectorCell[]): Array<{ startSector: number; runLength: number }> {
  const runs: Array<{ startSector: number; runLength: number }> = [];
  for (const cell of cells) {
    const last = runs[runs.length - 1];
    if (last !== undefined && last.startSector + last.runLength === cell.sectorIndex) last.runLength += 1;
    else runs.push({ startSector: cell.sectorIndex, runLength: 1 });
  }
  return runs;
}

function assertV1GridAligned(value: number, fieldName: string): number {
  if (value % V1_UNIT_SCALE !== 0) {
    throw new CodecFaultError("PRECISION_LOSS_DOWNGRADE", `字段 ${fieldName}=${value} 含有亚格网精度，无法无损编码为 v1 定长帧`);
  }
  return value / V1_UNIT_SCALE;
}

function encodeV1Payload(payload: TelemetryPayload): EncodedPayloadEnvelope {
  if (payload.noteTag !== undefined) {
    throw new CodecFaultError("PRECISION_LOSS_DOWNGRADE", "v1 协议不支持携带 UTF-8 备注标签，降级将丢失标签");
  }
  switch (payload.kind) {
    case RecordKind.CALIBRATION_ANCHOR: {
      const buf = Buffer.alloc(14);
      buf.writeUInt16BE(payload.anchorEpoch, 0);
      buf.writeUInt16BE(payload.scalePermille, 2);
      buf.writeInt16BE(payload.zeroOffsetKg, 4);
      buf.writeUInt32BE(payload.maxSectorLoadKg, 6);
      buf.writeUInt32BE(payload.maxCrestSettleUm, 10);
      return { bytes: buf, flags: 0, declaredLogicalUnits: 1 };
    }
    case RecordKind.SLEW_SECTOR_SWEEP: {
      const cellCount = payload.cells.length;
      const buf = Buffer.alloc(11 + cellCount * 8);
      buf.writeUInt16BE(payload.sweepDurationSec, 0);
      for (let idx = 0; idx < cellCount; idx += 1) {
        const cell = payload.cells[idx];
        if (cell === undefined) continue;
        const bytePos = 2 + Math.floor(cell.sectorIndex / 8);
        buf[bytePos] = ((buf[bytePos] ?? 0) | (1 << (7 - (cell.sectorIndex % 8)))) & 0xff;
        const base = 11 + idx * 8;
        buf.writeUInt16BE(assertV1GridAligned(cell.rawDischargeKg, "rawDischargeKg"), base);
        buf.writeInt16BE(assertV1GridAligned(cell.inclinationMdeg, "inclinationMdeg"), base + 2);
        buf.writeUInt16BE(assertV1GridAligned(cell.driveTorqueNm, "driveTorqueNm"), base + 4);
        buf.writeUInt16BE(assertV1GridAligned(cell.crestSettleUm, "crestSettleUm"), base + 6);
      }
      return { bytes: buf, flags: 0, declaredLogicalUnits: cellCount };
    }
    case RecordKind.STRIDE_RELOCATION: {
      const buf = Buffer.alloc(14);
      buf.writeUInt16BE(payload.strideIndex, 0);
      buf.writeUInt16BE(payload.stepDistanceDm, 2);
      buf.writeInt32BE(payload.pivotEastDm, 4);
      buf.writeInt32BE(payload.pivotNorthDm, 8);
      buf.writeUInt16BE(payload.headingDeg, 12);
      return { bytes: buf, flags: 0, declaredLogicalUnits: 1 };
    }
    case RecordKind.TRIM_CORRECTION: {
      const buf = Buffer.alloc(13);
      buf.writeUInt32BE(payload.effectiveFromSeq, 0);
      buf.writeInt32BE(assertV1GridAligned(payload.deltaDischargeKg, "deltaDischargeKg"), 4);
      buf.writeInt32BE(assertV1GridAligned(payload.deltaSettleUm, "deltaSettleUm"), 8);
      buf.writeUInt8(payload.reasonCode, 12);
      return { bytes: buf, flags: 0, declaredLogicalUnits: 1 };
    }
    case RecordKind.PASS_SEAL_DIGEST: {
      const buf = Buffer.alloc(27);
      buf.writeUInt32BE(payload.firstSweepSeq, 0);
      buf.writeUInt32BE(payload.lastSweepSeq, 4);
      buf.writeUInt16BE(payload.expectedSweepCount, 8);
      buf.writeUInt32BE(payload.expectedCalibratedMassKg, 10);
      buf.writeUInt32BE(payload.expectedPeakTorqueNm, 14);
      buf.writeUInt32BE(payload.activeSectorMaskLo >>> 0, 18);
      buf.writeUInt32BE(payload.activeSectorMaskMid >>> 0, 22);
      buf.writeUInt8(payload.activeSectorMaskHi & 0xff, 26);
      return { bytes: buf, flags: 0, declaredLogicalUnits: 1 };
    }
  }
}

function decodeV1Payload(kind: RecordKind, bytes: Uint8Array, declaredUnits: number, recordSeq: number, baseOffset: number): TelemetryPayload {
  const view = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let res: TelemetryPayload;
  switch (kind) {
    case RecordKind.CALIBRATION_ANCHOR:
      if (declaredUnits !== 1 || bytes.length !== 14) throw new CodecFaultError("PAYLOAD_LENGTH_OUT_OF_RANGE", "v1 标定帧长度必须为 14", baseOffset);
      res = {
        kind, anchorEpoch: view.readUInt16BE(0), scalePermille: view.readUInt16BE(2),
        zeroOffsetKg: view.readInt16BE(4), maxSectorLoadKg: view.readUInt32BE(6), maxCrestSettleUm: view.readUInt32BE(10),
      } satisfies CalibrationAnchorPayload;
      break;
    case RecordKind.SLEW_SECTOR_SWEEP: {
      if (declaredUnits < 1 || declaredUnits > TOTAL_SECTORS) throw new CodecFaultError("DECLARED_UNITS_OUT_OF_RANGE", "v1 扇区声明越界", baseOffset);
      if (bytes.length !== 11 + declaredUnits * 8) throw new CodecFaultError("PAYLOAD_LENGTH_OUT_OF_RANGE", "v1 扇区帧长度不符", baseOffset);
      const activeSectors: number[] = [];
      for (let s = 0; s < TOTAL_SECTORS; s += 1) {
        if ((((view[2 + Math.floor(s / 8)] ?? 0) >>> (7 - (s % 8))) & 1) === 1) activeSectors.push(s);
      }
      if (activeSectors.length !== declaredUnits) throw new CodecFaultError("DECLARED_UNITS_MISMATCH", "v1 位图扇区数与声明不符", baseOffset);
      const cells: SectorCell[] = activeSectors.map((sectorIndex, idx) => {
        const b = 11 + idx * 8;
        return {
          sectorIndex, rawDischargeKg: view.readUInt16BE(b) * V1_UNIT_SCALE,
          inclinationMdeg: view.readInt16BE(b + 2) * V1_UNIT_SCALE, driveTorqueNm: view.readUInt16BE(b + 4) * V1_UNIT_SCALE,
          crestSettleUm: view.readUInt16BE(b + 6) * V1_UNIT_SCALE,
        };
      });
      res = { kind, sweepDurationSec: view.readUInt16BE(0), cells } satisfies SlewSectorSweepPayload;
      break;
    }
    case RecordKind.STRIDE_RELOCATION:
      if (declaredUnits !== 1 || bytes.length !== 14) throw new CodecFaultError("PAYLOAD_LENGTH_OUT_OF_RANGE", "v1 转场帧长度必须为 14", baseOffset);
      res = {
        kind, strideIndex: view.readUInt16BE(0), stepDistanceDm: view.readUInt16BE(2),
        pivotEastDm: view.readInt32BE(4), pivotNorthDm: view.readInt32BE(8), headingDeg: view.readUInt16BE(12),
      } satisfies StrideRelocationPayload;
      break;
    case RecordKind.TRIM_CORRECTION:
      if (declaredUnits !== 1 || bytes.length !== 13) throw new CodecFaultError("PAYLOAD_LENGTH_OUT_OF_RANGE", "v1 订正帧长度必须为 13", baseOffset);
      res = {
        kind, effectiveFromSeq: view.readUInt32BE(0), deltaDischargeKg: view.readInt32BE(4) * V1_UNIT_SCALE,
        deltaSettleUm: view.readInt32BE(8) * V1_UNIT_SCALE, reasonCode: view.readUInt8(12),
      } satisfies TrimCorrectionPayload;
      break;
    case RecordKind.PASS_SEAL_DIGEST:
      if (declaredUnits !== 1 || bytes.length !== 27) throw new CodecFaultError("PAYLOAD_LENGTH_OUT_OF_RANGE", "v1 封签帧长度必须为 27", baseOffset);
      res = {
        kind, firstSweepSeq: view.readUInt32BE(0), lastSweepSeq: view.readUInt32BE(4), expectedSweepCount: view.readUInt16BE(8),
        expectedCalibratedMassKg: view.readUInt32BE(10), expectedPeakTorqueNm: view.readUInt32BE(14),
        activeSectorMaskLo: view.readUInt32BE(18), activeSectorMaskMid: view.readUInt32BE(22), activeSectorMaskHi: view.readUInt8(26),
      } satisfies PassSealDigestPayload;
      break;
  }
  validatePayloadSemantics(res, recordSeq, baseOffset);
  return res;
}

function writeDifferentialChannel(writer: BitWriter, values: readonly number[]): void {
  let prev = 0;
  const residuals = values.map((val) => { const d = val - prev; prev = val; return d; });
  const k = selectOptimalRiceK(residuals);
  writer.writeBits(k, 5);
  for (const r of residuals) writer.writeSignedRice(r, k);
}

function readDifferentialChannel(reader: BitReader, count: number): number[] {
  const k = reader.readBits(5);
  const values: number[] = [];
  let prev = 0;
  for (let i = 0; i < count; i += 1) {
    prev += reader.readSignedRice(k);
    values.push(prev);
  }
  return values;
}

function appendOptionalNoteTag(writer: BitWriter, noteTag: string | undefined): number {
  if (noteTag === undefined) return FLAG_BITPACK_RICE;
  const tagBytes = encodeStrictUtf8Tag(noteTag);
  writer.writeBits(tagBytes.length, 7);
  writer.writeAlignedBytes(tagBytes);
  return FLAG_BITPACK_RICE | FLAG_NOTE_TAG;
}

function readOptionalNoteTag(reader: BitReader, flags: number, baseByteOffset: number): string | undefined {
  if ((flags & FLAG_NOTE_TAG) === 0) return undefined;
  const tagLen = reader.readBits(7);
  if (tagLen < 1 || tagLen > MAX_NOTE_TAG_BYTES) throw new CodecFaultError("INVALID_UTF8_NOTE_TAG", `备注标签长度越界: ${tagLen}`, baseByteOffset);
  return decodeStrictUtf8Tag(reader.readAlignedBytes(tagLen), baseByteOffset);
}

function encodeV2Payload(payload: TelemetryPayload): EncodedPayloadEnvelope {
  const writer = new BitWriter();
  let declaredLogicalUnits = 1;
  switch (payload.kind) {
    case RecordKind.CALIBRATION_ANCHOR:
      writer.writeBits(payload.anchorEpoch, 16);
      writer.writeBits(payload.scalePermille, 12);
      writer.writeSignedRice(payload.zeroOffsetKg, 8);
      writer.writeBits(payload.maxSectorLoadKg, 26);
      writer.writeBits(payload.maxCrestSettleUm, 22);
      break;
    case RecordKind.SLEW_SECTOR_SWEEP: {
      declaredLogicalUnits = payload.cells.length;
      writer.writeBits(payload.sweepDurationSec, 12);
      const runs = buildContiguousRuns(payload.cells);
      writer.writeBits(runs.length, 7);
      for (const run of runs) { writer.writeBits(run.startSector, 7); writer.writeBits(run.runLength, 7); }
      writeDifferentialChannel(writer, payload.cells.map((c) => c.rawDischargeKg));
      writeDifferentialChannel(writer, payload.cells.map((c) => c.inclinationMdeg));
      writeDifferentialChannel(writer, payload.cells.map((c) => c.driveTorqueNm));
      writeDifferentialChannel(writer, payload.cells.map((c) => c.crestSettleUm));
      break;
    }
    case RecordKind.STRIDE_RELOCATION:
      writer.writeBits(payload.strideIndex, 16);
      writer.writeBits(payload.stepDistanceDm, 13);
      writer.writeSignedRice(payload.pivotEastDm, 15);
      writer.writeSignedRice(payload.pivotNorthDm, 15);
      writer.writeBits(payload.headingDeg, 9);
      break;
    case RecordKind.TRIM_CORRECTION:
      writer.writeBits(payload.effectiveFromSeq, 31);
      writer.writeSignedRice(payload.deltaDischargeKg, 11);
      writer.writeSignedRice(payload.deltaSettleUm, 12);
      writer.writeBits(payload.reasonCode, 4);
      break;
    case RecordKind.PASS_SEAL_DIGEST:
      writer.writeBits(payload.firstSweepSeq, 31);
      writer.writeBits(payload.lastSweepSeq, 31);
      writer.writeBits(payload.expectedSweepCount, 14);
      writer.writeBits(payload.expectedCalibratedMassKg >>> 0, 32);
      writer.writeBits(payload.expectedPeakTorqueNm, 23);
      writer.writeBits(payload.activeSectorMaskLo >>> 0, 32);
      writer.writeBits(payload.activeSectorMaskMid >>> 0, 32);
      writer.writeBits(payload.activeSectorMaskHi & 0xff, 8);
      break;
  }
  const flags = appendOptionalNoteTag(writer, payload.noteTag);
  return { bytes: writer.toBuffer(), flags, declaredLogicalUnits };
}

function decodeV2Payload(kind: RecordKind, flags: number, bytes: Uint8Array, declaredUnits: number, recordSeq: number, baseOffset: number): TelemetryPayload {
  if ((flags & FLAG_BITPACK_RICE) === 0) throw new CodecFaultError("HEADER_RESERVED_FLAGS", "v2 帧必须置位内层位打包标志", baseOffset);
  const reader = new BitReader(bytes, baseOffset);
  const withNote = <T extends object>(obj: T): T & { readonly noteTag?: string } => {
    const noteTag = readOptionalNoteTag(reader, flags, baseOffset);
    return noteTag !== undefined ? { ...obj, noteTag } : obj;
  };
  let payload: TelemetryPayload;
  switch (kind) {
    case RecordKind.CALIBRATION_ANCHOR:
      if (declaredUnits !== 1) throw new CodecFaultError("DECLARED_UNITS_MISMATCH", "v2 标定帧逻辑单元必须为 1", baseOffset);
      payload = withNote({
        kind, anchorEpoch: reader.readBits(16), scalePermille: reader.readBits(12),
        zeroOffsetKg: reader.readSignedRice(8), maxSectorLoadKg: reader.readBits(26), maxCrestSettleUm: reader.readBits(22),
      });
      break;
    case RecordKind.SLEW_SECTOR_SWEEP: {
      if (declaredUnits < 1 || declaredUnits > TOTAL_SECTORS) throw new CodecFaultError("DECLARED_UNITS_OUT_OF_RANGE", "v2 声明扇区数越界", baseOffset);
      const sweepDurationSec = reader.readBits(12);
      const runCount = reader.readBits(7);
      if (runCount < 1 || runCount > TOTAL_SECTORS) throw new CodecFaultError("INNER_BITSTREAM_SECTOR_OOB", `v2 游程段数越界: ${runCount}`, baseOffset, reader.bitOffset);
      const sectors: number[] = [];
      let prevLast = -1;
      for (let r = 0; r < runCount; r += 1) {
        const start = reader.readBits(7);
        const len = reader.readBits(7);
        if (len < 1 || start >= TOTAL_SECTORS || start + len > TOTAL_SECTORS) {
          throw new CodecFaultError("INNER_BITSTREAM_SECTOR_OOB", `v2 扇区游程越界: ${start}+${len}`, baseOffset, reader.bitOffset);
        }
        if (start <= prevLast) throw new CodecFaultError("INNER_BITSTREAM_RUN_ORDER", `v2 扇区游程重叠或倒退: ${start}`, baseOffset, reader.bitOffset);
        for (let o = 0; o < len; o += 1) sectors.push(start + o);
        prevLast = start + len - 1;
      }
      if (sectors.length !== declaredUnits) throw new CodecFaultError("DECLARED_UNITS_MISMATCH", "v2 展开扇区数与声明不符", baseOffset, reader.bitOffset);
      const discharges = readDifferentialChannel(reader, sectors.length);
      const inclinations = readDifferentialChannel(reader, sectors.length);
      const torques = readDifferentialChannel(reader, sectors.length);
      const settlements = readDifferentialChannel(reader, sectors.length);
      const cells: SectorCell[] = sectors.map((sectorIndex, idx) => ({
        sectorIndex, rawDischargeKg: discharges[idx] ?? 0, inclinationMdeg: inclinations[idx] ?? 0,
        driveTorqueNm: torques[idx] ?? 0, crestSettleUm: settlements[idx] ?? 0,
      }));
      payload = withNote({ kind, sweepDurationSec, cells });
      break;
    }
    case RecordKind.STRIDE_RELOCATION:
      if (declaredUnits !== 1) throw new CodecFaultError("DECLARED_UNITS_MISMATCH", "v2 转场帧逻辑单元必须为 1", baseOffset);
      payload = withNote({
        kind, strideIndex: reader.readBits(16), stepDistanceDm: reader.readBits(13),
        pivotEastDm: reader.readSignedRice(15), pivotNorthDm: reader.readSignedRice(15), headingDeg: reader.readBits(9),
      });
      break;
    case RecordKind.TRIM_CORRECTION:
      if (declaredUnits !== 1) throw new CodecFaultError("DECLARED_UNITS_MISMATCH", "v2 订正帧逻辑单元必须为 1", baseOffset);
      payload = withNote({
        kind, effectiveFromSeq: reader.readBits(31), deltaDischargeKg: reader.readSignedRice(11),
        deltaSettleUm: reader.readSignedRice(12), reasonCode: reader.readBits(4),
      });
      break;
    case RecordKind.PASS_SEAL_DIGEST:
      if (declaredUnits !== 1) throw new CodecFaultError("DECLARED_UNITS_MISMATCH", "v2 封签帧逻辑单元必须为 1", baseOffset);
      payload = withNote({
        kind, firstSweepSeq: reader.readBits(31), lastSweepSeq: reader.readBits(31), expectedSweepCount: reader.readBits(14),
        expectedCalibratedMassKg: reader.readBits(32), expectedPeakTorqueNm: reader.readBits(23),
        activeSectorMaskLo: reader.readBits(32), activeSectorMaskMid: reader.readBits(32), activeSectorMaskHi: reader.readBits(8),
      });
      break;
  }
  reader.verifyFullyConsumed();
  validatePayloadSemantics(payload, recordSeq, baseOffset);
  return payload;
}

export function encodeRecordPayload(revision: ProtocolRevision, payload: TelemetryPayload, recordSeq: number): EncodedPayloadEnvelope {
  validatePayloadSemantics(payload, recordSeq);
  return revision === 1 ? encodeV1Payload(payload) : encodeV2Payload(payload);
}

export function decodeRecordPayload(
  revision: ProtocolRevision, kind: RecordKind, flags: number, bytes: Uint8Array,
  declaredLogicalUnits: number, recordSeq: number, baseByteOffset = 0,
): TelemetryPayload {
  return revision === 1
    ? decodeV1Payload(kind, bytes, declaredLogicalUnits, recordSeq, baseByteOffset)
    : decodeV2Payload(kind, flags, bytes, declaredLogicalUnits, recordSeq, baseByteOffset);
}
