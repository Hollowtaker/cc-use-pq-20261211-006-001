import { createHash } from "node:crypto";

export const MAGIC_SBR1 = 0x534258a5;
export const MAGIC_SBR2 = 0x534258b6;
export const HEADER_BYTE_LENGTH = 22;
export const TRAILER_BYTE_LENGTH = 4;
export const MIN_FRAME_BYTE_LENGTH = HEADER_BYTE_LENGTH + 1 + TRAILER_BYTE_LENGTH;
export const MAX_PAYLOAD_BYTES = 8192;
export const MAX_FRAME_BYTE_LENGTH = HEADER_BYTE_LENGTH + MAX_PAYLOAD_BYTES + TRAILER_BYTE_LENGTH;
export const TOTAL_SECTORS = 72;
export const SECTOR_ARC_DEGREES = 5;
export const BOOM_RADIUS_METERS = 125;
export const V1_UNIT_SCALE = 100;
export const MAX_RICE_K = 20;
export const MAX_UNARY_QUOTIENT = 96;
export const MAX_NOTE_TAG_BYTES = 64;
export const FLAG_BITPACK_RICE = 0x01;
export const FLAG_NOTE_TAG = 0x02;
export const KNOWN_FLAGS_MASK = FLAG_BITPACK_RICE | FLAG_NOTE_TAG;

export type ProtocolRevision = 1 | 2;

export const enum RecordKind {
  CALIBRATION_ANCHOR = 1,
  SLEW_SECTOR_SWEEP = 2,
  STRIDE_RELOCATION = 3,
  TRIM_CORRECTION = 4,
  PASS_SEAL_DIGEST = 5,
}

export type CodecFaultCode =
  | "BAD_SYNC_MAGIC" | "REVISION_MAGIC_MISMATCH" | "UNKNOWN_RECORD_KIND"
  | "HEADER_RESERVED_FLAGS" | "V1_ILLEGAL_EXTENSION_FLAG" | "HEADER_IDENTITY_INVALID"
  | "DECLARED_UNITS_OUT_OF_RANGE" | "PAYLOAD_LENGTH_OUT_OF_RANGE" | "HEADER_CRC16_MISMATCH"
  | "FRAME_TRUNCATED" | "FRAME_CRC32_MISMATCH" | "INNER_BITSTREAM_TRUNCATED"
  | "INNER_BITSTREAM_UNARY_OVERFLOW" | "INNER_BITSTREAM_DIRTY_PADDING" | "INNER_BITSTREAM_TRAILING_BYTES"
  | "INNER_BITSTREAM_RICE_PARAM_OOB" | "INNER_BITSTREAM_SECTOR_OOB" | "INNER_BITSTREAM_RUN_ORDER"
  | "DECLARED_UNITS_MISMATCH" | "PAYLOAD_VALUE_OUT_OF_RANGE" | "INVALID_UTF8_NOTE_TAG"
  | "PRECISION_LOSS_DOWNGRADE" | "SESSION_MEMORY_BUDGET_EXCEEDED" | "RESYNC_BUDGET_EXCEEDED";

export class CodecFaultError extends Error {
  public readonly faultCode: CodecFaultCode;
  public readonly byteOffset: number;
  public readonly bitOffset: number;
  public constructor(faultCode: CodecFaultCode, message: string, byteOffset = 0, bitOffset = 0) {
    super(message);
    this.name = "CodecFaultError";
    this.faultCode = faultCode;
    this.byteOffset = byteOffset;
    this.bitOffset = bitOffset;
  }
}

export interface CalibrationAnchorPayload {
  readonly kind: RecordKind.CALIBRATION_ANCHOR;
  readonly anchorEpoch: number; readonly scalePermille: number; readonly zeroOffsetKg: number;
  readonly maxSectorLoadKg: number; readonly maxCrestSettleUm: number; readonly noteTag?: string;
}

export interface SectorCell {
  readonly sectorIndex: number; readonly rawDischargeKg: number;
  readonly inclinationMdeg: number; readonly driveTorqueNm: number; readonly crestSettleUm: number;
}

export interface SlewSectorSweepPayload {
  readonly kind: RecordKind.SLEW_SECTOR_SWEEP;
  readonly sweepDurationSec: number; readonly cells: readonly SectorCell[]; readonly noteTag?: string;
}

export interface StrideRelocationPayload {
  readonly kind: RecordKind.STRIDE_RELOCATION;
  readonly strideIndex: number; readonly stepDistanceDm: number;
  readonly pivotEastDm: number; readonly pivotNorthDm: number; readonly headingDeg: number; readonly noteTag?: string;
}

export interface TrimCorrectionPayload {
  readonly kind: RecordKind.TRIM_CORRECTION;
  readonly effectiveFromSeq: number; readonly deltaDischargeKg: number;
  readonly deltaSettleUm: number; readonly reasonCode: number; readonly noteTag?: string;
}

export interface PassSealDigestPayload {
  readonly kind: RecordKind.PASS_SEAL_DIGEST;
  readonly firstSweepSeq: number; readonly lastSweepSeq: number; readonly expectedSweepCount: number;
  readonly expectedCalibratedMassKg: number; readonly expectedPeakTorqueNm: number;
  readonly activeSectorMaskLo: number; readonly activeSectorMaskMid: number; readonly activeSectorMaskHi: number;
  readonly noteTag?: string;
}

export type TelemetryPayload =
  | CalibrationAnchorPayload | SlewSectorSweepPayload
  | StrideRelocationPayload | TrimCorrectionPayload | PassSealDigestPayload;

export interface TelemetryRecordInput {
  readonly revision: ProtocolRevision; readonly rigId: number;
  readonly passId: number; readonly recordSeq: number; readonly payload: TelemetryPayload;
}

export interface DecodedTelemetryFrame {
  readonly revision: ProtocolRevision; readonly kind: RecordKind; readonly flags: number;
  readonly rigId: number; readonly passId: number; readonly recordSeq: number;
  readonly declaredLogicalUnits: number; readonly payloadByteLength: number;
  readonly headerCrc16: number; readonly frameCrc32: number;
  readonly startOffset: number; readonly endOffset: number;
  readonly rawBytes: Buffer; readonly rawSha256: string; readonly semanticDigest: string;
  readonly payload: TelemetryPayload;
}

export interface CorruptSpan {
  readonly startOffset: number; readonly endOffset: number; readonly byteLength: number;
  readonly faultCode: CodecFaultCode; readonly detail: string; readonly rawSha256: string;
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let bit = 0; bit < 8; bit += 1) c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) >>> 0 : c >>> 1;
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc16Modbus(buf: Uint8Array, offset = 0, length = buf.length - offset): number {
  let crc = 0xffff;
  for (let i = offset, end = offset + length; i < end; i += 1) {
    crc ^= buf[i] ?? 0;
    for (let b = 0; b < 8; b += 1) crc = (crc & 1) !== 0 ? ((crc >>> 1) ^ 0xa001) & 0xffff : (crc >>> 1) & 0xffff;
  }
  return crc & 0xffff;
}

export function crc32Ieee(buf: Uint8Array, offset = 0, length = buf.length - offset): number {
  let crc = 0xffffffff;
  for (let i = offset, end = offset + length; i < end; i += 1) {
    crc = ((CRC32_TABLE[(crc ^ (buf[i] ?? 0)) & 0xff] ?? 0) ^ (crc >>> 8)) >>> 0;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export const sha256Hex = (input: Uint8Array | string): string => createHash("sha256").update(input).digest("hex");

export function encodeStrictUtf8Tag(tag: string, byteOffset = 0): Buffer {
  if (tag.length === 0) throw new CodecFaultError("INVALID_UTF8_NOTE_TAG", "备注标签不得为空字符串", byteOffset);
  for (let i = 0; i < tag.length; i += 1) {
    const code = tag.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || (code >= 0xd800 && code <= 0xdfff)) {
      const next = tag.charCodeAt(i + 1);
      if (code >= 0xd800 && code <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) { i += 1; continue; }
      throw new CodecFaultError("INVALID_UTF8_NOTE_TAG", "备注标签含控制字符或孤立代理项", byteOffset);
    }
  }
  const encoded = Buffer.from(tag, "utf8");
  if (encoded.length === 0 || encoded.length > MAX_NOTE_TAG_BYTES) {
    throw new CodecFaultError("INVALID_UTF8_NOTE_TAG", "备注标签字节长度超出上限", byteOffset);
  }
  return encoded;
}

export function decodeStrictUtf8Tag(bytes: Uint8Array, byteOffset = 0): string {
  if (bytes.length === 0 || bytes.length > MAX_NOTE_TAG_BYTES) throw new CodecFaultError("INVALID_UTF8_NOTE_TAG", "备注标签字节长度非法", byteOffset);
  let decoded: string;
  try {
    decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new CodecFaultError("INVALID_UTF8_NOTE_TAG", "备注标签不是合法 UTF-8 字节序列", byteOffset);
  }
  for (let i = 0; i < decoded.length; i += 1) {
    const code = decoded.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) throw new CodecFaultError("INVALID_UTF8_NOTE_TAG", "备注标签包含非法控制字符", byteOffset);
  }
  return decoded;
}

export function computeSectorMaskTriple(sectors: readonly number[]): { readonly lo: number; readonly mid: number; readonly hi: number } {
  let lo = 0, mid = 0, hi = 0;
  for (const s of sectors) {
    if (!Number.isInteger(s) || s < 0 || s >= TOTAL_SECTORS) throw new CodecFaultError("INNER_BITSTREAM_SECTOR_OOB", `扇区索引越界: ${s}`);
    if (s < 32) lo = (lo | ((1 << s) >>> 0)) >>> 0;
    else if (s < 64) mid = (mid | ((1 << (s - 32)) >>> 0)) >>> 0;
    else hi = (hi | (1 << (s - 64))) & 0xff;
  }
  return { lo, mid, hi };
}

function assertIntInRange(value: number, min: number, max: number, field: string, byteOffset: number): void {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new CodecFaultError("PAYLOAD_VALUE_OUT_OF_RANGE", `字段 ${field}=${value} 超出有效范围 [${min}, ${max}]`, byteOffset);
  }
}

export function validatePayloadSemantics(payload: TelemetryPayload, recordSeq: number, byteOffset = 0): void {
  if (payload.noteTag !== undefined) encodeStrictUtf8Tag(payload.noteTag, byteOffset);
  switch (payload.kind) {
    case RecordKind.CALIBRATION_ANCHOR:
      assertIntInRange(payload.anchorEpoch, 1, 65535, "anchorEpoch", byteOffset);
      assertIntInRange(payload.scalePermille, 500, 1500, "scalePermille", byteOffset);
      assertIntInRange(payload.zeroOffsetKg, -5000, 5000, "zeroOffsetKg", byteOffset);
      assertIntInRange(payload.maxSectorLoadKg, 1000, 50_000_000, "maxSectorLoadKg", byteOffset);
      assertIntInRange(payload.maxCrestSettleUm, 1000, 2_000_000, "maxCrestSettleUm", byteOffset);
      return;
    case RecordKind.SLEW_SECTOR_SWEEP: {
      assertIntInRange(payload.sweepDurationSec, 1, 3600, "sweepDurationSec", byteOffset);
      if (payload.cells.length < 1 || payload.cells.length > TOTAL_SECTORS) {
        throw new CodecFaultError("DECLARED_UNITS_OUT_OF_RANGE", "活跃扇区数量必须介于 1 至 72 之间", byteOffset);
      }
      let prevSector = -1;
      for (const cell of payload.cells) {
        if (!Number.isInteger(cell.sectorIndex) || cell.sectorIndex < 0 || cell.sectorIndex >= TOTAL_SECTORS) {
          throw new CodecFaultError("INNER_BITSTREAM_SECTOR_OOB", `扇区索引越界: ${cell.sectorIndex}`, byteOffset);
        }
        if (cell.sectorIndex <= prevSector) throw new CodecFaultError("INNER_BITSTREAM_RUN_ORDER", "扇区必须严格单调递增", byteOffset);
        prevSector = cell.sectorIndex;
        assertIntInRange(cell.rawDischargeKg, 0, 2_000_000, "rawDischargeKg", byteOffset);
        assertIntInRange(cell.inclinationMdeg, -15000, 25000, "inclinationMdeg", byteOffset);
        assertIntInRange(cell.driveTorqueNm, 0, 5_000_000, "driveTorqueNm", byteOffset);
        assertIntInRange(cell.crestSettleUm, 0, 2_000_000, "crestSettleUm", byteOffset);
      }
      return;
    }
    case RecordKind.STRIDE_RELOCATION:
      assertIntInRange(payload.strideIndex, 1, 65535, "strideIndex", byteOffset);
      assertIntInRange(payload.stepDistanceDm, 1, 5000, "stepDistanceDm", byteOffset);
      assertIntInRange(payload.pivotEastDm, -1_000_000, 1_000_000, "pivotEastDm", byteOffset);
      assertIntInRange(payload.pivotNorthDm, -1_000_000, 1_000_000, "pivotNorthDm", byteOffset);
      assertIntInRange(payload.headingDeg, 0, 359, "headingDeg", byteOffset);
      return;
    case RecordKind.TRIM_CORRECTION:
      assertIntInRange(payload.effectiveFromSeq, 1, 0x7fffffff, "effectiveFromSeq", byteOffset);
      if (payload.effectiveFromSeq >= recordSeq) throw new CodecFaultError("PAYLOAD_VALUE_OUT_OF_RANGE", "订正生效起始序号必须早于当前帧", byteOffset);
      assertIntInRange(payload.deltaDischargeKg, -50_000, 50_000, "deltaDischargeKg", byteOffset);
      assertIntInRange(payload.deltaSettleUm, -100_000, 100_000, "deltaSettleUm", byteOffset);
      assertIntInRange(payload.reasonCode, 1, 15, "reasonCode", byteOffset);
      return;
    case RecordKind.PASS_SEAL_DIGEST:
      assertIntInRange(payload.firstSweepSeq, 1, 0x7fffffff, "firstSweepSeq", byteOffset);
      assertIntInRange(payload.lastSweepSeq, payload.firstSweepSeq, 0x7fffffff, "lastSweepSeq", byteOffset);
      if (payload.lastSweepSeq >= recordSeq) throw new CodecFaultError("PAYLOAD_VALUE_OUT_OF_RANGE", "封签截止序号必须早于封签帧", byteOffset);
      assertIntInRange(payload.expectedSweepCount, 1, 10000, "expectedSweepCount", byteOffset);
      assertIntInRange(payload.expectedCalibratedMassKg, 0, 0xffffffff, "expectedCalibratedMassKg", byteOffset);
      assertIntInRange(payload.expectedPeakTorqueNm, 0, 5_000_000, "expectedPeakTorqueNm", byteOffset);
      assertIntInRange(payload.activeSectorMaskLo, 0, 0xffffffff, "activeSectorMaskLo", byteOffset);
      assertIntInRange(payload.activeSectorMaskMid, 0, 0xffffffff, "activeSectorMaskMid", byteOffset);
      assertIntInRange(payload.activeSectorMaskHi, 0, 0xff, "activeSectorMaskHi", byteOffset);
      return;
  }
}
