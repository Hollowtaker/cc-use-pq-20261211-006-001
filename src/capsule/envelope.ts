import { decodeRecordPayload, encodeRecordPayload } from "../bitpack/riceSectorCodec.js";
import {
  CodecFaultError, crc16Modbus, crc32Ieee, DecodedTelemetryFrame, HEADER_BYTE_LENGTH,
  KNOWN_FLAGS_MASK, MAGIC_SBR1, MAGIC_SBR2, MAX_PAYLOAD_BYTES, ProtocolRevision,
  RecordKind, sha256Hex, TelemetryPayload, TelemetryRecordInput, TOTAL_SECTORS, TRAILER_BYTE_LENGTH,
} from "../types/contracts.js";

export interface ParsedFrameHeader {
  readonly magic: number; readonly revision: ProtocolRevision; readonly kind: RecordKind;
  readonly flags: number; readonly rigId: number; readonly passId: number; readonly recordSeq: number;
  readonly declaredLogicalUnits: number; readonly payloadByteLength: number;
  readonly headerCrc16: number; readonly totalFrameLength: number;
}

const isKnownRecordKind = (rawKind: number): rawKind is RecordKind =>
  rawKind >= RecordKind.CALIBRATION_ANCHOR && rawKind <= RecordKind.PASS_SEAL_DIGEST;

export function computeSemanticDigest(
  rigId: number, passId: number, recordSeq: number, payload: TelemetryPayload, includeNoteTag = false,
): string {
  const base: Record<string, unknown> = { rigId, passId, recordSeq, kind: payload.kind };
  if (includeNoteTag && payload.noteTag !== undefined) base["noteTag"] = payload.noteTag;
  switch (payload.kind) {
    case RecordKind.CALIBRATION_ANCHOR:
      Object.assign(base, {
        anchorEpoch: payload.anchorEpoch, scalePermille: payload.scalePermille, zeroOffsetKg: payload.zeroOffsetKg,
        maxSectorLoadKg: payload.maxSectorLoadKg, maxCrestSettleUm: payload.maxCrestSettleUm,
      });
      break;
    case RecordKind.SLEW_SECTOR_SWEEP:
      base["sweepDurationSec"] = payload.sweepDurationSec;
      base["cells"] = payload.cells.map((c) => [c.sectorIndex, c.rawDischargeKg, c.inclinationMdeg, c.driveTorqueNm, c.crestSettleUm]);
      break;
    case RecordKind.STRIDE_RELOCATION:
      Object.assign(base, {
        strideIndex: payload.strideIndex, stepDistanceDm: payload.stepDistanceDm,
        pivotEastDm: payload.pivotEastDm, pivotNorthDm: payload.pivotNorthDm, headingDeg: payload.headingDeg,
      });
      break;
    case RecordKind.TRIM_CORRECTION:
      Object.assign(base, {
        effectiveFromSeq: payload.effectiveFromSeq, deltaDischargeKg: payload.deltaDischargeKg,
        deltaSettleUm: payload.deltaSettleUm, reasonCode: payload.reasonCode,
      });
      break;
    case RecordKind.PASS_SEAL_DIGEST:
      Object.assign(base, {
        firstSweepSeq: payload.firstSweepSeq, lastSweepSeq: payload.lastSweepSeq,
        expectedSweepCount: payload.expectedSweepCount, expectedCalibratedMassKg: payload.expectedCalibratedMassKg,
        expectedPeakTorqueNm: payload.expectedPeakTorqueNm, activeSectorMaskLo: payload.activeSectorMaskLo >>> 0,
        activeSectorMaskMid: payload.activeSectorMaskMid >>> 0, activeSectorMaskHi: payload.activeSectorMaskHi & 0xff,
      });
      break;
  }
  return sha256Hex(JSON.stringify(base));
}

export function encodeTelemetryFrame(input: TelemetryRecordInput): Buffer {
  if (!Number.isInteger(input.rigId) || input.rigId < 1 || input.rigId > 65535) throw new CodecFaultError("HEADER_IDENTITY_INVALID", `无效机组号: ${input.rigId}`);
  if (!Number.isInteger(input.passId) || input.passId < 1 || input.passId > 65535) throw new CodecFaultError("HEADER_IDENTITY_INVALID", `无效趟次号: ${input.passId}`);
  if (!Number.isInteger(input.recordSeq) || input.recordSeq < 1 || input.recordSeq > 0x7fffffff) throw new CodecFaultError("HEADER_IDENTITY_INVALID", `无效序号: ${input.recordSeq}`);
  const encodedPayload = encodeRecordPayload(input.revision, input.payload, input.recordSeq);
  if (encodedPayload.bytes.length < 1 || encodedPayload.bytes.length > MAX_PAYLOAD_BYTES) {
    throw new CodecFaultError("PAYLOAD_LENGTH_OUT_OF_RANGE", `载荷长度越界: ${encodedPayload.bytes.length}`);
  }
  const frame = Buffer.alloc(HEADER_BYTE_LENGTH + encodedPayload.bytes.length + TRAILER_BYTE_LENGTH);
  frame.writeUInt32BE((input.revision === 1 ? MAGIC_SBR1 : MAGIC_SBR2) >>> 0, 0);
  frame.writeUInt8(input.revision, 4); frame.writeUInt8(input.payload.kind, 5);
  frame.writeUInt8(encodedPayload.flags, 6); frame.writeUInt8(0, 7);
  frame.writeUInt16BE(input.rigId, 8); frame.writeUInt16BE(input.passId, 10); frame.writeUInt32BE(input.recordSeq, 12);
  frame.writeUInt16BE(encodedPayload.declaredLogicalUnits, 16); frame.writeUInt16BE(encodedPayload.bytes.length, 18);
  frame.writeUInt16BE(crc16Modbus(frame, 0, 20), 20);
  encodedPayload.bytes.copy(frame, HEADER_BYTE_LENGTH);
  frame.writeUInt32BE(crc32Ieee(frame, 0, HEADER_BYTE_LENGTH + encodedPayload.bytes.length) >>> 0, HEADER_BYTE_LENGTH + encodedPayload.bytes.length);
  return frame;
}

export const encodeTelemetryArchive = (records: readonly TelemetryRecordInput[]): Buffer =>
  Buffer.concat(records.map((record) => encodeTelemetryFrame(record)));

export function isSyncMagicPrefix(buf: Uint8Array, offset: number): boolean {
  if (offset + 4 > buf.length) return false;
  return buf[offset] === 0x53 && buf[offset + 1] === 0x42 && buf[offset + 2] === 0x58 && (buf[offset + 3] === 0xa5 || buf[offset + 3] === 0xb6);
}

export function parseFrameHeader(buf: Uint8Array, offset = 0, streamBaseOffset = 0): ParsedFrameHeader {
  const absOffset = streamBaseOffset + offset;
  if (offset + HEADER_BYTE_LENGTH > buf.length) throw new CodecFaultError("FRAME_TRUNCATED", "输入字节不足 22 字节完整帧头", absOffset);
  const view = Buffer.from(buf.buffer, buf.byteOffset + offset, HEADER_BYTE_LENGTH);
  const magic = view.readUInt32BE(0);
  if (magic !== MAGIC_SBR1 && magic !== MAGIC_SBR2) throw new CodecFaultError("BAD_SYNC_MAGIC", "帧头同步魔数错误", absOffset);
  const actualHeaderCrc = view.readUInt16BE(20);
  if (actualHeaderCrc !== crc16Modbus(buf, offset, 20)) throw new CodecFaultError("HEADER_CRC16_MISMATCH", "帧头 CRC16 校验失败", absOffset);
  const rawRevision = view.readUInt8(4);
  const expectedRevision: ProtocolRevision = magic === MAGIC_SBR1 ? 1 : 2;
  if (rawRevision !== expectedRevision) throw new CodecFaultError("REVISION_MAGIC_MISMATCH", `版本号 ${rawRevision} 与同步魔数不符`, absOffset);
  const rawKind = view.readUInt8(5);
  if (!isKnownRecordKind(rawKind)) throw new CodecFaultError("UNKNOWN_RECORD_KIND", `未知记录类型编码: ${rawKind}`, absOffset);
  const flags = view.readUInt8(6);
  if ((flags & ~KNOWN_FLAGS_MASK) !== 0 || view.readUInt8(7) !== 0) throw new CodecFaultError("HEADER_RESERVED_FLAGS", "保留标志位含脏比特", absOffset);
  if (expectedRevision === 1 && flags !== 0) throw new CodecFaultError("V1_ILLEGAL_EXTENSION_FLAG", "v1 定长帧禁止置位扩展标志", absOffset);
  const rigId = view.readUInt16BE(8), passId = view.readUInt16BE(10), recordSeq = view.readUInt32BE(12);
  if (rigId === 0 || passId === 0 || recordSeq === 0 || recordSeq > 0x7fffffff) throw new CodecFaultError("HEADER_IDENTITY_INVALID", "机组、趟次或序号非法", absOffset);
  const declaredLogicalUnits = view.readUInt16BE(16);
  const maxUnits = rawKind === RecordKind.SLEW_SECTOR_SWEEP ? TOTAL_SECTORS : 1;
  if (declaredLogicalUnits < 1 || declaredLogicalUnits > maxUnits) throw new CodecFaultError("DECLARED_UNITS_OUT_OF_RANGE", "声明逻辑单元越界", absOffset);
  const payloadByteLength = view.readUInt16BE(18);
  if (payloadByteLength < 1 || payloadByteLength > MAX_PAYLOAD_BYTES) throw new CodecFaultError("PAYLOAD_LENGTH_OUT_OF_RANGE", "声明载荷长度越界", absOffset);
  return {
    magic, revision: expectedRevision, kind: rawKind, flags, rigId, passId, recordSeq,
    declaredLogicalUnits, payloadByteLength, headerCrc16: actualHeaderCrc,
    totalFrameLength: HEADER_BYTE_LENGTH + payloadByteLength + TRAILER_BYTE_LENGTH,
  };
}

export function decodeSingleFrameAt(buf: Uint8Array, offset = 0, streamBaseOffset = 0): DecodedTelemetryFrame {
  const absStart = streamBaseOffset + offset;
  const header = parseFrameHeader(buf, offset, streamBaseOffset);
  if (offset + header.totalFrameLength > buf.length) throw new CodecFaultError("FRAME_TRUNCATED", "帧体或尾部校验截断", absStart);
  const trailerOffset = offset + HEADER_BYTE_LENGTH + header.payloadByteLength;
  const actualCrc32 = Buffer.from(buf.buffer, buf.byteOffset + trailerOffset, TRAILER_BYTE_LENGTH).readUInt32BE(0);
  if (actualCrc32 !== crc32Ieee(buf, offset, HEADER_BYTE_LENGTH + header.payloadByteLength)) {
    throw new CodecFaultError("FRAME_CRC32_MISMATCH", "整帧 CRC32 校验失败", absStart);
  }
  const payloadSlice = buf.subarray(offset + HEADER_BYTE_LENGTH, offset + HEADER_BYTE_LENGTH + header.payloadByteLength);
  const payload = decodeRecordPayload(header.revision, header.kind, header.flags, payloadSlice, header.declaredLogicalUnits, header.recordSeq, absStart + HEADER_BYTE_LENGTH);
  const rawBytes = Buffer.from(buf.subarray(offset, offset + header.totalFrameLength));
  return {
    revision: header.revision, kind: header.kind, flags: header.flags, rigId: header.rigId, passId: header.passId,
    recordSeq: header.recordSeq, declaredLogicalUnits: header.declaredLogicalUnits, payloadByteLength: header.payloadByteLength,
    headerCrc16: header.headerCrc16, frameCrc32: actualCrc32, startOffset: absStart, endOffset: absStart + header.totalFrameLength,
    rawBytes, rawSha256: sha256Hex(rawBytes), semanticDigest: computeSemanticDigest(header.rigId, header.passId, header.recordSeq, payload), payload,
  };
}
