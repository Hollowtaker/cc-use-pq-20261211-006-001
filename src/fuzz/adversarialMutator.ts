import { BitWriter } from "../bitpack/bitcursor.js";
import { encodeTelemetryArchive, encodeTelemetryFrame } from "../capsule/envelope.js";
import { scanChunkedBuffers, scanTelemetryBuffer, StreamScanResult } from "../capsule/streamScanner.js";
import { CapsuleTranscoder } from "../capsule/transcoder.js";
import {
  CodecFaultCode, computeSectorMaskTriple, crc16Modbus, crc32Ieee, FLAG_BITPACK_RICE,
  HEADER_BYTE_LENGTH, MAGIC_SBR2, MAX_UNARY_QUOTIENT, ProtocolRevision, RecordKind,
  SectorCell, TelemetryRecordInput, TRAILER_BYTE_LENGTH,
} from "../types/contracts.js";

export class Mulberry32Rng {
  private state: number;
  public constructor(seed: number) { this.state = seed >>> 0; }
  public nextUint32(): number {
    let t = (this.state += 0x6d2b79f5) >>> 0;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (t ^ (t >>> 14)) >>> 0;
  }
  public nextInt(minInclusive: number, maxInclusive: number): number {
    return minInclusive + (this.nextUint32() % (maxInclusive - minInclusive + 1));
  }
  public nextBytes(length: number): Buffer {
    const buf = Buffer.alloc(length);
    for (let i = 0; i < length; i += 1) buf[i] = this.nextUint32() & 0xff;
    return buf;
  }
}

export interface SyntheticPassBuildOptions {
  readonly revision: ProtocolRevision; readonly rigId: number; readonly passId: number;
  readonly startSeq?: number; readonly scalePermille?: number; readonly zeroOffsetKg?: number;
  readonly maxSectorLoadKg?: number; readonly maxCrestSettleUm?: number;
  readonly includeTrim?: boolean; readonly fineSubGridPrecision?: boolean;
}

export function buildSyntheticSealedPassRecords(options: SyntheticPassBuildOptions): TelemetryRecordInput[] {
  const { revision, rigId, passId } = options;
  let seq = options.startSeq ?? 1;
  const scalePermille = options.scalePermille ?? 1000, zeroOffsetKg = options.zeroOffsetKg ?? 0;
  const maxSectorLoadKg = options.maxSectorLoadKg ?? 450_000, maxCrestSettleUm = options.maxCrestSettleUm ?? 180_000;
  const fineBonus = revision === 2 && (options.fineSubGridPrecision ?? false) ? 35 : 0;

  const records: TelemetryRecordInput[] = [{
    revision, rigId, passId, recordSeq: seq++,
    payload: {
      kind: RecordKind.CALIBRATION_ANCHOR, anchorEpoch: 10 + passId, scalePermille, zeroOffsetKg,
      maxSectorLoadKg, maxCrestSettleUm, ...(revision === 2 ? { noteTag: `rig-${rigId}-cal` } : {}),
    },
  }];
  const firstSweepSeq = seq;
  const sweepSpecs: ReadonlyArray<readonly SectorCell[]> = [
    [
      { sectorIndex: 4, rawDischargeKg: 52_000 + fineBonus, inclinationMdeg: 2_400, driveTorqueNm: 910_000, crestSettleUm: 24_000 },
      { sectorIndex: 5, rawDischargeKg: 54_500 + fineBonus, inclinationMdeg: 2_500, driveTorqueNm: 940_000, crestSettleUm: 25_200 },
      { sectorIndex: 6, rawDischargeKg: 51_200, inclinationMdeg: 2_300, driveTorqueNm: 895_000, crestSettleUm: 23_800 },
    ],
    [
      { sectorIndex: 18, rawDischargeKg: 48_000, inclinationMdeg: 1_900, driveTorqueNm: 870_000, crestSettleUm: 21_500 },
      { sectorIndex: 19, rawDischargeKg: 49_600, inclinationMdeg: 2_000, driveTorqueNm: 980_000, crestSettleUm: 22_100 },
    ],
  ];
  for (const cells of sweepSpecs) {
    records.push({ revision, rigId, passId, recordSeq: seq++, payload: { kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 45, cells } });
  }
  const lastSweepSeq = seq - 1;
  const trimDeltaKg = options.includeTrim ? -400 : 0, trimDeltaSettleUm = options.includeTrim ? -500 : 0;
  if (options.includeTrim) {
    records.push({
      revision, rigId, passId, recordSeq: seq++,
      payload: { kind: RecordKind.TRIM_CORRECTION, effectiveFromSeq: firstSweepSeq, deltaDischargeKg: trimDeltaKg, deltaSettleUm: trimDeltaSettleUm, reasonCode: 2 },
    });
  }
  let totalCalibratedMassKg = 0, peakTorqueNm = 0;
  const activeSectorSet = new Set<number>();
  for (const cells of sweepSpecs) {
    for (const c of cells) {
      activeSectorSet.add(c.sectorIndex);
      totalCalibratedMassKg += Math.round((Math.max(0, c.rawDischargeKg + zeroOffsetKg + trimDeltaKg) * scalePermille) / 1000);
      if (c.driveTorqueNm > peakTorqueNm) peakTorqueNm = c.driveTorqueNm;
    }
  }
  const mask = computeSectorMaskTriple([...activeSectorSet]);
  records.push({
    revision, rigId, passId, recordSeq: seq,
    payload: {
      kind: RecordKind.PASS_SEAL_DIGEST, firstSweepSeq, lastSweepSeq, expectedSweepCount: sweepSpecs.length,
      expectedCalibratedMassKg: totalCalibratedMassKg, expectedPeakTorqueNm: peakTorqueNm,
      activeSectorMaskLo: mask.lo, activeSectorMaskMid: mask.mid, activeSectorMaskHi: mask.hi,
    },
  });
  return records;
}

export function sealArbitrarySbr2Payload(
  kind: RecordKind, declaredUnits: number, payloadBytes: Uint8Array, flags = FLAG_BITPACK_RICE, rigId = 1, passId = 1, recordSeq = 2,
): Buffer {
  const frame = Buffer.alloc(HEADER_BYTE_LENGTH + payloadBytes.length + TRAILER_BYTE_LENGTH);
  frame.writeUInt32BE(MAGIC_SBR2 >>> 0, 0);
  frame.writeUInt8(2, 4); frame.writeUInt8(kind, 5); frame.writeUInt8(flags, 6); frame.writeUInt8(0, 7);
  frame.writeUInt16BE(rigId, 8); frame.writeUInt16BE(passId, 10); frame.writeUInt32BE(recordSeq, 12);
  frame.writeUInt16BE(declaredUnits, 16); frame.writeUInt16BE(payloadBytes.length, 18);
  frame.writeUInt16BE(crc16Modbus(frame, 0, 20), 20);
  Buffer.from(payloadBytes).copy(frame, HEADER_BYTE_LENGTH);
  frame.writeUInt32BE(crc32Ieee(frame, 0, HEADER_BYTE_LENGTH + payloadBytes.length) >>> 0, HEADER_BYTE_LENGTH + payloadBytes.length);
  return frame;
}

export function craftUnaryOverflowBombFrame(): Buffer {
  const writer = new BitWriter();
  writer.writeBits(30, 12); writer.writeBits(1, 7); writer.writeBits(0, 7); writer.writeBits(1, 7); writer.writeBits(2, 5);
  for (let i = 0; i < MAX_UNARY_QUOTIENT + 12; i += 1) writer.writeBit(1);
  writer.writeBit(0); writer.writeBits(0, 2);
  return sealArbitrarySbr2Payload(RecordKind.SLEW_SECTOR_SWEEP, 1, writer.toBuffer());
}

export function craftSectorOutOfBoundsFrame(): Buffer {
  const writer = new BitWriter();
  writer.writeBits(30, 12); writer.writeBits(1, 7); writer.writeBits(70, 7); writer.writeBits(5, 7);
  return sealArbitrarySbr2Payload(RecordKind.SLEW_SECTOR_SWEEP, 5, writer.toBuffer());
}

export function craftDirtyPaddingFrame(): Buffer {
  const validFrame = encodeTelemetryFrame({
    revision: 2, rigId: 1, passId: 1, recordSeq: 1,
    payload: { kind: RecordKind.CALIBRATION_ANCHOR, anchorEpoch: 1, scalePermille: 1000, zeroOffsetKg: 0, maxSectorLoadKg: 500_000, maxCrestSettleUm: 150_000 },
  });
  const payloadCopy = Buffer.from(validFrame.subarray(HEADER_BYTE_LENGTH, HEADER_BYTE_LENGTH + validFrame.readUInt16BE(18)));
  const lastIdx = payloadCopy.length - 1;
  payloadCopy[lastIdx] = ((payloadCopy[lastIdx] ?? 0) | 0x01) & 0xff;
  return sealArbitrarySbr2Payload(RecordKind.CALIBRATION_ANCHOR, 1, payloadCopy);
}

export function craftOversizedHeaderBomb(): Buffer {
  const hdr = Buffer.alloc(HEADER_BYTE_LENGTH + 16);
  hdr.writeUInt32BE(MAGIC_SBR2 >>> 0, 0); hdr.writeUInt8(2, 4); hdr.writeUInt8(RecordKind.SLEW_SECTOR_SWEEP, 5);
  hdr.writeUInt8(FLAG_BITPACK_RICE, 6); hdr.writeUInt8(0, 7); hdr.writeUInt16BE(1, 8); hdr.writeUInt16BE(1, 10);
  hdr.writeUInt32BE(2, 12); hdr.writeUInt16BE(4, 16); hdr.writeUInt16BE(62_000, 18);
  hdr.writeUInt16BE(crc16Modbus(hdr, 0, 20), 20);
  return hdr;
}

export function splitIntoChunks(data: Uint8Array, sizes: readonly number[]): Buffer[] {
  const chunks: Buffer[] = [];
  for (let offset = 0, idx = 0; offset < data.length; idx += 1) {
    const step = Math.max(1, sizes[idx % sizes.length] ?? 1);
    chunks.push(Buffer.from(data.subarray(offset, Math.min(data.length, offset + step))));
    offset += step;
  }
  return chunks;
}

function assertSameScanResult(a: StreamScanResult, b: StreamScanResult): boolean {
  if (a.frames.length !== b.frames.length || a.corruptSpans.length !== b.corruptSpans.length) return false;
  for (let i = 0; i < a.frames.length; i += 1) {
    const fa = a.frames[i], fb = b.frames[i];
    if (!fa || !fb || fa.startOffset !== fb.startOffset || fa.endOffset !== fb.endOffset || fa.rawSha256 !== fb.rawSha256 || fa.semanticDigest !== fb.semanticDigest) return false;
  }
  for (let i = 0; i < a.corruptSpans.length; i += 1) {
    const sa = a.corruptSpans[i], sb = b.corruptSpans[i];
    if (!sa || !sb || sa.startOffset !== sb.startOffset || sa.endOffset !== sb.endOffset || sa.faultCode !== sb.faultCode || sa.rawSha256 !== sb.rawSha256) return false;
  }
  return true;
}

export interface FuzzCampaignSummary {
  readonly seed: number; readonly iterations: number; readonly uncaughtExceptions: number;
  readonly sentinelRecoveries: number; readonly chunkEquivalencePasses: number;
  readonly transcodeRoundtripPasses: number; readonly maxObservedDecodedBytes: number;
  readonly faultCodeHistogram: Readonly<Record<string, number>>;
}

export function runDeterministicFuzzCampaign(options: { readonly seed: number; readonly iterations: number }): FuzzCampaignSummary {
  const rng = new Mulberry32Rng(options.seed);
  const transcoder = new CapsuleTranscoder();
  const histogram: Record<string, number> = {};
  let uncaughtExceptions = 0, sentinelRecoveries = 0, chunkEquivalencePasses = 0, transcodeRoundtripPasses = 0, maxObservedDecodedBytes = 0;

  for (let iter = 0; iter < options.iterations; iter += 1) {
    try {
      const rev: ProtocolRevision = iter % 2 === 0 ? 1 : 2;
      const baseRecords = buildSyntheticSealedPassRecords({ revision: rev, rigId: 100 + (iter % 4), passId: 1 + iter, includeTrim: iter % 3 === 0 });
      const validArchive = encodeTelemetryArchive(baseRecords);
      const sentinelSeq = 9000 + iter;
      const sentinelFrame = encodeTelemetryFrame({
        revision: 2, rigId: 77, passId: 88, recordSeq: sentinelSeq,
        payload: {
          kind: RecordKind.STRIDE_RELOCATION, strideIndex: 1 + (iter % 20), stepDistanceDm: 160,
          pivotEastDm: 1200 + iter * 10, pivotNorthDm: -800 + iter * 5, headingDeg: (iter * 15) % 360, noteTag: `sentinel-${iter}`,
        },
      });
      const mode = iter % 6;
      let adversarialCore: Buffer;
      if (mode === 0) adversarialCore = craftUnaryOverflowBombFrame();
      else if (mode === 1) adversarialCore = craftSectorOutOfBoundsFrame();
      else if (mode === 2) adversarialCore = craftDirtyPaddingFrame();
      else if (mode === 3) adversarialCore = craftOversizedHeaderBomb();
      else if (mode === 4) adversarialCore = Buffer.from(validArchive.subarray(0, rng.nextInt(5, validArchive.length - 3)));
      else {
        const mutated = Buffer.from(validArchive);
        for (let f = 0, flips = rng.nextInt(1, 5); f < flips; f += 1) {
          const pos = rng.nextInt(0, mutated.length - 1);
          mutated[pos] = ((mutated[pos] ?? 0) ^ rng.nextInt(1, 255)) & 0xff;
        }
        adversarialCore = mutated;
      }

      const compositeStream = Buffer.concat([adversarialCore, sentinelFrame]);
      const scanOpts = { recover: true, maxResyncSkipBytes: 2048, maxTotalDecodedBytes: 256 * 1024 };
      const fullScan = scanTelemetryBuffer(compositeStream, scanOpts);
      if (fullScan.totalDecodedFrameBytes > maxObservedDecodedBytes) maxObservedDecodedBytes = fullScan.totalDecodedFrameBytes;
      for (const span of fullScan.corruptSpans) {
        const code: CodecFaultCode = span.faultCode;
        histogram[code] = (histogram[code] ?? 0) + 1;
      }
      if (fullScan.frames.some((f) => f.rigId === 77 && f.passId === 88 && f.recordSeq === sentinelSeq)) sentinelRecoveries += 1;

      const randomChunkSizes = Array.from({ length: 11 }, () => rng.nextInt(1, 37));
      const singleByteScan = scanChunkedBuffers(splitIntoChunks(compositeStream, [1]), scanOpts);
      const burstScan = scanChunkedBuffers(splitIntoChunks(compositeStream, randomChunkSizes), scanOpts);
      if (assertSameScanResult(fullScan, singleByteScan) && assertSameScanResult(fullScan, burstScan)) chunkEquivalencePasses += 1;

      if (rev === 1) {
        const up = transcoder.transcodeArchive(validArchive, { targetRevision: 2, attachProvenanceTagOnUpgrade: true });
        const down = transcoder.transcodeArchive(up.outputBuffer, { targetRevision: 1, stripNoteTagOnDowngrade: true });
        if (up.ok && down.ok && down.frameMappings.length === baseRecords.length) transcodeRoundtripPasses += 1;
      } else {
        const re = transcoder.transcodeArchive(validArchive, { targetRevision: 2 });
        if (re.ok && re.frameMappings.length === baseRecords.length) transcodeRoundtripPasses += 1;
      }
    } catch {
      uncaughtExceptions += 1;
    }
  }
  return {
    seed: options.seed, iterations: options.iterations, uncaughtExceptions, sentinelRecoveries,
    chunkEquivalencePasses, transcodeRoundtripPasses, maxObservedDecodedBytes, faultCodeHistogram: histogram,
  };
}
