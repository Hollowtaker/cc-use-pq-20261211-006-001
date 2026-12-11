import { StreamScanResult } from "../capsule/streamScanner.js";
import {
  CalibrationAnchorPayload, CorruptSpan, DecodedTelemetryFrame, PassSealDigestPayload,
  ProtocolRevision, RecordKind, SlewSectorSweepPayload, TrimCorrectionPayload,
} from "../types/contracts.js";

export type FrameDisposition = "PRIMARY_ACCEPTED" | "EXACT_BYTE_REPLAY" | "CROSS_REVISION_EQUIVALENT" | "SEQUENCE_PAYLOAD_CONFLICT";
export type PassAnomalyCode = "UNCALIBRATED_SWEEP" | "TRIM_ON_SEALED_PASS" | "DUPLICATE_DISTINCT_SEAL" | "RETROGRADE_STRIDE_INDEX" | "SWEEP_AFTER_PASS_SEAL";

export interface SplitFrameSegmentEvidence {
  readonly cartridgeId: string;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly rawSha256: string;
}

export interface FrameOccurrenceEvidence {
  readonly cartridgeId: string; readonly startOffset: number; readonly endOffset: number;
  readonly revision: ProtocolRevision; readonly rawSha256: string;
  readonly semanticDigest: string; readonly disposition: FrameDisposition;
  readonly splitSegments?: readonly SplitFrameSegmentEvidence[];
}

export interface PassAnomalyRecord {
  readonly code: PassAnomalyCode; readonly recordSeq: number; readonly cartridgeId: string; readonly detail: string;
}

export interface StoredSweepRecord {
  readonly recordSeq: number; readonly payload: SlewSectorSweepPayload;
  readonly calibration: CalibrationAnchorPayload | undefined; readonly strideIndex: number;
}

export interface StoredTrimRecord {
  readonly recordSeq: number; readonly payload: TrimCorrectionPayload;
}

export interface StoredCorruptExposure {
  readonly cartridgeId: string; readonly span: CorruptSpan;
  readonly precedingSeq: number | undefined; readonly followingSeq: number | undefined;
}

export interface StrideCoordinateSnapshot {
  readonly rigId: number; readonly strideIndex: number; readonly stepDistanceDm: number;
  readonly pivotEastDm: number; readonly pivotNorthDm: number; readonly headingDeg: number;
}

export interface PassLedgerState {
  readonly rigId: number; readonly passId: number; strideIndex: number; quarantinedConflict: boolean;
  readonly conflictSeqs: Set<number>; readonly acceptedSeqs: Map<number, DecodedTelemetryFrame>;
  readonly sweeps: Map<number, StoredSweepRecord>; readonly trims: StoredTrimRecord[];
  sealFrame: { readonly recordSeq: number; readonly payload: PassSealDigestPayload } | undefined;
  readonly anomalies: PassAnomalyRecord[]; readonly corruptExposures: StoredCorruptExposure[];
}

export interface IngestCartridgeSummary {
  readonly cartridgeId: string; readonly acceptedPrimaryCount: number;
  readonly exactReplayCount: number; readonly crossRevisionEquivalentCount: number;
  readonly conflictCount: number; readonly corruptSpanCount: number;
}

/**
 * 换卡接续约束：在待续帧补实之前，登记趟次本身不得放行，
 * 堆存资格可能受待续帧扇区影响的其他趟次同样冻结。
 */
export type ContinuationConstraintStatus = "PENDING" | "ACCEPTED" | "SUSPECT";

export interface ContinuationConstraint {
  readonly registrationId: string;
  readonly rigId: number;
  readonly passId: number;
  readonly affectedSectors: readonly number[];
  status: ContinuationConstraintStatus;
  readonly detail: string;
}

const recordKey = (rigId: number, passId: number, recordSeq: number): string => `${rigId}:${passId}:${recordSeq}`;
const passKey = (rigId: number, passId: number): string => `${rigId}:${passId}`;
const strideKey = (rigId: number, strideIndex: number): string => `${rigId}:${strideIndex}`;

export class BenchKinematicsLedger {
  private readonly occurrencesByRecord = new Map<string, FrameOccurrenceEvidence[]>();
  private readonly primaryFrameByRecord = new Map<string, DecodedTelemetryFrame>();
  private readonly activeCalibrationByRig = new Map<number, CalibrationAnchorPayload>();
  private readonly activeStrideByRig = new Map<number, StrideCoordinateSnapshot>();
  private readonly strideSnapshots = new Map<string, StrideCoordinateSnapshot>();
  private readonly passes = new Map<string, PassLedgerState>();
  private readonly allCorruptSpans: Array<{ readonly cartridgeId: string; readonly span: CorruptSpan }> = [];
  private readonly continuationConstraints = new Map<string, ContinuationConstraint>();

  private exactReplayTotal = 0;
  private crossRevisionEquivalentTotal = 0;
  private conflictTotal = 0;

  public ingestScanResult(cartridgeId: string, scan: StreamScanResult): IngestCartridgeSummary {
    let acceptedPrimaryCount = 0, exactReplayCount = 0, crossRevisionEquivalentCount = 0, conflictCount = 0;
    for (const span of scan.corruptSpans) this.allCorruptSpans.push({ cartridgeId, span });
    for (const frame of scan.frames) {
      const disposition = this.classifyAndRecordOccurrence(cartridgeId, frame);
      if (disposition === "EXACT_BYTE_REPLAY") { exactReplayCount += 1; this.exactReplayTotal += 1; }
      else if (disposition === "CROSS_REVISION_EQUIVALENT") { crossRevisionEquivalentCount += 1; this.crossRevisionEquivalentTotal += 1; }
      else if (disposition === "SEQUENCE_PAYLOAD_CONFLICT") {
        conflictCount += 1; this.conflictTotal += 1;
        const pass = this.ensurePassState(frame.rigId, frame.passId);
        pass.quarantinedConflict = true; pass.conflictSeqs.add(frame.recordSeq);
      } else {
        acceptedPrimaryCount += 1;
        this.applyAcceptedFrame(cartridgeId, frame);
      }
    }
    this.linkCorruptSpansToPasses(cartridgeId, scan.frames, scan.corruptSpans);
    return { cartridgeId, acceptedPrimaryCount, exactReplayCount, crossRevisionEquivalentCount, conflictCount, corruptSpanCount: scan.corruptSpans.length };
  }

  public getPassStates(): readonly PassLedgerState[] {
    return [...this.passes.values()].sort((a, b) => (a.rigId !== b.rigId ? a.rigId - b.rigId : a.passId - b.passId));
  }
  public getPassState(rigId: number, passId: number): PassLedgerState | undefined { return this.passes.get(passKey(rigId, passId)); }
  public getStrideSnapshot(rigId: number, strideIndex: number): StrideCoordinateSnapshot {
    return this.strideSnapshots.get(strideKey(rigId, strideIndex)) ?? { rigId, strideIndex, stepDistanceDm: 0, pivotEastDm: 0, pivotNorthDm: 0, headingDeg: 0 };
  }
  public getRecordOccurrences(rigId: number, passId: number, recordSeq: number): readonly FrameOccurrenceEvidence[] {
    return this.occurrencesByRecord.get(recordKey(rigId, passId, recordSeq)) ?? [];
  }
  public getAllCorruptSpans(): ReadonlyArray<{ readonly cartridgeId: string; readonly span: CorruptSpan }> { return this.allCorruptSpans; }
  public getDeduplicationCounters(): { readonly exactReplayTotal: number; readonly crossRevisionEquivalentTotal: number; readonly conflictTotal: number } {
    return { exactReplayTotal: this.exactReplayTotal, crossRevisionEquivalentTotal: this.crossRevisionEquivalentTotal, conflictTotal: this.conflictTotal };
  }

  /**
   * 登记或更新一条换卡接续约束。同一登记编号重复送达时保持幂等：
   * 已被判定为可疑的接续不会被后续送达自动翻案。
   */
  public registerContinuationConstraint(constraint: ContinuationConstraint): void {
    const key = constraint.registrationId;
    const existing = this.continuationConstraints.get(key);
    if (existing === undefined) {
      this.continuationConstraints.set(key, { ...constraint, affectedSectors: [...constraint.affectedSectors] });
      return;
    }
    if (existing.status === "SUSPECT") return;
    if (existing.rigId !== constraint.rigId || existing.passId !== constraint.passId) {
      throw new Error(`换卡登记 ${key} 的机组/趟次范围与既有约束不一致`);
    }
    existing.status = constraint.status;
  }

  public getContinuationConstraints(): readonly ContinuationConstraint[] {
    return [...this.continuationConstraints.values()];
  }

  public getContinuationConstraint(registrationId: string): ContinuationConstraint | undefined {
    return this.continuationConstraints.get(registrationId);
  }

  /**
   * 入账一条由两张卡待续字节重构出的完整帧。证据同时保留虚拟相接流与两张原卡上的物理片段坐标。
   * 返回与常规收录一致的处置分类，使重复送达仍只入账一次。
   */
  public ingestReconstructedFrame(
    frame: DecodedTelemetryFrame,
    frontCartridgeId: string,
    splitSegments: readonly SplitFrameSegmentEvidence[],
  ): FrameDisposition {
    const key = recordKey(frame.rigId, frame.passId, frame.recordSeq);
    const existing = this.primaryFrameByRecord.get(key);
    let disposition: FrameDisposition = "PRIMARY_ACCEPTED";
    if (existing === undefined) this.primaryFrameByRecord.set(key, frame);
    else if (existing.rawSha256 === frame.rawSha256) disposition = "EXACT_BYTE_REPLAY";
    else if (existing.semanticDigest === frame.semanticDigest) disposition = "CROSS_REVISION_EQUIVALENT";
    else disposition = "SEQUENCE_PAYLOAD_CONFLICT";
    this.occurrencesByRecord.set(key, [
      ...(this.occurrencesByRecord.get(key) ?? []),
      {
        cartridgeId: frontCartridgeId, startOffset: frame.startOffset, endOffset: frame.endOffset,
        revision: frame.revision, rawSha256: frame.rawSha256, semanticDigest: frame.semanticDigest,
        disposition, splitSegments: splitSegments.map((seg) => ({ ...seg })),
      },
    ]);
    if (disposition === "SEQUENCE_PAYLOAD_CONFLICT") {
      this.conflictTotal += 1;
      const pass = this.ensurePassState(frame.rigId, frame.passId);
      pass.quarantinedConflict = true; pass.conflictSeqs.add(frame.recordSeq);
    } else {
      if (disposition === "EXACT_BYTE_REPLAY") this.exactReplayTotal += 1;
      else if (disposition === "CROSS_REVISION_EQUIVALENT") this.crossRevisionEquivalentTotal += 1;
      if (existing === undefined) this.applyAcceptedFrame(frontCartridgeId, frame);
    }
    return disposition;
  }

  /**
   * 跨卡帧的标定帧可能晚于排料帧到达（后卡先到、前卡后补）。
   * 在接续补齐后按序号重放该趟次全部已收录帧，重绑设备写入时有效的标定基准、
   * 重算台阶步进归属与封签前订正，使跨卡趟次仍按原标定与封签前订正核算。
   */
  public rebindPassCalibration(rigId: number, passId: number): void {
    const pass = this.passes.get(passKey(rigId, passId));
    if (pass === undefined) return;
    const orderedFrames = [...pass.acceptedSeqs.values()].sort((a, b) => a.recordSeq - b.recordSeq);
    pass.sweeps.clear();
    pass.trims.length = 0;
    pass.anomalies.length = 0;
    pass.sealFrame = undefined;
    pass.strideIndex = this.ensureRigDefaultStride(rigId).strideIndex;
    for (const frame of orderedFrames) {
      const evidence = this.occurrencesByRecord.get(recordKey(rigId, passId, frame.recordSeq))?.[0];
      this.applyAcceptedFrame(evidence?.cartridgeId ?? "rebind", frame);
    }
  }

  private classifyAndRecordOccurrence(cartridgeId: string, frame: DecodedTelemetryFrame): FrameDisposition {
    const key = recordKey(frame.rigId, frame.passId, frame.recordSeq);
    const existing = this.primaryFrameByRecord.get(key);
    let disposition: FrameDisposition = "PRIMARY_ACCEPTED";
    if (existing === undefined) this.primaryFrameByRecord.set(key, frame);
    else if (existing.rawSha256 === frame.rawSha256) disposition = "EXACT_BYTE_REPLAY";
    else if (existing.semanticDigest === frame.semanticDigest) disposition = "CROSS_REVISION_EQUIVALENT";
    else disposition = "SEQUENCE_PAYLOAD_CONFLICT";
    const list = this.occurrencesByRecord.get(key) ?? [];
    list.push({
      cartridgeId, startOffset: frame.startOffset, endOffset: frame.endOffset,
      revision: frame.revision, rawSha256: frame.rawSha256, semanticDigest: frame.semanticDigest, disposition,
    });
    this.occurrencesByRecord.set(key, list);
    return disposition;
  }

  private ensureRigDefaultStride(rigId: number): StrideCoordinateSnapshot {
    const current = this.activeStrideByRig.get(rigId);
    if (current !== undefined) return current;
    const initial: StrideCoordinateSnapshot = { rigId, strideIndex: 0, stepDistanceDm: 0, pivotEastDm: 0, pivotNorthDm: 0, headingDeg: 0 };
    this.activeStrideByRig.set(rigId, initial);
    this.strideSnapshots.set(strideKey(rigId, 0), initial);
    return initial;
  }

  private ensurePassState(rigId: number, passId: number): PassLedgerState {
    const key = passKey(rigId, passId);
    const existing = this.passes.get(key);
    if (existing !== undefined) return existing;
    const created: PassLedgerState = {
      rigId, passId, strideIndex: this.ensureRigDefaultStride(rigId).strideIndex, quarantinedConflict: false,
      conflictSeqs: new Set<number>(), acceptedSeqs: new Map<number, DecodedTelemetryFrame>(),
      sweeps: new Map<number, StoredSweepRecord>(), trims: [], sealFrame: undefined, anomalies: [], corruptExposures: [],
    };
    this.passes.set(key, created);
    return created;
  }

  private applyAcceptedFrame(cartridgeId: string, frame: DecodedTelemetryFrame): void {
    const pass = this.ensurePassState(frame.rigId, frame.passId);
    pass.acceptedSeqs.set(frame.recordSeq, frame);
    const payload = frame.payload;
    switch (payload.kind) {
      case RecordKind.CALIBRATION_ANCHOR:
        this.activeCalibrationByRig.set(frame.rigId, payload);
        return;
      case RecordKind.STRIDE_RELOCATION: {
        const currentStride = this.ensureRigDefaultStride(frame.rigId);
        if (payload.strideIndex <= currentStride.strideIndex) {
          pass.anomalies.push({ code: "RETROGRADE_STRIDE_INDEX", recordSeq: frame.recordSeq, cartridgeId, detail: `步进号 ${payload.strideIndex} 未递增` });
          return;
        }
        const updated: StrideCoordinateSnapshot = {
          rigId: frame.rigId, strideIndex: payload.strideIndex, stepDistanceDm: payload.stepDistanceDm,
          pivotEastDm: payload.pivotEastDm, pivotNorthDm: payload.pivotNorthDm, headingDeg: payload.headingDeg,
        };
        this.activeStrideByRig.set(frame.rigId, updated);
        this.strideSnapshots.set(strideKey(frame.rigId, updated.strideIndex), updated);
        if (pass.sweeps.size === 0) pass.strideIndex = updated.strideIndex;
        return;
      }
      case RecordKind.SLEW_SECTOR_SWEEP: {
        if (pass.sealFrame !== undefined && frame.recordSeq > pass.sealFrame.recordSeq) {
          pass.anomalies.push({ code: "SWEEP_AFTER_PASS_SEAL", recordSeq: frame.recordSeq, cartridgeId, detail: "封签后出现越界排料帧" });
          return;
        }
        const calibration = this.activeCalibrationByRig.get(frame.rigId);
        if (pass.sweeps.size === 0) pass.strideIndex = this.ensureRigDefaultStride(frame.rigId).strideIndex;
        if (calibration === undefined) pass.anomalies.push({ code: "UNCALIBRATED_SWEEP", recordSeq: frame.recordSeq, cartridgeId, detail: "排料记录缺少标定基准" });
        pass.sweeps.set(frame.recordSeq, { recordSeq: frame.recordSeq, payload, calibration, strideIndex: pass.strideIndex });
        return;
      }
      case RecordKind.TRIM_CORRECTION:
        if (pass.sealFrame !== undefined) pass.anomalies.push({ code: "TRIM_ON_SEALED_PASS", recordSeq: frame.recordSeq, cartridgeId, detail: "已封签趟次拒绝零点订正" });
        else pass.trims.push({ recordSeq: frame.recordSeq, payload });
        return;
      case RecordKind.PASS_SEAL_DIGEST:
        if (pass.sealFrame !== undefined) {
          pass.anomalies.push({ code: "DUPLICATE_DISTINCT_SEAL", recordSeq: frame.recordSeq, cartridgeId, detail: "同一趟次出现多重封签帧" });
          pass.quarantinedConflict = true; pass.conflictSeqs.add(frame.recordSeq);
          return;
        }
        pass.sealFrame = { recordSeq: frame.recordSeq, payload };
        return;
    }
  }

  private linkCorruptSpansToPasses(cartridgeId: string, frames: readonly DecodedTelemetryFrame[], spans: readonly CorruptSpan[]): void {
    if (spans.length === 0 || frames.length === 0) return;
    for (const span of spans) {
      let prevFrame: DecodedTelemetryFrame | undefined;
      let nextFrame: DecodedTelemetryFrame | undefined;
      for (const f of frames) {
        if (f.endOffset <= span.startOffset) prevFrame = f;
        else if (f.startOffset >= span.endOffset && nextFrame === undefined) nextFrame = f;
      }
      const affectedKeys = new Set<string>();
      if (prevFrame !== undefined) affectedKeys.add(passKey(prevFrame.rigId, prevFrame.passId));
      if (nextFrame !== undefined) affectedKeys.add(passKey(nextFrame.rigId, nextFrame.passId));
      for (const key of affectedKeys) {
        const pass = this.passes.get(key);
        if (pass === undefined) continue;
        pass.corruptExposures.push({
          cartridgeId, span,
          precedingSeq: prevFrame !== undefined && passKey(prevFrame.rigId, prevFrame.passId) === key ? prevFrame.recordSeq : undefined,
          followingSeq: nextFrame !== undefined && passKey(nextFrame.rigId, nextFrame.passId) === key ? nextFrame.recordSeq : undefined,
        });
      }
    }
  }
}
