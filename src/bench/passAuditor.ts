import { computeSectorMaskTriple, TOTAL_SECTORS } from "../types/contracts.js";
import {
  BenchKinematicsLedger, ContinuationConstraint, PassAnomalyRecord, PassLedgerState,
  StoredCorruptExposure, StoredSweepRecord, StoredTrimRecord, StrideCoordinateSnapshot,
} from "./kinematicsLedger.js";

export type PassVerdictStatus =
  | "SEALED_RELEASED" | "QUARANTINED_CONFLICT" | "UNCALIBRATED_REJECTED"
  | "INCOMPLETE_GAP" | "DIGEST_MISMATCH" | "BENCH_STABILITY_HOLD" | "OPEN_UNSEALED"
  | "CONTINUATION_HOLD" | "CONTINUATION_SUSPECT";

export interface EvaluatedSweepMetrics {
  readonly calibratedMassBySector: Float64Array;
  readonly peakSettleUmBySector: Int32Array;
  readonly activeSectors: readonly number[];
  readonly totalCalibratedMassKg: number;
  readonly peakTorqueNm: number;
  readonly maxAllowedSectorLoadKg: number;
  readonly maxAllowedCrestSettleUm: number;
}

export interface PassAuditVerdict {
  readonly rigId: number; readonly passId: number; readonly strideIndex: number;
  readonly status: PassVerdictStatus; readonly statusReasons: readonly string[];
  readonly observedSweepCount: number; readonly calibratedMassKg: number; readonly peakTorqueNm: number;
  readonly missingSequences: readonly number[]; readonly conflictSequences: readonly number[];
  readonly overloadedSectors: readonly number[]; readonly excessSettleSectors: readonly number[];
  readonly anomalies: readonly PassAnomalyRecord[]; readonly corruptExposures: readonly StoredCorruptExposure[];
  readonly continuationRegistrationIds: readonly string[];
}

export interface StrideFootprintReport {
  readonly coordinate: StrideCoordinateSnapshot;
  readonly sectorCalibratedMassKg: readonly number[];
  readonly sectorPeakSettleUm: readonly number[];
  readonly overloadedSectors: readonly number[];
  readonly excessSettleSectors: readonly number[];
  readonly releasedPassIds: readonly number[];
  readonly heldPassIds: readonly number[];
}

export interface CommissioningAuditReport {
  readonly passes: readonly PassAuditVerdict[];
  readonly strides: readonly StrideFootprintReport[];
  readonly certifiedReleasedMassKg: number;
  readonly quarantinedConflictMassKg: number;
  readonly stabilityHeldMassKg: number;
  readonly continuationHeldMassKg: number;
  readonly openUnsealedMassKg: number;
  readonly exactReplayTotal: number;
  readonly crossRevisionEquivalentTotal: number;
  readonly conflictTotal: number;
  readonly corruptSpanTotal: number;
}

/**
 * 计算一条趟次当前受哪些换卡接续约束影响：
 * 登记趟次自身始终受约束；旁趟仅在堆存扇区与待续帧受影响扇区相交时受约束。
 */
function findActiveContinuationConstraints(
  ledger: BenchKinematicsLedger,
  state: PassLedgerState,
  metrics: EvaluatedSweepMetrics,
): { readonly constraints: readonly ContinuationConstraint[]; readonly reasons: readonly string[] } {
  const matched: ContinuationConstraint[] = [];
  const reasons: string[] = [];
  const touched = new Set(metrics.activeSectors);
  for (const constraint of ledger.getContinuationConstraints()) {
    if (constraint.status === "ACCEPTED") continue;
    const isRegisteredPass = constraint.rigId === state.rigId && constraint.passId === state.passId;
    const intersectsAffectedSector = constraint.affectedSectors.some((s) => touched.has(s));
    if (!isRegisteredPass && !intersectsAffectedSector) continue;
    matched.push(constraint);
    if (constraint.status === "SUSPECT") {
      reasons.push(isRegisteredPass
        ? `换卡接续登记 ${constraint.registrationId} 已列为可疑接续，等待复核员处理`
        : `旁趟台阶堆存资格受可疑接续 ${constraint.registrationId} 影响，待实际排料量核准`);
    } else {
      reasons.push(isRegisteredPass
        ? `换卡接续登记 ${constraint.registrationId} 待续帧尚未补实，缺帧补实前不得签发正式放行凭据`
        : `旁趟台阶堆存资格受待续帧 ${constraint.registrationId} 的扇区 [${constraint.affectedSectors.join(", ")}] 影响，待实际排料量核准`);
    }
  }
  return { constraints: matched, reasons };
}

function evaluateSweepSet(sweeps: ReadonlyMap<number, StoredSweepRecord>, trims: readonly StoredTrimRecord[]): EvaluatedSweepMetrics {
  const calibratedMassBySector = new Float64Array(TOTAL_SECTORS);
  const peakSettleUmBySector = new Int32Array(TOTAL_SECTORS);
  const touchedSectors = new Set<number>();
  let totalCalibratedMassKg = 0, peakTorqueNm = 0;
  let maxAllowedSectorLoadKg = Number.POSITIVE_INFINITY, maxAllowedCrestSettleUm = Number.POSITIVE_INFINITY;

  for (const sweepEntry of [...sweeps.values()].sort((a, b) => a.recordSeq - b.recordSeq)) {
    const cal = sweepEntry.calibration;
    const scalePermille = cal !== undefined ? cal.scalePermille : 1000;
    const zeroOffsetKg = cal !== undefined ? cal.zeroOffsetKg : 0;
    if (cal !== undefined) {
      maxAllowedSectorLoadKg = Math.min(maxAllowedSectorLoadKg, cal.maxSectorLoadKg);
      maxAllowedCrestSettleUm = Math.min(maxAllowedCrestSettleUm, cal.maxCrestSettleUm);
    }
    let trimDischargeDelta = 0, trimSettleDelta = 0;
    for (const trim of trims) {
      if (trim.payload.effectiveFromSeq <= sweepEntry.recordSeq && sweepEntry.recordSeq < trim.recordSeq) {
        trimDischargeDelta += trim.payload.deltaDischargeKg;
        trimSettleDelta += trim.payload.deltaSettleUm;
      }
    }
    for (const cell of sweepEntry.payload.cells) {
      touchedSectors.add(cell.sectorIndex);
      const calibratedKg = Math.round((Math.max(0, cell.rawDischargeKg + zeroOffsetKg + trimDischargeDelta) * scalePermille) / 1000);
      const adjustedSettleUm = Math.max(0, cell.crestSettleUm + trimSettleDelta);
      calibratedMassBySector[cell.sectorIndex] = (calibratedMassBySector[cell.sectorIndex] ?? 0) + calibratedKg;
      if (adjustedSettleUm > (peakSettleUmBySector[cell.sectorIndex] ?? 0)) peakSettleUmBySector[cell.sectorIndex] = adjustedSettleUm;
      totalCalibratedMassKg += calibratedKg;
      if (cell.driveTorqueNm > peakTorqueNm) peakTorqueNm = cell.driveTorqueNm;
    }
  }
  return {
    calibratedMassBySector, peakSettleUmBySector, activeSectors: [...touchedSectors].sort((a, b) => a - b),
    totalCalibratedMassKg, peakTorqueNm, maxAllowedSectorLoadKg, maxAllowedCrestSettleUm,
  };
}

function findMissingSequences(pass: PassLedgerState): number[] {
  if (pass.sealFrame === undefined) return [];
  const missing: number[] = [];
  for (let seq = pass.sealFrame.payload.firstSweepSeq; seq <= pass.sealFrame.payload.lastSweepSeq; seq += 1) {
    if (!pass.acceptedSeqs.has(seq)) missing.push(seq);
  }
  return missing;
}

export class PassAuditor {
  public auditLedger(ledger: BenchKinematicsLedger): CommissioningAuditReport {
    const preliminary: Array<{
      readonly state: PassLedgerState; readonly metrics: EvaluatedSweepMetrics;
      status: PassVerdictStatus; readonly reasons: string[]; readonly missingSeqs: number[];
      readonly continuation: { readonly constraints: readonly ContinuationConstraint[]; readonly reasons: readonly string[] };
    }> = [];

    for (const state of ledger.getPassStates()) {
      const metrics = evaluateSweepSet(state.sweeps, state.trims);
      const reasons: string[] = [];
      const missingSeqs = findMissingSequences(state);
      let status: PassVerdictStatus;
      if (state.quarantinedConflict) {
        status = "QUARANTINED_CONFLICT";
        reasons.push(`检测到同序号篡改或重复封签冲突: [${[...state.conflictSeqs].sort((a, b) => a - b).join(", ")}]`);
      } else if (state.anomalies.some((a) => a.code === "UNCALIBRATED_SWEEP")) {
        status = "UNCALIBRATED_REJECTED";
        reasons.push("存在未绑定标定基准的回转排料记录");
      } else if (state.sealFrame === undefined) {
        status = "OPEN_UNSEALED";
        reasons.push("尚未收到趟次封签摘要帧");
      } else if (missingSeqs.length > 0) {
        status = "INCOMPLETE_GAP";
        reasons.push(`封签序号区间缺失记录: [${missingSeqs.join(", ")}]`);
      } else {
        const seal = state.sealFrame.payload;
        const sweepsInWindow = [...state.sweeps.values()].filter((s) => s.recordSeq >= seal.firstSweepSeq && s.recordSeq <= seal.lastSweepSeq);
        const mask = computeSectorMaskTriple(metrics.activeSectors);
        const okCount = sweepsInWindow.length === seal.expectedSweepCount;
        const okMass = metrics.totalCalibratedMassKg === seal.expectedCalibratedMassKg;
        const okTorque = metrics.peakTorqueNm === seal.expectedPeakTorqueNm;
        const okMask = mask.lo === (seal.activeSectorMaskLo >>> 0) && mask.mid === (seal.activeSectorMaskMid >>> 0) && mask.hi === (seal.activeSectorMaskHi & 0xff);
        if (!okCount || !okMass || !okTorque || !okMask) {
          status = "DIGEST_MISMATCH";
          if (!okCount) reasons.push(`排料帧数 ${sweepsInWindow.length} 与封签 ${seal.expectedSweepCount} 不符`);
          if (!okMass) reasons.push(`标定质量 ${metrics.totalCalibratedMassKg}kg 与封签 ${seal.expectedCalibratedMassKg}kg 不符`);
          if (!okTorque) reasons.push(`峰值扭矩 ${metrics.peakTorqueNm}Nm 与封签 ${seal.expectedPeakTorqueNm}Nm 不符`);
          if (!okMask) reasons.push("活跃扇区 72 位掩码与封签不一致");
        } else {
          status = "SEALED_RELEASED";
        }
      }
      const continuation = findActiveContinuationConstraints(ledger, state, metrics);
      if (continuation.constraints.length > 0) {
        const anySuspect = continuation.constraints.some((c) => c.status === "SUSPECT");
        status = anySuspect ? "CONTINUATION_SUSPECT" : "CONTINUATION_HOLD";
        reasons.push(...continuation.reasons);
      }
      preliminary.push({ state, metrics, status, reasons, missingSeqs, continuation });
    }

    const strideAccumulators = new Map<string, {
      readonly coordinate: StrideCoordinateSnapshot; readonly massBySector: number[]; readonly peakSettleBySector: number[];
      maxLoadLimit: number; maxSettleLimit: number; readonly releasedPasses: number[]; readonly heldPasses: number[];
    }>();
    const verdicts: PassAuditVerdict[] = [];
    let certifiedReleasedMassKg = 0, quarantinedConflictMassKg = 0, stabilityHeldMassKg = 0, openUnsealedMassKg = 0, continuationHeldMassKg = 0;

    for (const item of preliminary) {
      const { state, metrics } = item;
      const sKey = `${state.rigId}:${state.strideIndex}`;
      let strideAcc = strideAccumulators.get(sKey);
      if (strideAcc === undefined) {
        strideAcc = {
          coordinate: ledger.getStrideSnapshot(state.rigId, state.strideIndex),
          massBySector: new Array<number>(TOTAL_SECTORS).fill(0), peakSettleBySector: new Array<number>(TOTAL_SECTORS).fill(0),
          maxLoadLimit: Number.POSITIVE_INFINITY, maxSettleLimit: Number.POSITIVE_INFINITY, releasedPasses: [], heldPasses: [],
        };
        strideAccumulators.set(sKey, strideAcc);
      }

      const overloadedSectors: number[] = [];
      const excessSettleSectors: number[] = [];
      if (item.status === "SEALED_RELEASED") {
        const effLoadLimit = Math.min(strideAcc.maxLoadLimit, metrics.maxAllowedSectorLoadKg);
        const effSettleLimit = Math.min(strideAcc.maxSettleLimit, metrics.maxAllowedCrestSettleUm);
        for (let s = 0; s < TOTAL_SECTORS; s += 1) {
          if ((strideAcc.massBySector[s] ?? 0) + (metrics.calibratedMassBySector[s] ?? 0) > effLoadLimit) overloadedSectors.push(s);
          if (Math.max(strideAcc.peakSettleBySector[s] ?? 0, metrics.peakSettleUmBySector[s] ?? 0) > effSettleLimit) excessSettleSectors.push(s);
        }
        if (overloadedSectors.length > 0 || excessSettleSectors.length > 0) {
          item.status = "BENCH_STABILITY_HOLD";
          if (overloadedSectors.length > 0) item.reasons.push(`扇区堆存超限: [${overloadedSectors.join(", ")}]`);
          if (excessSettleSectors.length > 0) item.reasons.push(`坡顶沉降超限: [${excessSettleSectors.join(", ")}]`);
          strideAcc.heldPasses.push(state.passId);
          stabilityHeldMassKg += metrics.totalCalibratedMassKg;
        } else {
          strideAcc.maxLoadLimit = effLoadLimit;
          strideAcc.maxSettleLimit = effSettleLimit;
          for (let s = 0; s < TOTAL_SECTORS; s += 1) {
            strideAcc.massBySector[s] = (strideAcc.massBySector[s] ?? 0) + (metrics.calibratedMassBySector[s] ?? 0);
            strideAcc.peakSettleBySector[s] = Math.max(strideAcc.peakSettleBySector[s] ?? 0, metrics.peakSettleUmBySector[s] ?? 0);
          }
          strideAcc.releasedPasses.push(state.passId);
          certifiedReleasedMassKg += metrics.totalCalibratedMassKg;
        }
      } else if (item.status === "QUARANTINED_CONFLICT") quarantinedConflictMassKg += metrics.totalCalibratedMassKg;
      else if (item.status === "OPEN_UNSEALED") openUnsealedMassKg += metrics.totalCalibratedMassKg;
      else if (item.status === "CONTINUATION_HOLD" || item.status === "CONTINUATION_SUSPECT") {
        continuationHeldMassKg += metrics.totalCalibratedMassKg;
        strideAcc.heldPasses.push(state.passId);
      }

      verdicts.push({
        rigId: state.rigId, passId: state.passId, strideIndex: state.strideIndex,
        status: item.status, statusReasons: item.reasons, observedSweepCount: state.sweeps.size,
        calibratedMassKg: metrics.totalCalibratedMassKg, peakTorqueNm: metrics.peakTorqueNm,
        missingSequences: item.missingSeqs, conflictSequences: [...state.conflictSeqs].sort((a, b) => a - b),
        overloadedSectors, excessSettleSectors, anomalies: [...state.anomalies], corruptExposures: [...state.corruptExposures],
        continuationRegistrationIds: item.continuation.constraints.map((c) => c.registrationId),
      });
    }

    const strides: StrideFootprintReport[] = [...strideAccumulators.values()]
      .sort((a, b) => (a.coordinate.rigId !== b.coordinate.rigId ? a.coordinate.rigId - b.coordinate.rigId : a.coordinate.strideIndex - b.coordinate.strideIndex))
      .map((acc) => ({
        coordinate: acc.coordinate, sectorCalibratedMassKg: acc.massBySector, sectorPeakSettleUm: acc.peakSettleBySector,
        overloadedSectors: acc.massBySector.flatMap((m, idx) => (m > acc.maxLoadLimit ? [idx] : [])),
        excessSettleSectors: acc.peakSettleBySector.flatMap((v, idx) => (v > acc.maxSettleLimit ? [idx] : [])),
        releasedPassIds: acc.releasedPasses, heldPassIds: acc.heldPasses,
      }));

    const dedup = ledger.getDeduplicationCounters();
    return {
      passes: verdicts, strides, certifiedReleasedMassKg, quarantinedConflictMassKg,
      stabilityHeldMassKg, continuationHeldMassKg, openUnsealedMassKg, exactReplayTotal: dedup.exactReplayTotal,
      crossRevisionEquivalentTotal: dedup.crossRevisionEquivalentTotal,
      conflictTotal: dedup.conflictTotal, corruptSpanTotal: ledger.getAllCorruptSpans().length,
    };
  }
}
