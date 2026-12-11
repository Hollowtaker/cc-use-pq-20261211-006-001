import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import { BenchKinematicsLedger } from "../src/bench/kinematicsLedger.js";
import { PassAuditor } from "../src/bench/passAuditor.js";
import {
  encodeTelemetryArchive,
  encodeTelemetryFrame,
} from "../src/capsule/envelope.js";
import { scanTelemetryBuffer } from "../src/capsule/streamScanner.js";
import { CapsuleTranscoder } from "../src/capsule/transcoder.js";
import { buildSyntheticSealedPassRecords } from "../src/fuzz/adversarialMutator.js";
import { RecordKind } from "../src/types/contracts.js";

describe("全回转扇区堆存台账、自移转场坐标重置与重复冲突隔离", () => {
  it("未封签趟次应用传感零点回溯订正后与封签摘要闭合，封签后迟到订正被拒绝且不篡改已放行质量", () => {
    const ledger = new BenchKinematicsLedger();
    const auditor = new PassAuditor();
    const passRecords = buildSyntheticSealedPassRecords({
      revision: 2,
      rigId: 501,
      passId: 1,
      scalePermille: 1020,
      zeroOffsetKg: -100,
      includeTrim: true,
    });
    const scan = scanTelemetryBuffer(encodeTelemetryArchive(passRecords));
    ledger.ingestScanResult("cart-trim-valid", scan);

    const firstAudit = auditor.auditLedger(ledger);
    assert.equal(firstAudit.passes.length, 1);
    assert.equal(firstAudit.passes[0]?.status, "SEALED_RELEASED");
    const certifiedMass = firstAudit.certifiedReleasedMassKg;
    assert.equal(certifiedMass > 0, true);

    const lateTrim = encodeTelemetryFrame({
      revision: 2,
      rigId: 501,
      passId: 1,
      recordSeq: 99,
      payload: {
        kind: RecordKind.TRIM_CORRECTION,
        effectiveFromSeq: 2,
        deltaDischargeKg: -5_000,
        deltaSettleUm: -1_000,
        reasonCode: 4,
      },
    });
    ledger.ingestScanResult("cart-late-trim", scanTelemetryBuffer(lateTrim));
    const afterLateTrim = auditor.auditLedger(ledger);
    assert.equal(afterLateTrim.certifiedReleasedMassKg, certifiedMass);
    assert.equal(
      afterLateTrim.passes[0]?.anomalies.some((a) => a.code === "TRIM_ON_SEALED_PASS"),
      true,
    );
  });

  it("同一步进基准点连续排料超扇区容量触发稳定性暂扣，自移步进转场后开启新台阶扇区网格正常放行", () => {
    const ledger = new BenchKinematicsLedger();
    const auditor = new PassAuditor();

    const tightLimitPass1 = buildSyntheticSealedPassRecords({
      revision: 1,
      rigId: 302,
      passId: 1,
      maxSectorLoadKg: 85_000,
    });
    const tightLimitPass2 = buildSyntheticSealedPassRecords({
      revision: 1,
      rigId: 302,
      passId: 2,
      maxSectorLoadKg: 85_000,
    });
    ledger.ingestScanResult("stride0-pass1", scanTelemetryBuffer(encodeTelemetryArchive(tightLimitPass1)));
    ledger.ingestScanResult("stride0-pass2", scanTelemetryBuffer(encodeTelemetryArchive(tightLimitPass2)));

    const midReport = auditor.auditLedger(ledger);
    assert.equal(midReport.passes[0]?.status, "SEALED_RELEASED");
    assert.equal(midReport.passes[1]?.status, "BENCH_STABILITY_HOLD");
    assert.equal(midReport.passes[1]?.overloadedSectors.includes(4), true);

    const strideMove = encodeTelemetryFrame({
      revision: 2,
      rigId: 302,
      passId: 3,
      recordSeq: 1,
      payload: {
        kind: RecordKind.STRIDE_RELOCATION,
        strideIndex: 1,
        stepDistanceDm: 210,
        pivotEastDm: 3100,
        pivotNorthDm: 1250,
        headingDeg: 45,
      },
    });
    const stride1Pass3 = buildSyntheticSealedPassRecords({
      revision: 2,
      rigId: 302,
      passId: 3,
      startSeq: 2,
      maxSectorLoadKg: 85_000,
    });
    ledger.ingestScanResult(
      "stride1-pass3",
      scanTelemetryBuffer(Buffer.concat([strideMove, encodeTelemetryArchive(stride1Pass3)])),
    );

    const finalReport = auditor.auditLedger(ledger);
    assert.equal(finalReport.strides.length, 2);
    assert.equal(finalReport.passes[2]?.strideIndex, 1);
    assert.equal(finalReport.passes[2]?.status, "SEALED_RELEASED");
    assert.equal(finalReport.strides[1]?.coordinate.pivotEastDm, 3100);
  });

  it("区分原流字节重放、v1/v2 跨版本等价重复与同序号载荷篡改冲突，保留全部字节证据并冻结冲突趟次", () => {
    const ledger = new BenchKinematicsLedger();
    const auditor = new PassAuditor();
    const transcoder = new CapsuleTranscoder();

    const cleanPass1 = encodeTelemetryArchive(
      buildSyntheticSealedPassRecords({ revision: 1, rigId: 88, passId: 1 }),
    );
    const upgradedPass1 = transcoder.transcodeArchive(cleanPass1, {
      targetRevision: 2,
      attachProvenanceTagOnUpgrade: true,
    });
    assert.equal(upgradedPass1.ok, true);

    const s1 = ledger.ingestScanResult("orig-v1", scanTelemetryBuffer(cleanPass1));
    const s2 = ledger.ingestScanResult("replay-v1", scanTelemetryBuffer(cleanPass1));
    const s3 = ledger.ingestScanResult("equiv-v2", scanTelemetryBuffer(upgradedPass1.outputBuffer));

    assert.equal(s1.acceptedPrimaryCount, 4);
    assert.equal(s2.exactReplayCount, 4);
    assert.equal(s3.crossRevisionEquivalentCount, 4);

    const cleanReport = auditor.auditLedger(ledger);
    const singlePassMass = cleanReport.certifiedReleasedMassKg;
    assert.equal(singlePassMass > 0, true);
    const seq2Occurrences = ledger.getRecordOccurrences(88, 1, 2);
    assert.equal(seq2Occurrences.length, 3);
    assert.deepEqual(
      seq2Occurrences.map((o) => o.disposition),
      ["PRIMARY_ACCEPTED", "EXACT_BYTE_REPLAY", "CROSS_REVISION_EQUIVALENT"],
    );

    const pass2Records = buildSyntheticSealedPassRecords({ revision: 2, rigId: 88, passId: 2 });
    ledger.ingestScanResult("pass2-initial", scanTelemetryBuffer(encodeTelemetryArchive(pass2Records)));
    assert.equal(auditor.auditLedger(ledger).certifiedReleasedMassKg, singlePassMass * 2);

    const tamperedSeq2 = encodeTelemetryFrame({
      revision: 2,
      rigId: 88,
      passId: 2,
      recordSeq: 2,
      payload: {
        kind: RecordKind.SLEW_SECTOR_SWEEP,
        sweepDurationSec: 45,
        cells: [
          { sectorIndex: 4, rawDischargeKg: 99_900, inclinationMdeg: 2_400, driveTorqueNm: 910_000, crestSettleUm: 24_000 },
        ],
      },
    });
    const conflictSummary = ledger.ingestScanResult("pass2-tampered", scanTelemetryBuffer(tamperedSeq2));
    assert.equal(conflictSummary.conflictCount, 1);

    const postConflictReport = auditor.auditLedger(ledger);
    const pass2Verdict = postConflictReport.passes.find((p) => p.passId === 2);
    assert.equal(pass2Verdict?.status, "QUARANTINED_CONFLICT");
    assert.deepEqual(pass2Verdict?.conflictSequences, [2]);
    assert.equal(postConflictReport.certifiedReleasedMassKg, singlePassMass);
    assert.equal(postConflictReport.quarantinedConflictMassKg, singlePassMass);
  });

  it("中间排料帧因字节流损坏缺失时阻断封签放行，后续导入完好备份卡带补齐缺口后自动恢复放行", () => {
    const ledger = new BenchKinematicsLedger();
    const auditor = new PassAuditor();

    const records = buildSyntheticSealedPassRecords({ revision: 2, rigId: 66, passId: 7 });
    const frames = records.map((r) => encodeTelemetryFrame(r));
    const damagedFrame3 = Buffer.from(frames[2] ?? Buffer.alloc(0));
    damagedFrame3[10] = ((damagedFrame3[10] ?? 0) ^ 0x55) & 0xff;

    const damagedCartridge = Buffer.concat([
      frames[0] ?? Buffer.alloc(0),
      frames[1] ?? Buffer.alloc(0),
      damagedFrame3,
      frames[3] ?? Buffer.alloc(0),
    ]);

    ledger.ingestScanResult("damaged-primary", scanTelemetryBuffer(damagedCartridge, { recover: true }));
    const gapReport = auditor.auditLedger(ledger);
    assert.equal(gapReport.passes[0]?.status, "INCOMPLETE_GAP");
    assert.deepEqual(gapReport.passes[0]?.missingSequences, [3]);
    assert.equal(gapReport.passes[0]?.corruptExposures.length, 1);
    assert.equal(gapReport.certifiedReleasedMassKg, 0);

    const backupCartridge = Buffer.concat(frames);
    ledger.ingestScanResult("clean-backup", scanTelemetryBuffer(backupCartridge, { recover: true }));
    const healedReport = auditor.auditLedger(ledger);
    assert.equal(healedReport.passes[0]?.status, "SEALED_RELEASED");
    assert.equal(healedReport.certifiedReleasedMassKg > 0, true);
  });
});
