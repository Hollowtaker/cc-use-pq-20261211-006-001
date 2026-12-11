import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { encodeTelemetryArchive, encodeTelemetryFrame } from "../src/capsule/envelope.js";
import { scanChunkedBuffers, scanTelemetryBuffer } from "../src/capsule/streamScanner.js";
import { CapsuleTranscoder } from "../src/capsule/transcoder.js";
import { CartridgeJournalStore } from "../src/cartridge/journalStore.js";
import {
  buildSyntheticSealedPassRecords,
  craftDirtyPaddingFrame,
  craftSectorOutOfBoundsFrame,
  craftUnaryOverflowBombFrame,
  runDeterministicFuzzCampaign,
  splitIntoChunks,
} from "../src/fuzz/adversarialMutator.js";
import { RecordKind } from "../src/types/contracts.js";

function runAcceptance(): void {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-acceptance-"));
  try {
    const store = CartridgeJournalStore.openOrRecover(workDir);
    const transcoder = new CapsuleTranscoder();

    const pass1V1 = encodeTelemetryArchive(
      buildSyntheticSealedPassRecords({
        revision: 1,
        rigId: 700,
        passId: 1,
        scalePermille: 1010,
        zeroOffsetKg: -100,
        includeTrim: true,
      }),
    );

    const relocationFrame = encodeTelemetryFrame({
      revision: 2,
      rigId: 700,
      passId: 2,
      recordSeq: 1,
      payload: {
        kind: RecordKind.STRIDE_RELOCATION,
        strideIndex: 1,
        stepDistanceDm: 195,
        pivotEastDm: 2800,
        pivotNorthDm: -950,
        headingDeg: 120,
        noteTag: "relocate-bench-east",
      },
    });
    const pass2Records = buildSyntheticSealedPassRecords({
      revision: 2,
      rigId: 700,
      passId: 2,
      startSeq: 2,
      fineSubGridPrecision: true,
    });
    const pass2Frames = pass2Records.map((r) => encodeTelemetryFrame(r));

    const adversarialCartridge = Buffer.concat([
      relocationFrame,
      craftUnaryOverflowBombFrame(),
      pass2Frames[0] ?? Buffer.alloc(0),
      craftSectorOutOfBoundsFrame(),
      pass2Frames[1] ?? Buffer.alloc(0),
      craftDirtyPaddingFrame(),
      ...pass2Frames.slice(2),
    ]);

    const wholeScan = scanTelemetryBuffer(adversarialCartridge, { recover: true });
    const byteByByteScan = scanChunkedBuffers(splitIntoChunks(adversarialCartridge, [1]), { recover: true });
    assert.equal(wholeScan.corruptSpans.length, 3);
    assert.deepEqual(
      wholeScan.corruptSpans.map((s) => s.faultCode),
      [
        "INNER_BITSTREAM_UNARY_OVERFLOW",
        "INNER_BITSTREAM_SECTOR_OOB",
        "INNER_BITSTREAM_DIRTY_PADDING",
      ],
    );
    assert.equal(byteByByteScan.frames.length, wholeScan.frames.length);
    assert.deepEqual(byteByByteScan.corruptSpans, wholeScan.corruptSpans);

    store.ingestCartridge("cart-01-sbr1", pass1V1);
    const upgradedPass1 = transcoder.transcodeArchive(pass1V1, {
      targetRevision: 2,
      attachProvenanceTagOnUpgrade: true,
    });
    assert.equal(upgradedPass1.ok, true);
    const replayReceipt = store.ingestCartridge("cart-01-sbr2-equiv", upgradedPass1.outputBuffer);
    assert.equal(replayReceipt.summary.crossRevisionEquivalentCount, 5);

    const advReceipt = store.ingestCartridge("cart-02-adversarial", adversarialCartridge);
    assert.equal(advReceipt.entry.corruptSpans.length, 3);

    const pass3Clean = buildSyntheticSealedPassRecords({ revision: 2, rigId: 700, passId: 3 });
    store.ingestCartridge("cart-03-clean", encodeTelemetryArchive(pass3Clean));
    const rogueConflictFrame = encodeTelemetryFrame({
      revision: 2,
      rigId: 700,
      passId: 3,
      recordSeq: 2,
      payload: {
        kind: RecordKind.SLEW_SECTOR_SWEEP,
        sweepDurationSec: 45,
        cells: [{ sectorIndex: 4, rawDischargeKg: 120_000, inclinationMdeg: 2_400, driveTorqueNm: 910_000, crestSettleUm: 24_000 }],
      },
    });
    store.ingestCartridge("cart-03-rogue", rogueConflictFrame);

    const cert1 = store.issueReleaseCertificate("accept-cert-p1", 700, 1);
    const cert2 = store.issueReleaseCertificate("accept-cert-p2", 700, 2);

    const reopened = CartridgeJournalStore.openOrRecover(workDir);
    assert.equal(reopened.verifyReleaseCertificate(cert1.certificateId).valid, true);
    assert.equal(reopened.verifyReleaseCertificate(cert2.certificateId).valid, true);

    const finalAudit = reopened.auditCurrentState();
    assert.equal(finalAudit.passes.find((p) => p.passId === 1)?.status, "SEALED_RELEASED");
    assert.equal(finalAudit.passes.find((p) => p.passId === 2)?.status, "SEALED_RELEASED");
    assert.equal(finalAudit.passes.find((p) => p.passId === 3)?.status, "QUARANTINED_CONFLICT");
    assert.equal(finalAudit.strides.length, 2);
    assert.equal(finalAudit.certifiedReleasedMassKg, cert1.calibratedMassKg + cert2.calibratedMassKg);

    const fuzzResult = runDeterministicFuzzCampaign({ seed: 20261211, iterations: 48 });
    assert.equal(fuzzResult.uncaughtExceptions, 0);
    assert.equal(fuzzResult.sentinelRecoveries, 48);
    assert.equal(fuzzResult.chunkEquivalencePasses, 48);

    process.stdout.write(
      `${JSON.stringify({
        acceptance: "PASSED",
        certifiedReleasedMassKg: finalAudit.certifiedReleasedMassKg,
        quarantinedConflictMassKg: finalAudit.quarantinedConflictMassKg,
        isolatedCorruptSpans: finalAudit.corruptSpanTotal,
        verifiedCertificates: [cert1.certificateId, cert2.certificateId],
        fuzzIterations: fuzzResult.iterations,
      }, null, 2)}\n`,
    );
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

runAcceptance();
