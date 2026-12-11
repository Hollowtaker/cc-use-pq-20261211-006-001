import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { encodeTelemetryArchive, encodeTelemetryFrame } from "../src/capsule/envelope.js";
import {
  CardChangeStatusView, CartridgeJournalStore, JournalIntegrityError,
} from "../src/cartridge/journalStore.js";
import { JournalRegistrationError, MAX_PENDING_CONTINUATION_BYTES } from "../src/cartridge/cardChangeRegistry.js";
import { buildSyntheticSealedPassRecords } from "../src/fuzz/adversarialMutator.js";
import { RecordKind, sha256Hex, TelemetryRecordInput } from "../src/types/contracts.js";

const RIG = 404;
const PASS = 7;
const SIDE_PASS = 8;
const SIDE_PASS_DISJOINT = 9;

interface SplitArchive {
  readonly frames: readonly Buffer[];
  readonly archive: Buffer;
  readonly splitFrameIndex: number;
}

function buildSplitArchive(revision: 1 | 2, rigId: number, passId: number): SplitArchive {
  const records = buildSyntheticSealedPassRecords({ revision, rigId, passId });
  const frames = records.map((r) => encodeTelemetryFrame(r));
  // 第一条排料帧（序号 2）就是换卡时可能没写完的那一条 SBR2 排料记录。
  const splitFrameIndex = 1;
  return { frames, archive: Buffer.concat(frames), splitFrameIndex };
}

function cutAt(archive: Buffer, frames: readonly Buffer[], splitFrameIndex: number, cutByte: number): { front: Buffer; rear: Buffer } {
  const frameStart = frames.slice(0, splitFrameIndex).reduce((acc, f) => acc + f.length, 0);
  const cut = frameStart + cutByte;
  return { front: Buffer.from(archive.subarray(0, cut)), rear: Buffer.from(archive.subarray(cut)) };
}

function buildSidePass(passId: number, sectors: readonly number[], highLoad = false): Buffer {
  const records: TelemetryRecordInput[] = [{
    revision: 2, rigId: RIG, passId, recordSeq: 1,
    payload: {
      kind: RecordKind.CALIBRATION_ANCHOR, anchorEpoch: 20 + passId, scalePermille: 1000, zeroOffsetKg: 0,
      maxSectorLoadKg: highLoad ? 60_000 : 500_000, maxCrestSettleUm: 180_000, noteTag: `side-cal-${passId}`,
    },
  }];
  const cells = sectors.map((sectorIndex) => ({
    sectorIndex, rawDischargeKg: 40_000, inclinationMdeg: 2_000, driveTorqueNm: 800_000, crestSettleUm: 20_000,
  }));
  records.push({ revision: 2, rigId: RIG, passId, recordSeq: 2, payload: { kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 40, cells } });
  let total = 0; let peak = 0;
  for (const c of cells) { total += c.rawDischargeKg; peak = Math.max(peak, c.driveTorqueNm); }
  const maskLo = sectors.filter((s) => s < 32).reduce((acc, s) => (acc | (1 << s)) >>> 0, 0);
  const maskMid = sectors.filter((s) => s >= 32 && s < 64).reduce((acc, s) => (acc | (1 << (s - 32))) >>> 0, 0);
  const maskHi = sectors.filter((s) => s >= 64).reduce((acc, s) => acc | (1 << (s - 64)), 0);
  records.push({
    revision: 2, rigId: RIG, passId, recordSeq: 3,
    payload: {
      kind: RecordKind.PASS_SEAL_DIGEST, firstSweepSeq: 2, lastSweepSeq: 2, expectedSweepCount: 1,
      expectedCalibratedMassKg: total, expectedPeakTorqueNm: peak,
      activeSectorMaskLo: maskLo, activeSectorMaskMid: maskMid, activeSectorMaskHi: maskHi,
    },
  });
  return encodeTelemetryArchive(records);
}

function openFreshStore(): { store: CartridgeJournalStore; dir: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-cardchange-test-"));
  return { store: CartridgeJournalStore.openOrRecover(dir), dir };
}

function assertVerdict(store: CartridgeJournalStore, passId: number, status: string): void {
  const verdict = store.auditCurrentState().passes.find((p) => p.rigId === RIG && p.passId === passId);
  assert.ok(verdict !== undefined, `应存在趟次 ${passId} 的审计结论`);
  assert.equal(verdict?.status, status);
}

describe("换卡介质接续收件、跨卡帧重构复验与待续约束", () => {
  it("断点位于帧头、内层位流与帧尾时都能重构同一条 SBR2 排料帧并封签，凭据可在两张原卡上分别复核", () => {
    const built = buildSplitArchive(2, RIG, PASS);
    const splitFrame = built.frames[built.splitFrameIndex];
    assert.ok(splitFrame !== undefined);
    // 帧头切点（第 7 字节，落在 22 字节帧头内）、内层位流切点（载荷中部）、帧尾切点（CRC32 内）。
    const cutPoints = [7, Math.floor(splitFrame.length / 2), splitFrame.length - 2];
    for (const cutByte of cutPoints) {
      const { store, dir } = openFreshStore();
      try {
        const { front, rear } = cutAt(built.archive, built.frames, built.splitFrameIndex, cutByte);
        store.registerCardChange({
          registrationId: `reg-cut-${cutByte}`,
          frontCardSha256: sha256Hex(front), rearCardSha256: sha256Hex(rear),
          rigId: RIG, passId: PASS, affectedSectors: [4, 5, 6, 18, 19],
        });
        // 先收前卡：待续趟次不得放行。
        const frontReceipt = store.ingestCartridge("front-card", front);
        assert.equal(frontReceipt.continuationReceipts[0]?.status, "PENDING_REAR");
        assertVerdict(store, PASS, "CONTINUATION_HOLD");
        assert.throws(
          () => store.issueReleaseCertificate(`cert-blocked-${cutByte}`, RIG, PASS),
          (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
        );

        const rearReceipt = store.ingestCartridge("rear-card", rear);
        const continuation = rearReceipt.continuationReceipts[0];
        assert.equal(continuation?.status, "RECONSTRUCTED_ACCEPTED");
        assert.equal(continuation?.reconstructed?.joinedRawSha256, sha256Hex(splitFrame));
        assert.equal(continuation?.reconstructed?.frameByteLength, splitFrame.length);
        assert.equal(continuation?.heldByteCount, splitFrame.length);
        assert.equal(continuation?.heldByteCount <= MAX_PENDING_CONTINUATION_BYTES, true);

        assertVerdict(store, PASS, "SEALED_RELEASED");
        const cert = store.issueReleaseCertificate(`cert-${cutByte}`, RIG, PASS);
        const splitSlice = cert.frameSlices.find((s) => s.recordSeq === 2);
        assert.ok(splitSlice?.splitSegments !== undefined);
        assert.equal(splitSlice?.splitSegments?.length, 2);
        assert.equal(splitSlice?.splitSegments?.[0]?.cartridgeId, "front-card");
        assert.equal(splitSlice?.splitSegments?.[1]?.cartridgeId, "rear-card");
        // 两个物理片段在各自原卡上的坐标必须真实可定位。
        assert.equal(splitSlice?.splitSegments?.[0]?.endOffset, front.length);
        assert.equal(splitSlice?.splitSegments?.[1]?.startOffset, 0);
        assert.equal(splitSlice?.splitSegments?.[1]?.endOffset, splitFrame.length - cutByte);

        const verified = store.verifyReleaseCertificate(cert.certificateId);
        assert.equal(verified.valid, true);
        assert.equal(verified.verifiedFrameCount, built.frames.length);

        // 篡改前卡待续片段内的原始字节，双区间复验必须失败；还原后恢复通过。
        const frontEntry = store.getEntries().find((e) => e.cartridgeId === "front-card");
        assert.ok(frontEntry !== undefined);
        const frontBlobPath = path.join(dir, frontEntry!.blobRelativePath);
        const originalFront = fs.readFileSync(frontBlobPath);
        const tamperedFront = Buffer.from(originalFront);
        const tamperOffset = splitSlice!.splitSegments![0]!.startOffset + 1;
        tamperedFront[tamperOffset] = ((tamperedFront[tamperOffset] ?? 0) ^ 0x3c) & 0xff;
        fs.writeFileSync(frontBlobPath, tamperedFront);
        const tamperedVerify = store.verifyReleaseCertificate(cert.certificateId);
        assert.equal(tamperedVerify.valid, false);
        assert.ok((tamperedVerify.failureReason ?? "").includes("片段原始字节哈希不匹配"));
        fs.writeFileSync(frontBlobPath, originalFront);
        assert.equal(store.verifyReleaseCertificate(cert.certificateId).valid, true);

        // 进程重开后状态完整恢复，复验仍然通过。
        const reopened = CartridgeJournalStore.openOrRecover(dir);
        assert.equal(reopened.verifyReleaseCertificate(cert.certificateId).valid, true);
        assertVerdict(reopened, PASS, "SEALED_RELEASED");
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("后卡先到并已给旁趟签发凭据，前卡补到后跨卡趟次按原标定与封签前订正核算，旁趟凭据坐标继续有效", () => {
    const built = buildSplitArchive(2, RIG, PASS);
    const splitFrame = built.frames[built.splitFrameIndex];
    assert.ok(splitFrame !== undefined);
    const { front, rear } = cutAt(built.archive, built.frames, built.splitFrameIndex, Math.floor(splitFrame.length / 2));
    // 后卡上的另一趟：扇区与待续趟次不相交，封签完整可照常受理。
    const sideArchive = buildSidePass(SIDE_PASS_DISJOINT, [40, 41]);
    const rearWithSide = Buffer.concat([rear, sideArchive]);
    const { store, dir } = openFreshStore();
    try {
      store.registerCardChange({
        registrationId: "reg-rear-first",
        frontCardSha256: sha256Hex(front), rearCardSha256: sha256Hex(rearWithSide),
        rigId: RIG, passId: PASS, affectedSectors: [4, 5, 6],
      });
      const rearFirstReceipt = store.ingestCartridge("rear-card-first", rearWithSide);
      assert.equal(rearFirstReceipt.continuationReceipts[0]?.status, "PENDING_FRONT");
      // 后卡上的旁趟封签完整且扇区不相交，正常放行并取得凭据。
      assertVerdict(store, SIDE_PASS_DISJOINT, "SEALED_RELEASED");
      const sideCert = store.issueReleaseCertificate("side-cert-before-front", RIG, SIDE_PASS_DISJOINT);
      assert.equal(store.verifyReleaseCertificate(sideCert.certificateId).valid, true);

      store.ingestCartridge("front-card-late", front);
      assertVerdict(store, PASS, "SEALED_RELEASED");
      const mainCert = store.issueReleaseCertificate("main-cert-after-front", RIG, PASS);
      // 跨卡趟次质量必须与连续读取封签的结果一致（按设备写入时有效标定核算）。
      const refDir = fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-ref-"));
      try {
        const continuousStore = CartridgeJournalStore.openOrRecover(refDir);
        continuousStore.ingestCartridge("continuous", built.archive);
        const refVerdict = continuousStore.auditCurrentState().passes.find((p) => p.passId === PASS);
        const actualVerdict = store.auditCurrentState().passes.find((p) => p.passId === PASS);
        assert.equal(actualVerdict?.calibratedMassKg, refVerdict?.calibratedMassKg);
        assert.equal(actualVerdict?.peakTorqueNm, refVerdict?.peakTorqueNm);
      } finally {
        fs.rmSync(refDir, { recursive: true, force: true });
      }
      assert.equal(store.verifyReleaseCertificate(mainCert.certificateId).valid, true);
      // 旁趟原凭据中的取证坐标继续有效。
      assert.equal(store.verifyReleaseCertificate(sideCert.certificateId).valid, true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("旁趟封签完整但台阶堆存资格可能受待续帧扇区影响时暂扣，待实际排料量核准后再判定", () => {
    const built = buildSplitArchive(2, RIG, PASS);
    const splitFrame = built.frames[built.splitFrameIndex];
    assert.ok(splitFrame !== undefined);
    const { front, rear } = cutAt(built.archive, built.frames, built.splitFrameIndex, 9);
    // 旁趟使用与待续帧重叠的扇区 4、5。
    const sideArchive = buildSidePass(SIDE_PASS, [4, 5]);
    const rearWithSide = Buffer.concat([rear, sideArchive]);
    const { store, dir } = openFreshStore();
    try {
      store.registerCardChange({
        registrationId: "reg-sector-hold",
        frontCardSha256: sha256Hex(front), rearCardSha256: sha256Hex(rearWithSide),
        rigId: RIG, passId: PASS, affectedSectors: [4, 5, 6],
      });
      store.ingestCartridge("rear", rearWithSide);
      const heldVerdict = store.auditCurrentState().passes.find((p) => p.passId === SIDE_PASS);
      assert.equal(heldVerdict?.status, "CONTINUATION_HOLD");
      assert.deepEqual(heldVerdict?.continuationRegistrationIds, ["reg-sector-hold"]);
      assert.throws(
        () => store.issueReleaseCertificate("side-held-cert", RIG, SIDE_PASS),
        (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
      );
      // 不相交扇区的旁趟不受影响。
      const disjoint = buildSidePass(SIDE_PASS_DISJOINT, [44]);
      store.ingestCartridge("disjoint-side", disjoint);
      assertVerdict(store, SIDE_PASS_DISJOINT, "SEALED_RELEASED");

      // 前卡补到、待续帧核准后，受影响旁趟恢复放行。
      store.ingestCartridge("front", front);
      assertVerdict(store, PASS, "SEALED_RELEASED");
      assertVerdict(store, SIDE_PASS, "SEALED_RELEASED");
      const sideCert = store.issueReleaseCertificate("side-cert-released", RIG, SIDE_PASS);
      assert.equal(store.verifyReleaseCertificate(sideCert.certificateId).valid, true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("实收内容与登记摘要不符、合帧无法通过原格式校验或登记范围指向别的趟次时，可疑接续留给复核员", () => {
    const built = buildSplitArchive(2, RIG, PASS);
    const splitFrame = built.frames[built.splitFrameIndex];
    assert.ok(splitFrame !== undefined);

    // 情形一：后卡实收字节被篡改，两段合起来无法通过原格式校验。
    {
      const { front, rear } = cutAt(built.archive, built.frames, built.splitFrameIndex, Math.floor(splitFrame.length / 2));
      const tamperedRear = Buffer.from(rear);
      tamperWithinSplitFragment(tamperedRear, built.archive.length - front.length - splitFrame.length);
      const { store, dir } = openFreshStore();
      try {
        store.registerCardChange({
          registrationId: "reg-bad-bytes",
          frontCardSha256: sha256Hex(front), rearCardSha256: sha256Hex(tamperedRear),
          rigId: RIG, passId: PASS, affectedSectors: [4, 5],
        });
        store.ingestCartridge("front", front);
        const receipt = store.ingestCartridge("rear-tampered", tamperedRear);
        assert.equal(receipt.continuationReceipts[0]?.status, "SUSPICIOUS_REVIEW");
        assert.equal(receipt.continuationReceipts[0]?.rejectReasonCode, "CONTINUATION_FRAME_INVALID");
        assertVerdict(store, PASS, "CONTINUATION_SUSPECT");
        const status = store.getCardChangeStatus("reg-bad-bytes");
        assert.equal(status.continuation?.status, "SUSPICIOUS_REVIEW");
        assert.throws(
          () => store.issueReleaseCertificate("never", RIG, PASS),
          (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
        );
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }

    // 情形二：登记范围指向别的趟次（重构帧的机组/趟次与登记不符）。
    {
      const other = buildSplitArchive(2, RIG, 33);
      const otherSplit = other.frames[other.splitFrameIndex];
      assert.ok(otherSplit !== undefined);
      const { front, rear } = cutAt(other.archive, other.frames, other.splitFrameIndex, 10);
      const { store, dir } = openFreshStore();
      try {
        store.registerCardChange({
          registrationId: "reg-wrong-pass",
          frontCardSha256: sha256Hex(front), rearCardSha256: sha256Hex(rear),
          rigId: RIG, passId: PASS, affectedSectors: [4],
        });
        store.ingestCartridge("front", front);
        const receipt = store.ingestCartridge("rear", rear);
        assert.equal(receipt.continuationReceipts[0]?.rejectReasonCode, "CONTINUATION_SCOPE_MISMATCH");
        assert.equal(receipt.continuationReceipts[0]?.status, "SUSPICIOUS_REVIEW");
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }

    // 情形三：介质实收摘要与登记不符（换错卡），直接登记为可疑且不进行重构。
    {
      const { front, rear } = cutAt(built.archive, built.frames, built.splitFrameIndex, 5);
      const wrongRear = Buffer.concat([rear, Buffer.from([0x7e, 0x7e])]);
      const { store, dir } = openFreshStore();
      try {
        store.registerCardChange({
          registrationId: "reg-wrong-media",
          frontCardSha256: sha256Hex(front), rearCardSha256: sha256Hex(rear),
          rigId: RIG, passId: PASS, affectedSectors: [4],
        });
        store.ingestCartridge("front", front);
        store.ingestCartridge("rear-wrong", wrongRear);
        const status = store.getCardChangeStatus("reg-wrong-media");
        assert.equal(status.rearEvidenceAvailable, false);
        assert.equal(status.continuation?.status, "PENDING_REAR");
        assertVerdict(store, PASS, "CONTINUATION_HOLD");
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("同一对卡进程重开后重复送达只入账一次，且坏开头之后无关趟次的完好帧照常受理", () => {
    const built = buildSplitArchive(2, RIG, PASS);
    const splitFrame = built.frames[built.splitFrameIndex];
    assert.ok(splitFrame !== undefined);
    const { front, rear } = cutAt(built.archive, built.frames, built.splitFrameIndex, 3);
    const unrelated = buildSidePass(SIDE_PASS_DISJOINT, [50]);
    const rearWithUnrelated = Buffer.concat([rear, unrelated]);
    const { store, dir } = openFreshStore();
    try {
      store.registerCardChange({
        registrationId: "reg-redelivery",
        frontCardSha256: sha256Hex(front), rearCardSha256: sha256Hex(rearWithUnrelated),
        rigId: RIG, passId: PASS, affectedSectors: [4, 5],
      });
      store.ingestCartridge("front", front);
      store.ingestCartridge("rear", rearWithUnrelated);
      assertVerdict(store, PASS, "SEALED_RELEASED");
      assertVerdict(store, SIDE_PASS_DISJOINT, "SEALED_RELEASED");
      const massAfterFirst = store.auditCurrentState().certifiedReleasedMassKg;
      const occurrences = store.getLedger().getRecordOccurrences(RIG, PASS, 2);
      assert.equal(occurrences.length, 1);
      assert.equal(occurrences[0]?.disposition, "PRIMARY_ACCEPTED");

      // 进程重开后，把同一对卡再送一遍（重开时接续已确定性重算为已受理）。
      const reopened = CartridgeJournalStore.openOrRecover(dir);
      assert.equal(
        reopened.getContinuationRecords().find((c) => c.registrationId === "reg-redelivery")?.status,
        "RECONSTRUCTED_ACCEPTED",
      );
      const redeliverFront = reopened.ingestCartridge("front-again", front);
      const redeliverRear = reopened.ingestCartridge("rear-again", rearWithUnrelated);
      assert.deepEqual(redeliverFront.continuationReceipts, []);
      assert.deepEqual(redeliverRear.continuationReceipts, []);
      assert.equal(reopened.auditCurrentState().certifiedReleasedMassKg, massAfterFirst);
      const occurrencesAfter = reopened.getLedger().getRecordOccurrences(RIG, PASS, 2);
      assert.equal(occurrencesAfter.length, 1);
      const records = reopened.getContinuationRecords().filter((c) => c.registrationId === "reg-redelivery");
      assert.equal(records.length, 1);
      assert.equal(records[0]?.status, "RECONSTRUCTED_ACCEPTED");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("待核原始字节超过两倍 SBR2 最大帧长度时拒绝接续并保留有界证据", () => {
    const built = buildSplitArchive(2, RIG, PASS);
    const splitFrame = built.frames[built.splitFrameIndex];
    assert.ok(splitFrame !== undefined);
    const { front, rear } = cutAt(built.archive, built.frames, built.splitFrameIndex, 1);
    // 在前卡待续片段前注入大段噪声，使保留的待核字节超限。
    const noise = Buffer.alloc(MAX_PENDING_CONTINUATION_BYTES, 0x5a);
    const bloatedFront = Buffer.concat([front, noise]);
    const { store, dir } = openFreshStore();
    try {
      store.registerCardChange({
        registrationId: "reg-oversized",
        frontCardSha256: sha256Hex(bloatedFront), rearCardSha256: sha256Hex(rear),
        rigId: RIG, passId: PASS, affectedSectors: [4],
      });
      store.ingestCartridge("front-bloated", bloatedFront);
      const receipt = store.ingestCartridge("rear", rear);
      assert.equal(receipt.continuationReceipts[0]?.status, "SUSPICIOUS_REVIEW");
      assert.equal(receipt.continuationReceipts[0]?.rejectReasonCode, "CONTINUATION_HELD_BYTES_EXCEEDED");
      assert.equal((receipt.continuationReceipts[0]?.heldByteCount ?? 0) > MAX_PENDING_CONTINUATION_BYTES, true);
      assertVerdict(store, PASS, "CONTINUATION_SUSPECT");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("卡带正常含完整帧时维持原有收录方式，登记校验拦截非法摘要、空扇区与越界扇区", () => {
    const archive = encodeTelemetryArchive(buildSyntheticSealedPassRecords({ revision: 2, rigId: RIG, passId: PASS }));
    const { store, dir } = openFreshStore();
    try {
      const receipt = store.ingestCartridge("normal-cartridge", archive);
      assert.equal(receipt.continuationReceipts.length, 0);
      assertVerdict(store, PASS, "SEALED_RELEASED");
      const cert = store.issueReleaseCertificate("normal-cert", RIG, PASS);
      assert.equal(cert.frameSlices.every((s) => s.splitSegments === undefined), true);
      assert.equal(store.verifyReleaseCertificate(cert.certificateId).valid, true);

      assert.throws(
        () => store.registerCardChange({
          registrationId: "bad-digest", frontCardSha256: "not-a-sha256", rearCardSha256: sha256Hex(Buffer.from("x")),
          rigId: RIG, passId: PASS, affectedSectors: [1],
        }),
        (err: unknown) => err instanceof JournalRegistrationError && err.reasonCode === "REGISTRATION_DIGEST_INVALID",
      );
      assert.throws(
        () => store.registerCardChange({
          registrationId: "empty-sectors", frontCardSha256: sha256Hex(Buffer.from("a")),
          rearCardSha256: sha256Hex(Buffer.from("b")), rigId: RIG, passId: PASS, affectedSectors: [],
        }),
        (err: unknown) => err instanceof JournalRegistrationError && err.reasonCode === "REGISTRATION_SECTORS_INVALID",
      );
      assert.throws(
        () => store.registerCardChange({
          registrationId: "oob-sector", frontCardSha256: sha256Hex(Buffer.from("a")),
          rearCardSha256: sha256Hex(Buffer.from("b")), rigId: RIG, passId: PASS, affectedSectors: [72],
        }),
        (err: unknown) => err instanceof JournalRegistrationError && err.reasonCode === "REGISTRATION_SECTORS_INVALID",
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("前卡单独送达即可查询已收证据，涉事趟次在缺帧补实前始终无法取得正式放行凭据", () => {
    const built = buildSplitArchive(2, RIG, PASS);
    const splitFrame = built.frames[built.splitFrameIndex];
    assert.ok(splitFrame !== undefined);
    const { front, rear } = cutAt(built.archive, built.frames, built.splitFrameIndex, 12);
    const { store, dir } = openFreshStore();
    try {
      store.registerCardChange({
        registrationId: "reg-single-side",
        frontCardSha256: sha256Hex(front), rearCardSha256: sha256Hex(rear),
        rigId: RIG, passId: PASS, affectedSectors: [18, 19],
      });
      store.ingestCartridge("front-only", front);
      const status: CardChangeStatusView = store.getCardChangeStatus("reg-single-side");
      assert.equal(status.frontEvidenceAvailable, true);
      assert.equal(status.rearEvidenceAvailable, false);
      assert.equal(status.continuation?.status, "PENDING_REAR");
      assertVerdict(store, PASS, "CONTINUATION_HOLD");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

/**
 * 只篡改落在后卡待续片段（坏开头）内部的字节，避开其后完好帧。
 */
function tamperWithinSplitFragment(rear: Buffer, rearFrameOffset: number): void {
  const target = Math.max(0, Math.floor(rearFrameOffset / 2));
  rear[target] = ((rear[target] ?? 0) ^ 0xa5) & 0xff;
}
