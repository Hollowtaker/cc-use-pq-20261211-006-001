import * as fs from "node:fs";
import * as path from "node:path";
import { BenchKinematicsLedger, FrameOccurrenceEvidence, IngestCartridgeSummary, SplitFrameSegmentEvidence, StrideCoordinateSnapshot } from "../bench/kinematicsLedger.js";
import { CommissioningAuditReport, PassAuditor } from "../bench/passAuditor.js";
import {
  CardChangeBoundaryFragment, CardChangeRegistration, ContinuationStatus,
  attemptCardChangeContinuation, JournalRegistrationError, ReconstructedFrameRecord,
  validateCardChangeRegistrationBody,
} from "./cardChangeRegistry.js";
import { decodeSingleFrameAt } from "../capsule/envelope.js";
import { scanTelemetryBuffer, StreamScannerOptions, StreamScanResult } from "../capsule/streamScanner.js";
import { CorruptSpan, sha256Hex } from "../types/contracts.js";

export { JournalRegistrationError } from "./cardChangeRegistry.js";
export type { CardChangeRegistration, CardChangeRegistrationBody } from "./cardChangeRegistry.js";

export class JournalIntegrityError extends Error {
  public readonly reasonCode: string;
  public constructor(reasonCode: string, message: string) {
    super(message);
    this.name = "JournalIntegrityError";
    this.reasonCode = reasonCode;
  }
}

export interface StoredCartridgeEntry {
  readonly ingestOrder: number;
  readonly cartridgeId: string;
  readonly blobRelativePath: string;
  readonly byteLength: number;
  readonly rawSha256: string;
  readonly decodedFrameCount: number;
  readonly corruptSpans: readonly CorruptSpan[];
}

export interface CertifiedFrameSliceRef {
  readonly recordSeq: number;
  readonly cartridgeId: string;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly rawSha256: string;
  readonly semanticDigest: string;
  /** 跨卡重构帧：凭据可据此分别在两张原卡上定位物理片段并重新核对。 */
  readonly splitSegments?: readonly SplitFrameSegmentEvidence[];
}

export interface CommissioningReleaseCertificate {
  readonly certificateId: string;
  readonly rigId: number;
  readonly passId: number;
  readonly strideCoordinate: StrideCoordinateSnapshot;
  readonly calibratedMassKg: number;
  readonly peakTorqueNm: number;
  readonly sweepCount: number;
  readonly frameSlices: readonly CertifiedFrameSliceRef[];
  readonly certificateDigest: string;
}

export interface PersistedContinuationRecord {
  readonly registrationId: string;
  readonly status: ContinuationStatus;
  readonly rejectReasonCode?: string;
  readonly rejectReason?: string;
  readonly heldByteCount: number;
  readonly frontCartridgeId?: string;
  readonly rearCartridgeId?: string;
  readonly frontFragment?: CardChangeBoundaryFragment;
  readonly rearFragment?: CardChangeBoundaryFragment;
  readonly reconstructed?: ReconstructedFrameRecord;
}

interface PersistedJournalManifest {
  readonly schemaVersion: 1 | 2;
  readonly entries: readonly StoredCartridgeEntry[];
  readonly certificates: readonly CommissioningReleaseCertificate[];
  readonly cardChangeRegistrations: readonly CardChangeRegistration[];
  readonly continuations: readonly PersistedContinuationRecord[];
  readonly manifestBodySha256: string;
}

export interface CardChangeContinuationReceipt {
  readonly registrationId: string;
  readonly status: ContinuationStatus;
  readonly rejectReasonCode?: string;
  readonly rejectReason?: string;
  readonly heldByteCount: number;
  readonly reconstructed?: ReconstructedFrameRecord;
}

export interface CardChangeStatusView {
  readonly registration: CardChangeRegistration;
  readonly continuation: PersistedContinuationRecord | undefined;
  readonly frontEntry: StoredCartridgeEntry | undefined;
  readonly rearEntry: StoredCartridgeEntry | undefined;
  readonly frontEvidenceAvailable: boolean;
  readonly rearEvidenceAvailable: boolean;
}

export interface CartridgeIngestReceipt {
  readonly entry: StoredCartridgeEntry;
  readonly summary: IngestCartridgeSummary;
  readonly auditReport: CommissioningAuditReport;
  readonly continuationReceipts: readonly CardChangeContinuationReceipt[];
}

export interface CertificateVerificationResult {
  readonly valid: boolean;
  readonly certificateId: string;
  readonly verifiedFrameCount: number;
  readonly failureReason?: string;
}

function sanitizeIdForFilename(id: string): string {
  const cleaned = id.replace(/[^A-Za-z0-9_.-]+/g, "_").slice(0, 48);
  return cleaned.length > 0 ? cleaned : "cartridge";
}

const computeManifestBodyDigest = (
  entries: readonly StoredCartridgeEntry[],
  certificates: readonly CommissioningReleaseCertificate[],
  cardChangeRegistrations: readonly CardChangeRegistration[] = [],
  continuations: readonly PersistedContinuationRecord[] = [],
): string =>
  sha256Hex(JSON.stringify({ schemaVersion: 2, entries, certificates, cardChangeRegistrations, continuations }));

function writeFileAtomic(targetPath: string, data: Uint8Array | string): void {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `${path.basename(targetPath)}.tmp.${process.pid}.${Date.now()}`);
  fs.writeFileSync(tmpPath, data);
  fs.renameSync(tmpPath, targetPath);
}

export class CartridgeJournalStore {
  private readonly storeDir: string;
  private readonly blobsDir: string;
  private readonly manifestPath: string;
  private readonly scannerOptions: StreamScannerOptions;
  private readonly ledger = new BenchKinematicsLedger();
  private readonly auditor = new PassAuditor();
  private readonly entries: StoredCartridgeEntry[] = [];
  private readonly certificates: CommissioningReleaseCertificate[] = [];
  private readonly cardChangeRegistrations: CardChangeRegistration[] = [];
  private readonly continuations = new Map<string, PersistedContinuationRecord>();
  private readonly cleanedTempFiles: string[] = [];

  private constructor(storeDir: string, scannerOptions: StreamScannerOptions = {}) {
    this.storeDir = path.resolve(storeDir);
    this.blobsDir = path.join(this.storeDir, "blobs");
    this.manifestPath = path.join(this.storeDir, "manifest.json");
    this.scannerOptions = { recover: true, ...scannerOptions };
  }

  public static openOrRecover(storeDir: string, scannerOptions: StreamScannerOptions = {}): CartridgeJournalStore {
    const store = new CartridgeJournalStore(storeDir, scannerOptions);
    store.initializeAndReplay();
    return store;
  }

  public getCleanedTempFiles(): readonly string[] { return this.cleanedTempFiles; }
  public getEntries(): readonly StoredCartridgeEntry[] { return [...this.entries]; }
  public getCertificates(): readonly CommissioningReleaseCertificate[] { return [...this.certificates]; }
  public getLedger(): BenchKinematicsLedger { return this.ledger; }
  public auditCurrentState(): CommissioningAuditReport { return this.auditor.auditLedger(this.ledger); }
  public getCardChangeRegistrations(): readonly CardChangeRegistration[] { return [...this.cardChangeRegistrations]; }
  public getContinuationRecords(): readonly PersistedContinuationRecord[] { return [...this.continuations.values()]; }

  /**
   * 接收试车台单独交给值守员的换卡登记。登记一经写入即对接续趟次与受影响扇区建立约束，
   * 任一介质尚未送达时，涉事趟次在缺帧补实前都拿不到正式放行凭据。
   */
  public registerCardChange(body: Parameters<typeof validateCardChangeRegistrationBody>[0]): CardChangeRegistration {
    const registration = validateCardChangeRegistrationBody(body);
    if (this.cardChangeRegistrations.some((r) => r.registrationId === registration.registrationId)) {
      throw new JournalRegistrationError("DUPLICATE_REGISTRATION_ID", `换卡登记编号重复: ${registration.registrationId}`);
    }
    if (this.cardChangeRegistrations.some(
      (r) => r.frontCardSha256 === registration.frontCardSha256 && r.rearCardSha256 === registration.rearCardSha256,
    )) {
      throw new JournalRegistrationError("DUPLICATE_CARD_PAIR", "同一对接续介质已存在换卡登记");
    }
    this.cardChangeRegistrations.push(registration);
    this.ledger.registerContinuationConstraint({
      registrationId: registration.registrationId, rigId: registration.rigId, passId: registration.passId,
      affectedSectors: registration.affectedSectors, status: "PENDING",
      detail: "换卡登记已受理，等待两张介质实收",
    });
    this.persistState();
    this.tryResolveAnyContinuation();
    return registration;
  }

  /** 前卡或后卡单独送达时，先查已收证据与接续判定状态。 */
  public getCardChangeStatus(registrationId: string): CardChangeStatusView {
    const registration = this.cardChangeRegistrations.find((r) => r.registrationId === registrationId);
    if (registration === undefined) throw new JournalRegistrationError("REGISTRATION_NOT_FOUND", `未找到换卡登记: ${registrationId}`);
    const frontEntry = this.entries.find((e) => e.rawSha256 === registration.frontCardSha256);
    const rearEntry = this.entries.find((e) => e.rawSha256 === registration.rearCardSha256);
    return {
      registration,
      continuation: this.continuations.get(registrationId),
      frontEntry, rearEntry,
      frontEvidenceAvailable: frontEntry !== undefined,
      rearEvidenceAvailable: rearEntry !== undefined,
    };
  }

  public ingestCartridge(cartridgeId: string, rawBytes: Uint8Array): CartridgeIngestReceipt {
    if (cartridgeId.trim().length === 0) throw new JournalIntegrityError("EMPTY_CARTRIDGE_ID", "卡带标识不得为空");
    const order = this.entries.length + 1;
    const fileName = `${String(order).padStart(4, "0")}-${sanitizeIdForFilename(cartridgeId)}.bin`;
    const relativeBlob = path.posix.join("blobs", fileName);
    const rawCopy = Buffer.from(rawBytes);
    writeFileAtomic(path.join(this.storeDir, "blobs", fileName), rawCopy);

    const scanResult = scanTelemetryBuffer(rawCopy, this.scannerOptions);
    const entry: StoredCartridgeEntry = {
      ingestOrder: order, cartridgeId, blobRelativePath: relativeBlob, byteLength: rawCopy.length,
      rawSha256: sha256Hex(rawCopy), decodedFrameCount: scanResult.frames.length, corruptSpans: scanResult.corruptSpans,
    };
    this.entries.push(entry);
    const summary = this.ledger.ingestScanResult(cartridgeId, scanResult);
    this.persistState();
    const continuationReceipts = this.tryResolveAnyContinuation();
    return { entry, summary, auditReport: this.auditor.auditLedger(this.ledger), continuationReceipts };
  }

  /**
   * 扫描全部登记：两张介质均已实收时尝试接续重构。
   * 对同一对卡的重复送达（含进程重开后）保持幂等，排料只入账一次。
   */
  private tryResolveAnyContinuation(): CardChangeContinuationReceipt[] {
    const receipts: CardChangeContinuationReceipt[] = [];
    for (const registration of this.cardChangeRegistrations) {
      const existing = this.continuations.get(registration.registrationId);
      if (existing !== undefined && (existing.status === "RECONSTRUCTED_ACCEPTED" || existing.status === "SUSPICIOUS_REVIEW")) continue;
      const frontEntry = this.entries.find((e) => e.rawSha256 === registration.frontCardSha256);
      const rearEntry = this.entries.find((e) => e.rawSha256 === registration.rearCardSha256);
      if (frontEntry === undefined || rearEntry === undefined) {
        const status: ContinuationStatus = frontEntry === undefined && rearEntry === undefined
          ? "WAITING_BOTH"
          : frontEntry === undefined ? "PENDING_FRONT" : "PENDING_REAR";
        const pendingRecord: PersistedContinuationRecord = {
          registrationId: registration.registrationId, status, heldByteCount: 0,
          frontCartridgeId: frontEntry?.cartridgeId, rearCartridgeId: rearEntry?.cartridgeId,
        };
        this.continuations.set(registration.registrationId, pendingRecord);
        this.ledger.registerContinuationConstraint({
          registrationId: registration.registrationId, rigId: registration.rigId, passId: registration.passId,
          affectedSectors: registration.affectedSectors, status: "PENDING",
          detail: `等待介质实收 (${status})`,
        });
        this.persistState();
        receipts.push(this.toReceipt(pendingRecord));
        continue;
      }

      const frontScan = this.loadScannedEntry(frontEntry);
      const rearScan = this.loadScannedEntry(rearEntry);
      if (frontScan === undefined || rearScan === undefined) continue;
      const attempt = attemptCardChangeContinuation(
        registration,
        { cartridgeId: frontEntry.cartridgeId, rawBytes: frontScan.rawBytes, scan: frontScan.scan },
        { cartridgeId: rearEntry.cartridgeId, rawBytes: rearScan.rawBytes, scan: rearScan.scan },
      );

      if (!attempt.ok) {
        const record: PersistedContinuationRecord = {
          registrationId: registration.registrationId,
          status: "SUSPICIOUS_REVIEW",
          rejectReasonCode: attempt.reasonCode,
          rejectReason: attempt.reason,
          heldByteCount: attempt.heldByteCount,
          frontCartridgeId: frontEntry.cartridgeId,
          rearCartridgeId: rearEntry.cartridgeId,
          ...(attempt.frontFragment !== undefined ? { frontFragment: attempt.frontFragment } : {}),
          ...(attempt.rearFragment !== undefined ? { rearFragment: attempt.rearFragment } : {}),
        };
        this.continuations.set(registration.registrationId, record);
        this.ledger.registerContinuationConstraint({
          registrationId: registration.registrationId, rigId: registration.rigId, passId: registration.passId,
          affectedSectors: registration.affectedSectors, status: "SUSPECT", detail: attempt.reason,
        });
        this.persistState();
        receipts.push(this.toReceipt(record));
        continue;
      }

      const { frame, frontFragment, rearFragment, heldByteCount } = attempt;
      const splitSegments: SplitFrameSegmentEvidence[] = [
        {
          cartridgeId: frontFragment.cartridgeId, startOffset: frontFragment.startOffset,
          endOffset: frontFragment.endOffset, rawSha256: frontFragment.rawSha256,
        },
        {
          cartridgeId: rearFragment.cartridgeId, startOffset: rearFragment.startOffset,
          endOffset: rearFragment.endOffset, rawSha256: rearFragment.rawSha256,
        },
      ];
      const disposition = this.ledger.ingestReconstructedFrame(frame, frontFragment.cartridgeId, splitSegments);
      if (disposition !== "SEQUENCE_PAYLOAD_CONFLICT") {
        // 跨卡趟次按设备写入时有效的标定与封签前订正重算（兼容后卡先到、前卡补到的乱序送达）。
        this.ledger.rebindPassCalibration(registration.rigId, registration.passId);
      }
      const reconstructed: ReconstructedFrameRecord = {
        recordSeq: frame.recordSeq,
        frameByteLength: frame.rawBytes.length,
        joinedRawSha256: frame.rawSha256,
        semanticDigest: frame.semanticDigest,
        frontFragment, rearFragment,
      };
      const record: PersistedContinuationRecord = {
        registrationId: registration.registrationId,
        status: "RECONSTRUCTED_ACCEPTED",
        heldByteCount,
        frontCartridgeId: frontEntry.cartridgeId,
        rearCartridgeId: rearEntry.cartridgeId,
        frontFragment, rearFragment, reconstructed,
      };
      this.continuations.set(registration.registrationId, record);
      this.ledger.registerContinuationConstraint({
        registrationId: registration.registrationId, rigId: registration.rigId, passId: registration.passId,
        affectedSectors: registration.affectedSectors,
        status: disposition === "SEQUENCE_PAYLOAD_CONFLICT" ? "SUSPECT" : "ACCEPTED",
        detail: `跨卡帧序号 ${frame.recordSeq} 重构入账 (${disposition})`,
      });
      this.persistState();
      receipts.push(this.toReceipt(record));
    }
    return receipts;
  }

  private toReceipt(record: PersistedContinuationRecord): CardChangeContinuationReceipt {
    return {
      registrationId: record.registrationId,
      status: record.status,
      ...(record.rejectReasonCode !== undefined ? { rejectReasonCode: record.rejectReasonCode } : {}),
      ...(record.rejectReason !== undefined ? { rejectReason: record.rejectReason } : {}),
      heldByteCount: record.heldByteCount,
      ...(record.reconstructed !== undefined ? { reconstructed: record.reconstructed } : {}),
    };
  }

  private loadScannedEntry(entry: StoredCartridgeEntry): { rawBytes: Buffer; scan: StreamScanResult } | undefined {
    const blobPath = path.join(this.storeDir, entry.blobRelativePath);
    if (!fs.existsSync(blobPath)) return undefined;
    const rawBytes = fs.readFileSync(blobPath);
    return { rawBytes, scan: scanTelemetryBuffer(rawBytes, this.scannerOptions) };
  }

  public issueReleaseCertificate(certificateId: string, rigId: number, passId: number): CommissioningReleaseCertificate {
    if (this.certificates.some((c) => c.certificateId === certificateId)) {
      throw new JournalIntegrityError("DUPLICATE_CERTIFICATE_ID", `放行凭据编号重复: ${certificateId}`);
    }
    const verdict = this.auditor.auditLedger(this.ledger).passes.find((p) => p.rigId === rigId && p.passId === passId);
    if (verdict === undefined) throw new JournalIntegrityError("PASS_NOT_FOUND", `未找到机组 ${rigId} 趟次 ${passId}`);
    if (verdict.status !== "SEALED_RELEASED") throw new JournalIntegrityError("PASS_NOT_RELEASABLE", `趟次状态为 ${verdict.status}，禁止放行`);
    const passState = this.ledger.getPassState(rigId, passId);
    if (passState === undefined) throw new JournalIntegrityError("PASS_NOT_FOUND", "台账缺少对应趟次状态");

    const frameSlices: CertifiedFrameSliceRef[] = [];
    for (const seq of [...passState.acceptedSeqs.keys()].sort((a, b) => a - b)) {
      const primary: FrameOccurrenceEvidence | undefined = this.ledger.getRecordOccurrences(rigId, passId, seq).find((o) => o.disposition === "PRIMARY_ACCEPTED");
      if (primary === undefined) throw new JournalIntegrityError("MISSING_PRIMARY_EVIDENCE", `序号 ${seq} 缺少主证据记录`);
      frameSlices.push({
        recordSeq: seq, cartridgeId: primary.cartridgeId, startOffset: primary.startOffset,
        endOffset: primary.endOffset, rawSha256: primary.rawSha256, semanticDigest: primary.semanticDigest,
        ...(primary.splitSegments !== undefined ? { splitSegments: primary.splitSegments.map((s) => ({ ...s })) } : {}),
      });
    }
    const bodyForDigest = {
      certificateId, rigId, passId, strideCoordinate: this.ledger.getStrideSnapshot(rigId, verdict.strideIndex),
      calibratedMassKg: verdict.calibratedMassKg, peakTorqueNm: verdict.peakTorqueNm, sweepCount: verdict.observedSweepCount, frameSlices,
    };
    const certificate: CommissioningReleaseCertificate = { ...bodyForDigest, certificateDigest: sha256Hex(JSON.stringify(bodyForDigest)) };
    this.certificates.push(certificate);
    this.persistState();
    return certificate;
  }

  public verifyReleaseCertificate(certificateId: string): CertificateVerificationResult {
    const cert = this.certificates.find((c) => c.certificateId === certificateId);
    if (cert === undefined) return { valid: false, certificateId, verifiedFrameCount: 0, failureReason: "未找到指定放行凭据" };
    const expectedDigest = sha256Hex(JSON.stringify({
      certificateId: cert.certificateId, rigId: cert.rigId, passId: cert.passId, strideCoordinate: cert.strideCoordinate,
      calibratedMassKg: cert.calibratedMassKg, peakTorqueNm: cert.peakTorqueNm, sweepCount: cert.sweepCount, frameSlices: cert.frameSlices,
    }));
    if (expectedDigest !== cert.certificateDigest) return { valid: false, certificateId, verifiedFrameCount: 0, failureReason: "放行凭据签名摘要不匹配" };

    let verifiedCount = 0;
    for (const sliceRef of cert.frameSlices) {
      if (sliceRef.splitSegments !== undefined) {
        // 跨卡帧：分别从两张原卡取出物理片段，相接后按原格式重新核对。
        const joinedChunks: Buffer[] = [];
        for (const segment of sliceRef.splitSegments) {
          const segmentFailure = this.verifyPhysicalSegment(segment, certificateId, verifiedCount);
          if (segmentFailure !== undefined) return segmentFailure;
          const entry = this.entries.find((e) => e.cartridgeId === segment.cartridgeId);
          if (entry === undefined) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: `缺少卡带卷: ${segment.cartridgeId}` };
          const blob = fs.readFileSync(path.join(this.storeDir, entry.blobRelativePath));
          joinedChunks.push(Buffer.from(blob.subarray(segment.startOffset, segment.endOffset)));
        }
        const joined = Buffer.concat(joinedChunks);
        if (sha256Hex(joined) !== sliceRef.rawSha256) {
          return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "跨卡相接原始字节哈希不匹配" };
        }
        try {
          if (decodeSingleFrameAt(joined, 0, sliceRef.startOffset).semanticDigest !== sliceRef.semanticDigest) {
            return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "跨卡相接帧重解码逻辑摘要不一致" };
          }
        } catch (err) {
          return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: `跨卡相接帧重解码失败: ${String(err)}` };
        }
        verifiedCount += 1;
        continue;
      }

      const entry = this.entries.find((e) => e.cartridgeId === sliceRef.cartridgeId);
      if (entry === undefined) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: `缺少卡带卷: ${sliceRef.cartridgeId}` };
      const blobPath = path.join(this.storeDir, entry.blobRelativePath);
      if (!fs.existsSync(blobPath)) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "卡带原件缺失" };
      const blob = fs.readFileSync(blobPath);
      if (sliceRef.startOffset < 0 || sliceRef.endOffset > blob.length || sliceRef.startOffset >= sliceRef.endOffset) {
        return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "帧偏移越界" };
      }
      const rawSlice = blob.subarray(sliceRef.startOffset, sliceRef.endOffset);
      if (sha256Hex(rawSlice) !== sliceRef.rawSha256) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "原始字节哈希不匹配" };
      try {
        if (decodeSingleFrameAt(rawSlice, 0, sliceRef.startOffset).semanticDigest !== sliceRef.semanticDigest) {
          return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "重解码逻辑摘要不一致" };
        }
      } catch (err) {
        return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: `重解码失败: ${String(err)}` };
      }
      verifiedCount += 1;
    }
    return { valid: true, certificateId, verifiedFrameCount: verifiedCount };
  }

  private verifyPhysicalSegment(
    segment: SplitFrameSegmentEvidence, certificateId: string, verifiedCount: number,
  ): CertificateVerificationResult | undefined {
    const entry = this.entries.find((e) => e.cartridgeId === segment.cartridgeId);
    if (entry === undefined) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: `缺少卡带卷: ${segment.cartridgeId}` };
    const blobPath = path.join(this.storeDir, entry.blobRelativePath);
    if (!fs.existsSync(blobPath)) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "卡带原件缺失" };
    const blob = fs.readFileSync(blobPath);
    if (segment.startOffset < 0 || segment.endOffset > blob.length || segment.startOffset >= segment.endOffset) {
      return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "跨卡片段偏移越界" };
    }
    if (sha256Hex(blob.subarray(segment.startOffset, segment.endOffset)) !== segment.rawSha256) {
      return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: `卡带 ${segment.cartridgeId} 片段原始字节哈希不匹配` };
    }
    return undefined;
  }

  private initializeAndReplay(): void {
    fs.mkdirSync(this.blobsDir, { recursive: true });
    this.cleanupLeftoverTempFiles(this.storeDir);
    this.cleanupLeftoverTempFiles(this.blobsDir);
    if (!fs.existsSync(this.manifestPath)) return;

    let parsed: PersistedJournalManifest;
    try {
      parsed = JSON.parse(fs.readFileSync(this.manifestPath, "utf8")) as PersistedJournalManifest;
    } catch (err) {
      throw new JournalIntegrityError("MANIFEST_CORRUPT_JSON", `卡带清单无法解析: ${String(err)}`);
    }
    if ((parsed.schemaVersion !== 1 && parsed.schemaVersion !== 2)
      || !Array.isArray(parsed.entries) || !Array.isArray(parsed.certificates)) {
      throw new JournalIntegrityError("MANIFEST_SCHEMA_INVALID", "卡带清单结构版本非法");
    }
    const persistedRegistrations = parsed.schemaVersion === 2 && Array.isArray(parsed.cardChangeRegistrations)
      ? parsed.cardChangeRegistrations : [];
    const persistedContinuations = parsed.schemaVersion === 2 && Array.isArray(parsed.continuations)
      ? parsed.continuations : [];
    if (parsed.manifestBodySha256
      !== computeManifestBodyDigest(parsed.entries, parsed.certificates, persistedRegistrations, persistedContinuations)) {
      throw new JournalIntegrityError("MANIFEST_DIGEST_MISMATCH", "卡带清单摘要校验失败");
    }
    for (const entry of parsed.entries) {
      const blobPath = path.join(this.storeDir, entry.blobRelativePath);
      if (!fs.existsSync(blobPath)) throw new JournalIntegrityError("BLOB_MISSING", `卡带原件缺失: ${entry.blobRelativePath}`);
      const rawBytes = fs.readFileSync(blobPath);
      if (rawBytes.length !== entry.byteLength || sha256Hex(rawBytes) !== entry.rawSha256) {
        throw new JournalIntegrityError("BLOB_HASH_MISMATCH", `卡带原件哈希与清单不符: ${entry.cartridgeId}`);
      }
      this.entries.push(entry);
      this.ledger.ingestScanResult(entry.cartridgeId, scanTelemetryBuffer(rawBytes, this.scannerOptions));
    }
    // 重放换卡登记与接续判定：完全由原始卡带字节确定性重算，保证进程重开后状态一致且不重复入账。
    for (const registration of persistedRegistrations) this.cardChangeRegistrations.push(registration);
    this.tryResolveAnyContinuation();
    for (const cert of parsed.certificates) this.certificates.push(cert);
  }

  private cleanupLeftoverTempFiles(dirPath: string): void {
    if (!fs.existsSync(dirPath)) return;
    for (const item of fs.readdirSync(dirPath)) {
      if (item.includes(".tmp.")) {
        const full = path.join(dirPath, item);
        fs.rmSync(full, { force: true });
        this.cleanedTempFiles.push(full);
      }
    }
  }

  private persistState(): void {
    writeFileAtomic(this.manifestPath, JSON.stringify({
      schemaVersion: 2,
      entries: this.entries,
      certificates: this.certificates,
      cardChangeRegistrations: this.cardChangeRegistrations,
      continuations: [...this.continuations.values()],
      manifestBodySha256: computeManifestBodyDigest(
        this.entries, this.certificates, this.cardChangeRegistrations, [...this.continuations.values()],
      ),
    }, null, 2));
  }
}
