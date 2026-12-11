import { decodeSingleFrameAt } from "../capsule/envelope.js";
import { StreamScanResult } from "../capsule/streamScanner.js";
import {
  CodecFaultError, computeSectorMaskTriple, DecodedTelemetryFrame, MAX_FRAME_BYTE_LENGTH,
  MIN_FRAME_BYTE_LENGTH, RecordKind, sha256Hex,
} from "../types/contracts.js";

/**
 * 一次断点最多牵涉一条原协议帧，接续判定保留的待核原始字节不得超过两倍 SBR2 最大帧长度。
 */
export const MAX_PENDING_CONTINUATION_BYTES = 2 * MAX_FRAME_BYTE_LENGTH;

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export type ContinuationRejectCode =
  | "CARD_DIGEST_MISMATCH"
  | "CONTINUATION_FRAGMENT_MISSING"
  | "CONTINUATION_HELD_BYTES_EXCEEDED"
  | "CONTINUATION_FRAME_INVALID"
  | "CONTINUATION_SCOPE_MISMATCH";

export type ContinuationStatus =
  | "WAITING_BOTH"
  | "PENDING_FRONT"
  | "PENDING_REAR"
  | "RECONSTRUCTED_ACCEPTED"
  | "SUSPICIOUS_REVIEW";

export interface CardChangeRegistrationBody {
  readonly registrationId: string;
  readonly frontCardSha256: string;
  readonly rearCardSha256: string;
  readonly rigId: number;
  readonly passId: number;
  readonly affectedSectors: readonly number[];
}

export interface CardChangeRegistration extends CardChangeRegistrationBody {
  readonly affectedSectors: readonly number[];
  readonly registrationDigest: string;
}

export interface CardChangeBoundaryFragment {
  readonly cartridgeId: string;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly byteLength: number;
  readonly rawSha256: string;
}

export interface ReconstructedFrameRecord {
  readonly recordSeq: number;
  readonly frameByteLength: number;
  readonly joinedRawSha256: string;
  readonly semanticDigest: string;
  readonly frontFragment: CardChangeBoundaryFragment;
  readonly rearFragment: CardChangeBoundaryFragment;
}

export interface ContinuationAttemptSuccess {
  readonly ok: true;
  readonly frame: DecodedTelemetryFrame;
  readonly frontFragment: CardChangeBoundaryFragment;
  readonly rearFragment: CardChangeBoundaryFragment;
  readonly heldByteCount: number;
}

export interface ContinuationAttemptFailure {
  readonly ok: false;
  readonly reasonCode: ContinuationRejectCode;
  readonly reason: string;
  readonly frontFragment?: CardChangeBoundaryFragment;
  readonly rearFragment?: CardChangeBoundaryFragment;
  readonly heldByteCount: number;
}

export type ContinuationAttempt = ContinuationAttemptSuccess | ContinuationAttemptFailure;

export interface CardChangeSideMaterial {
  readonly cartridgeId: string;
  readonly rawBytes: Uint8Array;
  readonly scan: StreamScanResult;
}

function canonicalRegistrationJson(body: CardChangeRegistrationBody): string {
  return JSON.stringify({
    registrationId: body.registrationId,
    frontCardSha256: body.frontCardSha256,
    rearCardSha256: body.rearCardSha256,
    rigId: body.rigId,
    passId: body.passId,
    affectedSectors: [...body.affectedSectors].sort((a, b) => a - b),
  });
}

export function computeCardChangeRegistrationDigest(body: CardChangeRegistrationBody): string {
  return sha256Hex(canonicalRegistrationJson(body));
}

export function validateCardChangeRegistrationBody(body: CardChangeRegistrationBody): CardChangeRegistration {
  if (typeof body.registrationId !== "string" || body.registrationId.trim().length === 0) {
    throw new JournalRegistrationError("EMPTY_REGISTRATION_ID", "换卡登记编号不得为空");
  }
  if (!SHA256_HEX_RE.test(body.frontCardSha256) || !SHA256_HEX_RE.test(body.rearCardSha256)) {
    throw new JournalRegistrationError("REGISTRATION_DIGEST_INVALID", "介质内容摘要必须为 64 位小写十六进制 SHA-256");
  }
  if (body.frontCardSha256 === body.rearCardSha256) {
    throw new JournalRegistrationError("REGISTRATION_SAME_MEDIA", "一对相接介质的内容摘要不得相同");
  }
  if (!Number.isInteger(body.rigId) || body.rigId < 1 || body.rigId > 65535) {
    throw new JournalRegistrationError("REGISTRATION_SCOPE_INVALID", `登记机组号非法: ${body.rigId}`);
  }
  if (!Number.isInteger(body.passId) || body.passId < 1 || body.passId > 65535) {
    throw new JournalRegistrationError("REGISTRATION_SCOPE_INVALID", `登记趟次号非法: ${body.passId}`);
  }
  if (!Array.isArray(body.affectedSectors) || body.affectedSectors.length === 0) {
    throw new JournalRegistrationError("REGISTRATION_SECTORS_INVALID", "换卡登记必须至少声明一个受影响台阶扇区");
  }
  if (new Set(body.affectedSectors).size !== body.affectedSectors.length) {
    throw new JournalRegistrationError("REGISTRATION_SECTORS_INVALID", "受影响台阶扇区存在重复项");
  }
  // computeSectorMaskTriple 会拦截越界扇区索引，统一包装为登记校验错误。
  try {
    computeSectorMaskTriple(body.affectedSectors);
  } catch (err) {
    const reason = err instanceof CodecFaultError ? err.message : String(err);
    throw new JournalRegistrationError("REGISTRATION_SECTORS_INVALID", `受影响台阶扇区非法: ${reason}`);
  }
  return {
    registrationId: body.registrationId.trim(),
    frontCardSha256: body.frontCardSha256,
    rearCardSha256: body.rearCardSha256,
    rigId: body.rigId,
    passId: body.passId,
    affectedSectors: [...body.affectedSectors].sort((a, b) => a - b),
    registrationDigest: computeCardChangeRegistrationDigest(body),
  };
}

export class JournalRegistrationError extends Error {
  public readonly reasonCode: string;
  public constructor(reasonCode: string, message: string) {
    super(message);
    this.name = "JournalRegistrationError";
    this.reasonCode = reasonCode;
  }
}

/**
 * 前卡的待续片段是卡带物理末尾、最后一个完好帧之后的全部字节。
 */
export function extractTrailingFragment(
  cartridgeId: string, rawBytes: Uint8Array, scan: StreamScanResult,
): CardChangeBoundaryFragment | null {
  let lastFrameEnd = 0;
  for (const frame of scan.frames) if (frame.endOffset > lastFrameEnd) lastFrameEnd = frame.endOffset;
  if (lastFrameEnd >= rawBytes.length) return null;
  const slice = rawBytes.subarray(lastFrameEnd);
  return {
    cartridgeId, startOffset: lastFrameEnd, endOffset: rawBytes.length,
    byteLength: slice.length, rawSha256: sha256Hex(slice),
  };
}

/**
 * 后卡的待续片段是卡带物理开头、第一个完好帧之前的全部字节。
 */
export function extractLeadingFragment(
  cartridgeId: string, rawBytes: Uint8Array, scan: StreamScanResult,
): CardChangeBoundaryFragment | null {
  let firstFrameStart = rawBytes.length;
  for (const frame of scan.frames) if (frame.startOffset < firstFrameStart) firstFrameStart = frame.startOffset;
  if (firstFrameStart <= 0) return null;
  const slice = rawBytes.subarray(0, firstFrameStart);
  return {
    cartridgeId, startOffset: 0, endOffset: firstFrameStart,
    byteLength: slice.length, rawSha256: sha256Hex(slice),
  };
}

/**
 * 把前卡末尾与后卡开头的待核原始字节相接，按原 SBR2 格式校验重构唯一一条协议帧。
 * 任一步骤不成立都返回结构化拒绝原因，交由复核员处理，绝不猜测补字节。
 */
export function attemptCardChangeContinuation(
  registration: CardChangeRegistration,
  front: CardChangeSideMaterial,
  rear: CardChangeSideMaterial,
): ContinuationAttempt {
  const frontFragment = extractTrailingFragment(front.cartridgeId, front.rawBytes, front.scan);
  const rearFragment = extractLeadingFragment(rear.cartridgeId, rear.rawBytes, rear.scan);
  if (frontFragment === null || rearFragment === null) {
    return {
      ok: false, reasonCode: "CONTINUATION_FRAGMENT_MISSING",
      reason: "相接介质缺少物理边界待续片段，断点登记与实收内容不符",
      ...(frontFragment !== null ? { frontFragment } : {}),
      ...(rearFragment !== null ? { rearFragment } : {}),
      heldByteCount: (frontFragment?.byteLength ?? 0) + (rearFragment?.byteLength ?? 0),
    };
  }

  const heldByteCount = frontFragment.byteLength + rearFragment.byteLength;
  if (heldByteCount > MAX_PENDING_CONTINUATION_BYTES) {
    return {
      ok: false, reasonCode: "CONTINUATION_HELD_BYTES_EXCEEDED",
      reason: `待核原始字节 ${heldByteCount} 超过两倍 SBR2 最大帧长度上限 ${MAX_PENDING_CONTINUATION_BYTES}`,
      frontFragment, rearFragment, heldByteCount,
    };
  }

  const frontBytes = front.rawBytes.subarray(frontFragment.startOffset, frontFragment.endOffset);
  const rearBytes = rear.rawBytes.subarray(rearFragment.startOffset, rearFragment.endOffset);
  const joined = Buffer.concat([Buffer.from(frontBytes), Buffer.from(rearBytes)]);
  if (joined.length < MIN_FRAME_BYTE_LENGTH || joined.length > MAX_FRAME_BYTE_LENGTH) {
    return {
      ok: false, reasonCode: "CONTINUATION_FRAME_INVALID",
      reason: `相接字节总长 ${joined.length} 不在单条 SBR2 帧长度区间内`,
      frontFragment, rearFragment, heldByteCount,
    };
  }

  let frame: DecodedTelemetryFrame;
  try {
    frame = decodeSingleFrameAt(joined, 0, 0);
  } catch (err) {
    return {
      ok: false, reasonCode: "CONTINUATION_FRAME_INVALID",
      reason: `两段相接后无法通过原格式校验: ${String(err)}`,
      frontFragment, rearFragment, heldByteCount,
    };
  }
  // 相接结果必须恰好是一条完整帧，不许多余字节或第二条帧。
  if (frame.endOffset !== joined.length) {
    return {
      ok: false, reasonCode: "CONTINUATION_FRAME_INVALID",
      reason: "相接字节重构出帧后仍有残留，一次断点只能牵涉一条原协议帧",
      frontFragment, rearFragment, heldByteCount,
    };
  }
  if (frame.revision !== 2 || frame.payload.kind !== RecordKind.SLEW_SECTOR_SWEEP
    || frame.rigId !== registration.rigId || frame.passId !== registration.passId) {
    return {
      ok: false, reasonCode: "CONTINUATION_SCOPE_MISMATCH",
      reason: `重构帧指向 ${frame.rigId}/${frame.passId} 类型 ${frame.payload.kind}，与登记接续范围 ${registration.rigId}/${registration.passId} 的 SBR2 排料记录不符`,
      frontFragment, rearFragment, heldByteCount,
    };
  }
  return { ok: true, frame, frontFragment, rearFragment, heldByteCount };
}
