import {
  CodecFaultCode, CodecFaultError, CorruptSpan, DecodedTelemetryFrame,
  HEADER_BYTE_LENGTH, MAX_FRAME_BYTE_LENGTH, sha256Hex,
} from "../types/contracts.js";
import { decodeSingleFrameAt, isSyncMagicPrefix, parseFrameHeader } from "./envelope.js";

export interface StreamScannerOptions {
  readonly recover?: boolean;
  readonly requireNextBoundaryOnResync?: boolean;
  readonly maxResyncSkipBytes?: number;
  readonly maxTotalDecodedBytes?: number;
  readonly maxBufferedBytes?: number;
}

export interface StreamScanResult {
  readonly frames: readonly DecodedTelemetryFrame[];
  readonly corruptSpans: readonly CorruptSpan[];
  readonly totalBytesProcessed: number;
  readonly totalDecodedFrameBytes: number;
  readonly haltedFault?: { readonly faultCode: CodecFaultCode; readonly message: string; readonly byteOffset: number };
}

export class StreamScanner {
  private readonly recover: boolean;
  private readonly requireNextBoundaryOnResync: boolean;
  private readonly maxResyncSkipBytes: number;
  private readonly maxTotalDecodedBytes: number;
  private readonly maxBufferedBytes: number;

  private pending: Buffer = Buffer.alloc(0);
  private baseOffset = 0;
  private eofReached = false;
  private halted = false;
  private corruptActive = false;
  private corruptReasonCode: CodecFaultCode = "BAD_SYNC_MAGIC";
  private corruptReasonDetail = "";
  private knownOuterFrameSpan = 0;
  private resyncProbeOffset = 1;

  private readonly decodedFrames: DecodedTelemetryFrame[] = [];
  private readonly detectedSpans: CorruptSpan[] = [];
  private decodedFrameBytes = 0;
  private haltedFaultInfo: { readonly faultCode: CodecFaultCode; readonly message: string; readonly byteOffset: number } | undefined;

  public constructor(options: StreamScannerOptions = {}) {
    this.recover = options.recover ?? true;
    this.requireNextBoundaryOnResync = options.requireNextBoundaryOnResync ?? true;
    this.maxResyncSkipBytes = options.maxResyncSkipBytes ?? 4096;
    this.maxTotalDecodedBytes = options.maxTotalDecodedBytes ?? 16 * 1024 * 1024;
    this.maxBufferedBytes = options.maxBufferedBytes ?? this.maxResyncSkipBytes + MAX_FRAME_BYTE_LENGTH + HEADER_BYTE_LENGTH + 1024;
  }

  public pushChunk(chunk: Uint8Array): void {
    if (this.halted || this.eofReached || chunk.length === 0) return;
    let cursor = 0;
    const stepCap = Math.max(2048, MAX_FRAME_BYTE_LENGTH);
    while (cursor < chunk.length && !this.halted) {
      const slice = chunk.subarray(cursor, cursor + Math.max(1, Math.min(stepCap, chunk.length - cursor)));
      cursor += slice.length;
      this.pending = this.pending.length === 0 ? Buffer.from(slice) : Buffer.concat([this.pending, Buffer.from(slice)]);
      this.drainBuffer();
      if (!this.halted && this.pending.length > this.maxBufferedBytes) {
        this.haltWithFault("SESSION_MEMORY_BUDGET_EXCEEDED", `暂存区 ${this.pending.length} 超出上限`, this.baseOffset);
      }
    }
  }

  public finish(): StreamScanResult {
    if (!this.eofReached && !this.halted) {
      this.eofReached = true;
      this.drainBuffer();
    }
    return this.snapshot();
  }

  public snapshot(): StreamScanResult {
    return {
      frames: [...this.decodedFrames], corruptSpans: [...this.detectedSpans],
      totalBytesProcessed: this.baseOffset + (this.halted ? 0 : this.pending.length),
      totalDecodedFrameBytes: this.decodedFrameBytes,
      ...(this.haltedFaultInfo !== undefined ? { haltedFault: this.haltedFaultInfo } : {}),
    };
  }

  private haltWithFault(code: CodecFaultCode, message: string, byteOffset: number): void {
    this.halted = true;
    this.haltedFaultInfo = { faultCode: code, message, byteOffset };
  }

  private consumePending(byteCount: number): void {
    if (byteCount <= 0) return;
    this.pending = byteCount >= this.pending.length ? Buffer.alloc(0) : Buffer.from(this.pending.subarray(byteCount));
    this.baseOffset += byteCount;
  }

  private emitCorruptSpan(byteCount: number): void {
    const rawSlice = this.pending.subarray(0, byteCount);
    this.detectedSpans.push({
      startOffset: this.baseOffset, endOffset: this.baseOffset + byteCount, byteLength: byteCount,
      faultCode: this.corruptReasonCode, detail: this.corruptReasonDetail, rawSha256: sha256Hex(rawSlice),
    });
    this.consumePending(byteCount);
    this.corruptActive = false;
    this.knownOuterFrameSpan = 0;
    this.resyncProbeOffset = 1;
  }

  private enterCorruptOrHalt(err: unknown, outerSpan = 0): void {
    const fault = err instanceof CodecFaultError ? err : new CodecFaultError("BAD_SYNC_MAGIC", String(err), this.baseOffset);
    if (!this.recover) {
      this.haltWithFault(fault.faultCode, fault.message, fault.byteOffset);
      return;
    }
    this.corruptActive = true;
    this.corruptReasonCode = fault.faultCode;
    this.corruptReasonDetail = fault.message;
    this.knownOuterFrameSpan = outerSpan;
    this.resyncProbeOffset = 1;
  }

  private drainBuffer(): void {
    while (!this.halted && this.pending.length > 0) {
      if (!(!this.corruptActive ? this.stepAligned() : this.stepResync())) break;
    }
  }

  private stepAligned(): boolean {
    if (this.pending.length < HEADER_BYTE_LENGTH) {
      if (!this.eofReached) return false;
      const code: CodecFaultCode = this.pending.length >= 4 && !isSyncMagicPrefix(this.pending, 0) ? "BAD_SYNC_MAGIC" : "FRAME_TRUNCATED";
      const err = new CodecFaultError(code, `流末尾残留 ${this.pending.length} 字节不足帧头`, this.baseOffset);
      if (!this.recover) { this.haltWithFault(err.faultCode, err.message, err.byteOffset); return false; }
      this.corruptActive = true; this.corruptReasonCode = err.faultCode; this.corruptReasonDetail = err.message;
      this.emitCorruptSpan(this.pending.length);
      return true;
    }
    let totalFrameLength: number;
    try {
      totalFrameLength = parseFrameHeader(this.pending, 0, this.baseOffset).totalFrameLength;
    } catch (err) {
      this.enterCorruptOrHalt(err);
      return !this.halted;
    }
    if (this.pending.length < totalFrameLength && !this.eofReached) return false;
    let frame: DecodedTelemetryFrame;
    try {
      frame = decodeSingleFrameAt(this.pending, 0, this.baseOffset);
    } catch (err) {
      this.enterCorruptOrHalt(err, totalFrameLength);
      return !this.halted;
    }
    if (this.decodedFrameBytes + frame.rawBytes.length > this.maxTotalDecodedBytes) {
      this.haltWithFault("SESSION_MEMORY_BUDGET_EXCEEDED", `累计解码超过上限 ${this.maxTotalDecodedBytes}`, this.baseOffset);
      return false;
    }
    this.decodedFrames.push(frame);
    this.decodedFrameBytes += frame.rawBytes.length;
    this.consumePending(totalFrameLength);
    return true;
  }

  private stepResync(): boolean {
    while (this.resyncProbeOffset <= this.maxResyncSkipBytes) {
      const probe = this.resyncProbeOffset;
      const remaining = this.pending.length - probe;
      if (remaining < 4) {
        if (this.eofReached) { this.emitCorruptSpan(this.pending.length); return true; }
        return false;
      }
      if (!isSyncMagicPrefix(this.pending, probe)) { this.resyncProbeOffset += 1; continue; }
      if (remaining < HEADER_BYTE_LENGTH) {
        if (this.eofReached) { this.emitCorruptSpan(this.pending.length); return true; }
        return false;
      }
      let candidateHeaderLen: number;
      try {
        candidateHeaderLen = parseFrameHeader(this.pending, probe, this.baseOffset).totalFrameLength;
      } catch {
        this.resyncProbeOffset += 1; continue;
      }
      const insideDamagedEnvelope = this.requireNextBoundaryOnResync && this.knownOuterFrameSpan > 0 && probe < this.knownOuterFrameSpan;
      const requiredForLookahead = insideDamagedEnvelope ? candidateHeaderLen + HEADER_BYTE_LENGTH : candidateHeaderLen;
      if (remaining < requiredForLookahead && !this.eofReached) return false;
      if (remaining < candidateHeaderLen) { this.resyncProbeOffset += 1; continue; }
      try {
        decodeSingleFrameAt(this.pending, probe, this.baseOffset);
      } catch {
        this.resyncProbeOffset += 1; continue;
      }
      if (insideDamagedEnvelope) {
        const nextPos = probe + candidateHeaderLen;
        if (nextPos < this.pending.length) {
          if (this.pending.length - nextPos < HEADER_BYTE_LENGTH) { this.resyncProbeOffset += 1; continue; }
          try { parseFrameHeader(this.pending, nextPos, this.baseOffset); } catch { this.resyncProbeOffset += 1; continue; }
        }
      }
      this.emitCorruptSpan(probe);
      return true;
    }
    const spanBytes = Math.min(this.pending.length, this.maxResyncSkipBytes);
    if (spanBytes > 0) this.emitCorruptSpan(spanBytes);
    this.haltWithFault("RESYNC_BUDGET_EXCEEDED", `连续损坏超过重同步上限 ${this.maxResyncSkipBytes}`, this.baseOffset);
    return false;
  }
}

export function scanTelemetryBuffer(buffer: Uint8Array, options: StreamScannerOptions = {}): StreamScanResult {
  const scanner = new StreamScanner(options);
  scanner.pushChunk(buffer);
  return scanner.finish();
}

export function scanChunkedBuffers(chunks: readonly Uint8Array[], options: StreamScannerOptions = {}): StreamScanResult {
  const scanner = new StreamScanner(options);
  for (const chunk of chunks) scanner.pushChunk(chunk);
  return scanner.finish();
}
