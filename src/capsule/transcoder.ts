import {
  CodecFaultCode, CodecFaultError, CorruptSpan, ProtocolRevision, sha256Hex, TelemetryPayload,
} from "../types/contracts.js";
import { computeSemanticDigest, decodeSingleFrameAt, encodeTelemetryFrame } from "./envelope.js";
import { scanTelemetryBuffer, StreamScannerOptions } from "./streamScanner.js";

export interface TranscodedFrameMapping {
  readonly rigId: number;
  readonly passId: number;
  readonly recordSeq: number;
  readonly sourceRevision: ProtocolRevision;
  readonly targetRevision: ProtocolRevision;
  readonly sourceStartOffset: number;
  readonly sourceEndOffset: number;
  readonly targetStartOffset: number;
  readonly targetEndOffset: number;
  readonly sourceRawSha256: string;
  readonly targetRawSha256: string;
  readonly semanticDigest: string;
}

export interface RejectedTranscodeRecord {
  readonly rigId: number;
  readonly passId: number;
  readonly recordSeq: number;
  readonly sourceStartOffset: number;
  readonly faultCode: CodecFaultCode;
  readonly reason: string;
}

export interface TranscodeArchiveOptions extends StreamScannerOptions {
  readonly targetRevision: ProtocolRevision;
  readonly stripNoteTagOnDowngrade?: boolean;
  readonly attachProvenanceTagOnUpgrade?: boolean;
}

export interface TranscodeArchiveResult {
  readonly ok: boolean;
  readonly targetRevision: ProtocolRevision;
  readonly outputBuffer: Buffer;
  readonly outputSha256: string;
  readonly frameMappings: readonly TranscodedFrameMapping[];
  readonly bypassedCorruptSpans: readonly CorruptSpan[];
  readonly rejectedRecords: readonly RejectedTranscodeRecord[];
  readonly haltedFault?: { readonly faultCode: CodecFaultCode; readonly message: string; readonly byteOffset: number };
}

function adaptPayloadForTarget(
  payload: TelemetryPayload,
  sourceRevision: ProtocolRevision,
  targetRevision: ProtocolRevision,
  sourceRawSha256: string,
  stripNoteTagOnDowngrade: boolean,
  attachProvenanceTagOnUpgrade: boolean,
): TelemetryPayload {
  if (targetRevision === 1) {
    if (payload.noteTag !== undefined && stripNoteTagOnDowngrade) {
      const clone = { ...payload };
      delete (clone as { noteTag?: string }).noteTag;
      return clone;
    }
    return payload;
  }
  if (attachProvenanceTagOnUpgrade && sourceRevision === 1 && payload.noteTag === undefined) {
    return { ...payload, noteTag: `sbr1:${sourceRawSha256.slice(0, 12)}` };
  }
  return payload;
}

export class CapsuleTranscoder {
  public transcodeArchive(inputBytes: Uint8Array, options: TranscodeArchiveOptions): TranscodeArchiveResult {
    const scanResult = scanTelemetryBuffer(inputBytes, options);
    const encodedFrames: Buffer[] = [];
    const mappings: TranscodedFrameMapping[] = [];
    const rejected: RejectedTranscodeRecord[] = [];
    let targetCursor = 0;

    for (const frame of scanResult.frames) {
      const adaptedPayload = adaptPayloadForTarget(
        frame.payload, frame.revision, options.targetRevision, frame.rawSha256,
        options.stripNoteTagOnDowngrade ?? false, options.attachProvenanceTagOnUpgrade ?? false,
      );
      let encoded: Buffer;
      try {
        encoded = encodeTelemetryFrame({
          revision: options.targetRevision,
          rigId: frame.rigId,
          passId: frame.passId,
          recordSeq: frame.recordSeq,
          payload: adaptedPayload,
        });
      } catch (err) {
        const fault = err instanceof CodecFaultError ? err : new CodecFaultError("PRECISION_LOSS_DOWNGRADE", String(err), frame.startOffset);
        rejected.push({
          rigId: frame.rigId, passId: frame.passId, recordSeq: frame.recordSeq,
          sourceStartOffset: frame.startOffset, faultCode: fault.faultCode, reason: fault.message,
        });
        continue;
      }

      const verified = decodeSingleFrameAt(encoded, 0, targetCursor);
      const expectedDigest = computeSemanticDigest(frame.rigId, frame.passId, frame.recordSeq, frame.payload, false);
      if (verified.semanticDigest !== expectedDigest) {
        throw new CodecFaultError("PRECISION_LOSS_DOWNGRADE", `帧 (${frame.rigId}/${frame.passId}#${frame.recordSeq}) 逻辑摘要失配`, frame.startOffset);
      }

      encodedFrames.push(encoded);
      mappings.push({
        rigId: frame.rigId, passId: frame.passId, recordSeq: frame.recordSeq,
        sourceRevision: frame.revision, targetRevision: options.targetRevision,
        sourceStartOffset: frame.startOffset, sourceEndOffset: frame.endOffset,
        targetStartOffset: targetCursor, targetEndOffset: targetCursor + encoded.length,
        sourceRawSha256: frame.rawSha256, targetRawSha256: verified.rawSha256, semanticDigest: verified.semanticDigest,
      });
      targetCursor += encoded.length;
    }

    const canCommit = rejected.length === 0 && scanResult.haltedFault === undefined;
    const outputBuffer = canCommit ? Buffer.concat(encodedFrames) : Buffer.alloc(0);
    return {
      ok: canCommit,
      targetRevision: options.targetRevision,
      outputBuffer,
      outputSha256: sha256Hex(outputBuffer),
      frameMappings: mappings,
      bypassedCorruptSpans: scanResult.corruptSpans,
      rejectedRecords: rejected,
      ...(scanResult.haltedFault !== undefined ? { haltedFault: scanResult.haltedFault } : {}),
    };
  }
}
