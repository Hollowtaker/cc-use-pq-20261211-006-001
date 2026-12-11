import { CodecFaultError, MAX_RICE_K, MAX_UNARY_QUOTIENT } from "../types/contracts.js";

export function encodeZigZag(signedValue: number): number {
  if (!Number.isSafeInteger(signedValue)) throw new CodecFaultError("PAYLOAD_VALUE_OUT_OF_RANGE", "有符号差分值超出安全整数范围");
  return signedValue >= 0 ? signedValue * 2 : -signedValue * 2 - 1;
}

export function decodeZigZag(unsignedValue: number): number {
  if (!Number.isSafeInteger(unsignedValue) || unsignedValue < 0) {
    throw new CodecFaultError("PAYLOAD_VALUE_OUT_OF_RANGE", "ZigZag 解码输入必须为非负整数");
  }
  return (unsignedValue & 1) === 0 ? unsignedValue / 2 : -((unsignedValue + 1) / 2);
}

export class BitWriter {
  private readonly bytes: number[] = [];
  private currentByte = 0;
  private usedBitsInByte = 0;
  private totalBits = 0;

  public get bitLength(): number {
    return this.totalBits;
  }

  public writeBit(bit: 0 | 1): void {
    this.currentByte = ((this.currentByte << 1) | (bit & 1)) & 0xff;
    this.usedBitsInByte += 1;
    this.totalBits += 1;
    if (this.usedBitsInByte === 8) {
      this.bytes.push(this.currentByte);
      this.currentByte = 0;
      this.usedBitsInByte = 0;
    }
  }

  public writeBits(unsignedValue: number, width: number): void {
    if (!Number.isInteger(width) || width < 0 || width > 32) throw new CodecFaultError("PAYLOAD_VALUE_OUT_OF_RANGE", `无效位宽: ${width}`);
    if (width === 0) return;
    if (!Number.isInteger(unsignedValue) || unsignedValue < 0 || unsignedValue >= 2 ** width) {
      throw new CodecFaultError("PAYLOAD_VALUE_OUT_OF_RANGE", `无符号值 ${unsignedValue} 无法装入 ${width} 比特`);
    }
    for (let shift = width - 1; shift >= 0; shift -= 1) {
      this.writeBit(Math.floor(unsignedValue / 2 ** shift) % 2 === 1 ? 1 : 0);
    }
  }

  public writeGolombRice(unsignedValue: number, k: number, maxQuotient = MAX_UNARY_QUOTIENT): void {
    if (!Number.isInteger(k) || k < 0 || k > MAX_RICE_K) throw new CodecFaultError("INNER_BITSTREAM_RICE_PARAM_OOB", `Rice 参数越界: ${k}`);
    if (!Number.isSafeInteger(unsignedValue) || unsignedValue < 0) throw new CodecFaultError("PAYLOAD_VALUE_OUT_OF_RANGE", "仅接受非负整数");
    const divisor = 2 ** k;
    const quotient = Math.floor(unsignedValue / divisor);
    if (quotient > maxQuotient) throw new CodecFaultError("INNER_BITSTREAM_UNARY_OVERFLOW", `一元商 ${quotient} 超过上限 ${maxQuotient}`);
    for (let q = 0; q < quotient; q += 1) this.writeBit(1);
    this.writeBit(0);
    if (k > 0) this.writeBits(unsignedValue - quotient * divisor, k);
  }

  public writeSignedRice(signedValue: number, k: number, maxQuotient = MAX_UNARY_QUOTIENT): void {
    this.writeGolombRice(encodeZigZag(signedValue), k, maxQuotient);
  }

  public alignWithZeroBits(): void {
    while (this.usedBitsInByte !== 0) this.writeBit(0);
  }

  public writeAlignedBytes(chunk: Uint8Array): void {
    this.alignWithZeroBits();
    for (let i = 0; i < chunk.length; i += 1) {
      this.bytes.push(chunk[i] ?? 0);
      this.totalBits += 8;
    }
  }

  public toBuffer(): Buffer {
    this.alignWithZeroBits();
    return Buffer.from(this.bytes);
  }
}

export class BitReader {
  private readonly buffer: Uint8Array;
  private readonly baseByteOffset: number;
  private cursorBits = 0;
  private readonly totalBits: number;

  public constructor(buffer: Uint8Array, baseByteOffset = 0) {
    this.buffer = buffer;
    this.baseByteOffset = baseByteOffset;
    this.totalBits = buffer.length * 8;
  }

  public get bitOffset(): number {
    return this.cursorBits;
  }

  public get remainingBits(): number {
    return this.totalBits - this.cursorBits;
  }

  public readBit(): 0 | 1 {
    if (this.cursorBits >= this.totalBits) {
      throw new CodecFaultError("INNER_BITSTREAM_TRUNCATED", "内层位流在读取比特前已耗尽", this.baseByteOffset + Math.floor(this.cursorBits / 8), this.cursorBits);
    }
    const byteVal = this.buffer[Math.floor(this.cursorBits / 8)] ?? 0;
    const bitInByte = 7 - (this.cursorBits % 8);
    this.cursorBits += 1;
    return ((byteVal >>> bitInByte) & 1) === 1 ? 1 : 0;
  }

  public readBits(width: number): number {
    if (!Number.isInteger(width) || width < 0 || width > 32) {
      throw new CodecFaultError("PAYLOAD_VALUE_OUT_OF_RANGE", `读取位宽非法: ${width}`, this.baseByteOffset, this.cursorBits);
    }
    if (width === 0) return 0;
    if (this.remainingBits < width) {
      throw new CodecFaultError("INNER_BITSTREAM_TRUNCATED", `位流剩余 ${this.remainingBits} 比特不足 ${width} 比特`, this.baseByteOffset + Math.floor(this.cursorBits / 8), this.cursorBits);
    }
    let acc = 0;
    for (let i = 0; i < width; i += 1) acc = acc * 2 + this.readBit();
    return acc;
  }

  public readGolombRice(k: number, maxQuotient = MAX_UNARY_QUOTIENT): number {
    const startBit = this.cursorBits;
    if (!Number.isInteger(k) || k < 0 || k > MAX_RICE_K) {
      throw new CodecFaultError("INNER_BITSTREAM_RICE_PARAM_OOB", `Rice 参数 k=${k} 越界`, this.baseByteOffset + Math.floor(startBit / 8), startBit);
    }
    let quotient = 0;
    while (this.readBit() !== 0) {
      quotient += 1;
      if (quotient > maxQuotient) {
        throw new CodecFaultError("INNER_BITSTREAM_UNARY_OVERFLOW", `连续 1 比特商超过上限 ${maxQuotient}`, this.baseByteOffset + Math.floor(startBit / 8), startBit);
      }
    }
    return quotient * 2 ** k + (k > 0 ? this.readBits(k) : 0);
  }

  public readSignedRice(k: number, maxQuotient = MAX_UNARY_QUOTIENT): number {
    return decodeZigZag(this.readGolombRice(k, maxQuotient));
  }

  public alignVerifyZeroPadding(): void {
    const mod = this.cursorBits % 8;
    if (mod === 0) return;
    const startBit = this.cursorBits;
    for (let i = 0, padBits = 8 - mod; i < padBits; i += 1) {
      if (this.readBit() !== 0) {
        throw new CodecFaultError("INNER_BITSTREAM_DIRTY_PADDING", "位流对齐尾部存在非零脏填充比特", this.baseByteOffset + Math.floor(startBit / 8), startBit + i);
      }
    }
  }

  public readAlignedBytes(byteCount: number): Uint8Array {
    this.alignVerifyZeroPadding();
    if (!Number.isInteger(byteCount) || byteCount < 0) throw new CodecFaultError("PAYLOAD_LENGTH_OUT_OF_RANGE", "对齐字节数非法", this.baseByteOffset);
    if (this.remainingBits < byteCount * 8) {
      throw new CodecFaultError("INNER_BITSTREAM_TRUNCATED", `对齐字节读取越界: ${byteCount}`, this.baseByteOffset + Math.floor(this.cursorBits / 8), this.cursorBits);
    }
    const startByte = this.cursorBits / 8;
    this.cursorBits += byteCount * 8;
    return this.buffer.subarray(startByte, startByte + byteCount);
  }

  public verifyFullyConsumed(): void {
    this.alignVerifyZeroPadding();
    if (this.cursorBits !== this.totalBits) {
      throw new CodecFaultError("INNER_BITSTREAM_TRAILING_BYTES", "内层位流解码后仍残留未消费字节", this.baseByteOffset + this.cursorBits / 8, this.cursorBits);
    }
  }
}

export function selectOptimalRiceK(signedResiduals: readonly number[], maxK = MAX_RICE_K, maxQuotient = MAX_UNARY_QUOTIENT): number {
  const unsignedValues = signedResiduals.map((v) => encodeZigZag(v));
  let bestK = -1;
  let bestBitCost = Number.POSITIVE_INFINITY;
  for (let k = 0; k <= maxK; k += 1) {
    const divisor = 2 ** k;
    let totalCost = 0;
    let feasible = true;
    for (const u of unsignedValues) {
      const q = Math.floor(u / divisor);
      if (q > maxQuotient) {
        feasible = false;
        break;
      }
      totalCost += q + 1 + k;
    }
    if (feasible && totalCost < bestBitCost) {
      bestBitCost = totalCost;
      bestK = k;
    }
  }
  if (bestK < 0) throw new CodecFaultError("INNER_BITSTREAM_UNARY_OVERFLOW", "扇区残差跨度超过最大 Rice 编码商容量");
  return bestK;
}
