// Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, EC Level L, Versions 1-10).
// Returns a boolean[][] module matrix (true = dark) suitable for crisp SVG/Canvas/terminal rendering.

// Version 1..10 EC Level L: [totalCodewords, ecPerBlock, numBlocksGroup1, dataPerBlockG1, numBlocksGroup2, dataPerBlockG2]
const VERSIONS = [
  null,
  [26, 7, 1, 19, 0, 0],     // V1:  21x21, max 17 bytes
  [44, 10, 1, 34, 0, 0],    // V2:  25x25, max 32 bytes
  [70, 15, 1, 55, 0, 0],    // V3:  29x29, max 53 bytes
  [100, 20, 1, 80, 0, 0],   // V4:  33x33, max 78 bytes
  [134, 26, 1, 108, 0, 0],  // V5:  37x37, max 106 bytes
  [172, 18, 2, 68, 0, 0],   // V6:  41x41, max 134 bytes
  [196, 20, 2, 78, 0, 0],   // V7:  45x45, max 154 bytes
  [242, 24, 2, 97, 0, 0],   // V8:  49x49, max 192 bytes
  [292, 30, 2, 116, 0, 0],  // V9:  53x53, max 230 bytes
  [346, 18, 2, 68, 2, 69],  // V10: 57x57, max 271 bytes
]

const ALIGN = [
  null,
  [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34],
  [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50],
]

// Version information bits for V7..V10 (18-bit BCH(18,6))
const VERSION_INFO = { 7: 0x07c94, 8: 0x085bc, 9: 0x09a99, 10: 0x0a4d3 }

// GF(256) with primitive polynomial 0x11d
const EXP = new Uint8Array(512)
const LOG = new Uint8Array(256)
{
  let x = 1
  for (let i = 0; i < 255; i++) {
    EXP[i] = x
    LOG[x] = i
    x <<= 1
    if (x & 0x100) x ^= 0x11d
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]
}

const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]])

function rsGenerator(degree) {
  let poly = [1]
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0)
    const factor = EXP[i]
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j]
      next[j + 1] ^= gfMul(poly[j], factor)
    }
    poly = next
  }
  return poly
}

function rsRemainder(data, degree) {
  const gen = rsGenerator(degree)
  const res = new Uint8Array(degree)
  for (const byte of data) {
    const factor = byte ^ res[0]
    res.copyWithin(0, 1)
    res[degree - 1] = 0
    if (factor !== 0) {
      for (let j = 0; j < degree; j++) res[j] ^= gfMul(gen[j + 1], factor)
    }
  }
  return res
}

function encodeData(bytes, ver) {
  const [, ecLen, b1, d1, b2, d2] = VERSIONS[ver]
  const totalData = b1 * d1 + b2 * d2
  const bits = []
  const pushBits = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1) }

  // Mode indicator: Byte (0100)
  pushBits(0b0100, 4)
  // Character count indicator: 8 bits for V1-9, 16 bits for V10+
  pushBits(bytes.length, ver <= 9 ? 8 : 16)
  for (const b of bytes) pushBits(b, 8)
  // Terminator (up to 4 zero bits)
  const capBits = totalData * 8
  pushBits(0, Math.min(4, capBits - bits.length))
  // Pad to byte boundary
  while (bits.length % 8 !== 0) bits.push(0)

  const data = new Uint8Array(totalData)
  for (let i = 0; i < bits.length / 8; i++) {
    let v = 0
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i * 8 + j]
    data[i] = v
  }
  const padBytes = [0xec, 0x11]
  for (let i = bits.length / 8, p = 0; i < totalData; i++, p ^= 1) data[i] = padBytes[p]

  // Split into blocks and interleave data + EC codewords
  const blocks = []
  let off = 0
  for (let i = 0; i < b1; i++) { blocks.push(data.subarray(off, off + d1)); off += d1 }
  for (let i = 0; i < b2; i++) { blocks.push(data.subarray(off, off + d2)); off += d2 }
  const ecs = blocks.map((blk) => rsRemainder(blk, ecLen))

  const out = []
  const maxDataLen = Math.max(d1, d2)
  for (let i = 0; i < maxDataLen; i++) for (const blk of blocks) if (i < blk.length) out.push(blk[i])
  for (let i = 0; i < ecLen; i++) for (const ec of ecs) out.push(ec[i])
  return out
}

function formatBits(mask) {
  // EC Level L = 01
  const data = (0b01 << 3) | mask
  let rem = data << 10
  for (let i = 14; i >= 10; i--) if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10)
  return ((data << 10) | rem) ^ 0x5412
}

export function qrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text))
  let ver = 0
  for (let v = 1; v < VERSIONS.length; v++) {
    const [, , b1, d1, b2, d2] = VERSIONS[v]
    const overhead = v <= 9 ? 2 : 3 // 4-bit mode + 8/16-bit len + 4-bit terminator
    if (bytes.length + overhead <= b1 * d1 + b2 * d2) { ver = v; break }
  }
  if (!ver) throw new Error("QR payload too long")

  const size = ver * 4 + 17
  const mod = Array.from({ length: size }, () => new Uint8Array(size))
  const fn = Array.from({ length: size }, () => new Uint8Array(size))

  const setFn = (r, c, dark) => {
    if (r >= 0 && r < size && c >= 0 && c < size) { mod[r][c] = dark ? 1 : 0; fn[r][c] = 1 }
  }

  // Finder patterns + separators
  const drawFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const dark = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4))
        setFn(r0 + dr, c0 + dc, dark)
      }
    }
  }
  drawFinder(0, 0)
  drawFinder(0, size - 7)
  drawFinder(size - 7, 0)

  // Alignment patterns
  const centers = ALIGN[ver]
  for (const r0 of centers) {
    for (const c0 of centers) {
      if ((r0 === 6 && c0 === 6) || (r0 === 6 && c0 === size - 7) || (r0 === size - 7 && c0 === 6)) continue
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          setFn(r0 + dr, c0 + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1)
        }
      }
    }
  }

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    setFn(6, i, i % 2 === 0)
    setFn(i, 6, i % 2 === 0)
  }

  // Dark module & reserve format areas
  setFn(size - 8, 8, true)
  for (let i = 0; i < 9; i++) { if (i !== 6) { fn[8][i] = 1; fn[i][8] = 1 } }
  for (let i = 0; i < 8; i++) { fn[8][size - 1 - i] = 1; fn[size - 1 - i][8] = 1 }

  // Version info (V7+)
  if (VERSION_INFO[ver]) {
    const bits = VERSION_INFO[ver]
    for (let i = 0; i < 18; i++) {
      const dark = Boolean((bits >>> i) & 1)
      const r = Math.floor(i / 3), c = size - 11 + (i % 3)
      setFn(r, c, dark)
      setFn(c, r, dark)
    }
  }

  // Place data bits (zigzag right-to-left) with Mask 0: (r + c) % 2 === 0
  const mask = 0
  const codewords = encodeData(bytes, ver)
  let bitIdx = 0
  const totalBits = codewords.length * 8
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5
    const upward = ((right + 1) & 2) === 0
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step
      for (let j = 0; j < 2; j++) {
        const c = right - j
        if (fn[r][c]) continue
        let bit = 0
        if (bitIdx < totalBits) bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1
        bitIdx++
        if ((r + c) % 2 === 0) bit ^= 1
        mod[r][c] = bit
      }
    }
  }

  // Write format info (Mask 0, EC Level L)
  const fmt = formatBits(mask)
  for (let i = 0; i <= 5; i++) setFn(8, i, (fmt >>> (14 - i)) & 1)
  setFn(8, 7, (fmt >>> 8) & 1)
  setFn(8, 8, (fmt >>> 7) & 1)
  setFn(7, 8, (fmt >>> 6) & 1)
  for (let i = 0; i <= 5; i++) setFn(5 - i, 8, (fmt >>> (5 - i)) & 1)
  for (let i = 0; i < 8; i++) setFn(8, size - 1 - i, (fmt >>> i) & 1)
  for (let i = 0; i < 7; i++) setFn(size - 7 + i, 8, (fmt >>> (14 - i)) & 1)

  return mod.map((row) => Array.from(row, Boolean))
}
