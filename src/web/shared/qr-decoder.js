//
//  qr-decoder.js -- Zero-dependency ISO/IEC 18004 QR Code decoder (Versions 1..40, ECC L/M/Q/H)
//  Works in Windows WebView2, macOS WKWebView, and Node.js with zero external assets.
//
(function (root) {
  "use strict";

  // ---- GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D) ----
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
  }
  function gfMul(a, b) { return (a === 0 || b === 0) ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]; }
  function gfInv(a) { return GF_EXP[255 - GF_LOG[a]]; }

  // ---- Alignment pattern center coordinates for versions 1..40 ----
  const ALIGN_CENTERS = [
    [], [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34],
    [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50], [6, 30, 54], [6, 32, 58], [6, 34, 62],
    [6, 26, 46, 66], [6, 26, 48, 70], [6, 26, 50, 74], [6, 30, 54, 78], [6, 30, 56, 82], [6, 30, 58, 86], [6, 34, 62, 90],
    [6, 28, 50, 72, 94], [6, 26, 50, 74, 98], [6, 30, 54, 78, 102], [6, 28, 54, 80, 106], [6, 32, 58, 84, 110],
    [6, 30, 58, 86, 114], [6, 34, 62, 90, 118], [6, 26, 50, 74, 98, 122], [6, 30, 54, 78, 102, 126],
    [6, 26, 52, 78, 104, 130], [6, 30, 56, 82, 108, 134], [6, 34, 60, 86, 112, 138], [6, 30, 58, 86, 114, 142],
    [6, 34, 62, 90, 118, 146], [6, 30, 54, 78, 102, 126, 150], [6, 24, 50, 76, 102, 128, 154],
    [6, 28, 54, 80, 106, 132, 158], [6, 32, 58, 84, 110, 136, 162], [6, 26, 54, 82, 110, 138, 166],
    [6, 30, 58, 86, 114, 142, 170]
  ];

  // ---- ISO/IEC 18004 EC blocks table: [ecPerBlock, count1, data1, count2, data2] indexed by [ecIdx][version] ----
  // Format bits ecCode: 0=M(00), 1=L(01), 2=H(10), 3=Q(11) -> mapped to table index 0=L, 1=M, 2=Q, 3=H
  const EC_CODE_TO_IDX = [1, 0, 3, 2];
  const EC_TABLE = [
    // L (0)
    [
      null,
      [7, 1, 19], [10, 1, 34], [15, 1, 55], [20, 1, 80], [26, 1, 108],
      [18, 2, 68], [20, 2, 78], [24, 2, 97], [30, 2, 116], [18, 2, 68, 2, 69],
      [20, 4, 81], [24, 2, 92, 2, 93], [26, 4, 107], [30, 3, 115, 1, 116], [22, 5, 87, 1, 88],
      [24, 5, 98, 1, 99], [28, 1, 107, 5, 108], [30, 5, 120, 1, 121], [28, 3, 113, 4, 114], [28, 3, 107, 5, 108],
      [28, 4, 116, 4, 117], [28, 2, 111, 7, 112], [30, 4, 121, 5, 122], [30, 6, 117, 4, 118], [26, 8, 106, 4, 107],
      [28, 10, 114, 2, 115], [30, 8, 122, 4, 123], [30, 3, 117, 10, 118], [30, 7, 116, 7, 117], [30, 5, 115, 10, 116],
      [30, 13, 115, 3, 116], [30, 17, 115], [30, 17, 115, 1, 116], [30, 13, 115, 6, 116], [30, 12, 121, 7, 122],
      [30, 6, 121, 14, 122], [30, 17, 122, 4, 123], [30, 4, 122, 18, 123], [30, 20, 117, 4, 118], [30, 19, 118, 6, 119]
    ],
    // M (1)
    [
      null,
      [10, 1, 16], [16, 1, 28], [26, 1, 44], [18, 2, 32], [24, 2, 43],
      [16, 4, 27], [18, 4, 31], [22, 2, 38, 2, 39], [22, 3, 36, 2, 37], [26, 4, 43, 1, 44],
      [30, 1, 50, 4, 51], [22, 6, 36, 2, 37], [22, 8, 37, 1, 38], [24, 4, 40, 5, 41], [24, 5, 41, 5, 42],
      [28, 7, 45, 3, 46], [28, 10, 46, 1, 47], [26, 9, 43, 4, 44], [26, 3, 44, 11, 45], [26, 3, 41, 13, 42],
      [26, 17, 42], [28, 17, 46], [28, 4, 47, 14, 48], [28, 6, 45, 14, 46], [28, 8, 47, 13, 48],
      [28, 19, 46, 4, 47], [28, 22, 45, 3, 46], [28, 3, 45, 23, 46], [28, 21, 45, 7, 46], [28, 19, 47, 10, 48],
      [28, 2, 46, 29, 47], [28, 10, 46, 23, 47], [28, 14, 46, 21, 47], [28, 14, 46, 23, 47], [28, 12, 47, 26, 48],
      [28, 6, 47, 34, 48], [28, 29, 46, 14, 47], [28, 13, 46, 32, 47], [28, 40, 47, 7, 48], [28, 18, 47, 31, 48]
    ],
    // Q (2)
    [
      null,
      [13, 1, 13], [22, 1, 22], [18, 2, 17], [26, 2, 24], [18, 2, 15, 2, 16],
      [24, 4, 19], [18, 2, 14, 4, 15], [22, 4, 18, 2, 19], [20, 4, 16, 4, 17], [24, 6, 19, 2, 20],
      [28, 4, 22, 4, 23], [26, 4, 20, 6, 21], [24, 8, 20, 4, 21], [20, 11, 16, 5, 17], [30, 5, 24, 7, 25],
      [24, 15, 19, 2, 20], [28, 1, 22, 15, 23], [28, 17, 22, 1, 23], [26, 17, 21, 4, 22], [30, 15, 24, 5, 25],
      [28, 17, 22, 6, 23], [30, 7, 24, 16, 25], [30, 11, 24, 14, 25], [30, 11, 24, 16, 25], [30, 7, 24, 22, 25],
      [28, 28, 22, 6, 23], [30, 8, 23, 26, 24], [30, 4, 24, 31, 25], [30, 1, 23, 37, 24], [30, 15, 24, 25, 25],
      [30, 42, 24, 1, 25], [30, 10, 24, 35, 25], [30, 29, 24, 19, 25], [30, 44, 24, 7, 25], [30, 39, 24, 14, 25],
      [30, 46, 24, 10, 25], [30, 49, 24, 10, 25], [30, 48, 24, 14, 25], [30, 43, 24, 22, 25], [30, 34, 24, 34, 25]
    ],
    // H (3)
    [
      null,
      [17, 1, 9], [28, 1, 16], [22, 2, 13], [16, 4, 9], [22, 2, 11, 2, 12],
      [28, 4, 15], [26, 4, 13, 1, 14], [26, 4, 14, 2, 15], [24, 4, 12, 4, 13], [28, 6, 15, 2, 16],
      [24, 3, 12, 8, 13], [28, 7, 14, 4, 15], [22, 12, 11, 4, 12], [24, 11, 12, 5, 13], [24, 11, 12, 7, 13],
      [30, 3, 15, 13, 16], [28, 2, 14, 17, 15], [28, 2, 14, 19, 15], [26, 9, 13, 16, 14], [28, 15, 15, 10, 16],
      [30, 19, 16, 6, 17], [24, 34, 13], [30, 16, 15, 14, 16], [30, 30, 16, 2, 17], [30, 22, 15, 13, 16],
      [30, 33, 16, 4, 17], [30, 12, 15, 28, 16], [30, 11, 15, 31, 16], [30, 19, 15, 26, 16], [30, 23, 15, 25, 16],
      [30, 23, 15, 28, 16], [30, 19, 15, 35, 16], [30, 11, 15, 46, 16], [30, 59, 16, 1, 17], [30, 22, 15, 41, 16],
      [30, 2, 15, 64, 16], [30, 24, 15, 46, 16], [30, 42, 15, 32, 16], [30, 10, 15, 67, 16], [30, 20, 15, 61, 16]
    ]
  ];

  // ---- Precompute valid 15-bit masked BCH format codes (32 entries) ----
  const FORMAT_CODES = new Int32Array(32);
  for (let i = 0; i < 32; i++) {
    let d = i << 10;
    let r = d;
    for (let bit = 14; bit >= 10; bit--) {
      if (r & (1 << bit)) r ^= 0x537 << (bit - 10);
    }
    FORMAT_CODES[i] = (d | r) ^ 0x5412;
  }

  // ---- Precompute valid 18-bit Golay version codes for versions 7..40 ----
  const VERSION_CODES = new Int32Array(41);
  for (let v = 7; v <= 40; v++) {
    let d = v << 12;
    let r = d;
    for (let bit = 17; bit >= 12; bit--) {
      if (r & (1 << bit)) r ^= 0x1f25 << (bit - 12);
    }
    VERSION_CODES[v] = d | r;
  }

  function popcount(x) {
    x = x - ((x >>> 1) & 0x55555555);
    x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
    return (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
  }

  // ---- Grayscale & binarization ----
  function toGrayscale(rgba, w, h) {
    const gray = new Uint8Array(w * h);
    for (let i = 0, j = 0; i < gray.length; i++, j += 4) {
      const a = rgba[j + 3];
      const lum = (77 * rgba[j] + 150 * rgba[j + 1] + 29 * rgba[j + 2]) >> 8;
      // Blend transparent pixels against white background
      gray[i] = a === 255 ? lum : ((lum * a + 255 * (255 - a)) / 255) | 0;
    }
    return gray;
  }

  function binarizeAdaptive(gray, w, h, invert) {
    const integral = new Int32Array((w + 1) * (h + 1));
    const stride = w + 1;
    for (let y = 0; y < h; y++) {
      let rowSum = 0;
      const gOff = y * w;
      const iOff = (y + 1) * stride;
      const pOff = y * stride;
      for (let x = 0; x < w; x++) {
        rowSum += gray[gOff + x];
        integral[iOff + x + 1] = integral[pOff + x + 1] + rowSum;
      }
    }
    const radius = Math.max(8, Math.min(48, (Math.min(w, h) / 10) | 0));
    const bin = new Uint8Array(w * h);
    for (let y = 0; y < h; y++) {
      const y1 = Math.max(0, y - radius);
      const y2 = Math.min(h - 1, y + radius);
      const iY1 = y1 * stride;
      const iY2 = (y2 + 1) * stride;
      const gOff = y * w;
      for (let x = 0; x < w; x++) {
        const x1 = Math.max(0, x - radius);
        const x2 = Math.min(w - 1, x + radius);
        const area = (x2 - x1 + 1) * (y2 - y1 + 1);
        const sum = integral[iY2 + x2 + 1] - integral[iY1 + x2 + 1] - integral[iY2 + x1] + integral[iY1 + x1];
        const v = gray[gOff + x];
        const dark = v * area < sum * 0.92;
        bin[gOff + x] = invert ? (dark ? 0 : 1) : (dark ? 1 : 0);
      }
    }
    return bin;
  }

  function binarizeOtsu(gray, w, h, invert) {
    const hist = new Int32Array(256);
    const total = w * h;
    for (let i = 0; i < total; i++) hist[gray[i]]++;
    let sum = 0;
    for (let t = 0; t < 256; t++) sum += t * hist[t];
    let sumB = 0, wB = 0, maxVar = -1, thresh = 128;
    for (let t = 0; t < 256; t++) {
      wB += hist[t];
      if (wB === 0) continue;
      const wF = total - wB;
      if (wF === 0) break;
      sumB += t * hist[t];
      const mB = sumB / wB;
      const mF = (sum - sumB) / wF;
      const diff = mB - mF;
      const v = wB * wF * diff * diff;
      if (v > maxVar) { maxVar = v; thresh = t; }
    }
    const bin = new Uint8Array(total);
    for (let i = 0; i < total; i++) {
      const dark = gray[i] <= thresh;
      bin[i] = invert ? (dark ? 0 : 1) : (dark ? 1 : 0);
    }
    return bin;
  }

  // ---- Finder pattern detection (1:1:3:1:1) ----
  function checkRatio(counts) {
    let total = 0;
    for (let i = 0; i < 5; i++) {
      if (counts[i] === 0) return false;
      total += counts[i];
    }
    if (total < 7) return false;
    const mod = total / 7;
    const tol = mod * 0.55;
    return Math.abs(mod - counts[0]) < tol &&
      Math.abs(mod - counts[1]) < tol &&
      Math.abs(3 * mod - counts[2]) < 3 * tol &&
      Math.abs(mod - counts[3]) < tol &&
      Math.abs(mod - counts[4]) < tol;
  }

  function centerFromEnd(counts, end) {
    return (end - counts[4] - counts[3]) - counts[2] / 2;
  }

  function crossCheckVertical(bin, w, h, startY, centerX, maxCenterCount, origTotal) {
    const cx = centerX | 0;
    if (cx < 0 || cx >= w) return NaN;
    const c = [0, 0, 0, 0, 0];
    let y = startY;
    while (y >= 0 && bin[y * w + cx]) { c[2]++; y--; }
    if (y < 0) return NaN;
    while (y >= 0 && !bin[y * w + cx] && c[1] <= maxCenterCount) { c[1]++; y--; }
    if (y < 0 || c[1] > maxCenterCount) return NaN;
    while (y >= 0 && bin[y * w + cx] && c[0] <= maxCenterCount) { c[0]++; y--; }
    if (c[0] > maxCenterCount) return NaN;

    y = startY + 1;
    while (y < h && bin[y * w + cx]) { c[2]++; y++; }
    if (y === h) return NaN;
    while (y < h && !bin[y * w + cx] && c[3] < maxCenterCount) { c[3]++; y++; }
    if (y === h || c[3] >= maxCenterCount) return NaN;
    while (y < h && bin[y * w + cx] && c[4] < maxCenterCount) { c[4]++; y++; }
    if (c[4] >= maxCenterCount) return NaN;

    const total = c[0] + c[1] + c[2] + c[3] + c[4];
    if (5 * Math.abs(total - origTotal) >= 2 * origTotal) return NaN;
    return checkRatio(c) ? centerFromEnd(c, y) : NaN;
  }

  function crossCheckHorizontal(bin, w, h, startX, centerY, maxCenterCount, origTotal) {
    const cy = centerY | 0;
    if (cy < 0 || cy >= h) return NaN;
    const row = cy * w;
    const c = [0, 0, 0, 0, 0];
    let x = startX;
    while (x >= 0 && bin[row + x]) { c[2]++; x--; }
    if (x < 0) return NaN;
    while (x >= 0 && !bin[row + x] && c[1] <= maxCenterCount) { c[1]++; x--; }
    if (x < 0 || c[1] > maxCenterCount) return NaN;
    while (x >= 0 && bin[row + x] && c[0] <= maxCenterCount) { c[0]++; x--; }
    if (c[0] > maxCenterCount) return NaN;

    x = startX + 1;
    while (x < w && bin[row + x]) { c[2]++; x++; }
    if (x === w) return NaN;
    while (x < w && !bin[row + x] && c[3] < maxCenterCount) { c[3]++; x++; }
    if (x === w || c[3] >= maxCenterCount) return NaN;
    while (x < w && bin[row + x] && c[4] < maxCenterCount) { c[4]++; x++; }
    if (c[4] >= maxCenterCount) return NaN;

    const total = c[0] + c[1] + c[2] + c[3] + c[4];
    if (5 * Math.abs(total - origTotal) >= 2 * origTotal) return NaN;
    return checkRatio(c) ? centerFromEnd(c, x) : NaN;
  }

  function crossCheckDiagonal(bin, w, h, cy, cx) {
    const c = [0, 0, 0, 0, 0];
    let i = 0;
    while (cy >= i && cx >= i && bin[(cy - i) * w + (cx - i)]) { c[2]++; i++; }
    if (c[2] === 0) return false;
    while (cy >= i && cx >= i && !bin[(cy - i) * w + (cx - i)]) { c[1]++; i++; }
    if (c[1] === 0) return false;
    while (cy >= i && cx >= i && bin[(cy - i) * w + (cx - i)]) { c[0]++; i++; }
    if (c[0] === 0) return false;

    i = 1;
    while (cy + i < h && cx + i < w && bin[(cy + i) * w + (cx + i)]) { c[2]++; i++; }
    while (cy + i < h && cx + i < w && !bin[(cy + i) * w + (cx + i)]) { c[3]++; i++; }
    if (c[3] === 0) return false;
    while (cy + i < h && cx + i < w && bin[(cy + i) * w + (cx + i)]) { c[4]++; i++; }
    if (c[4] === 0) return false;
    return checkRatio(c);
  }

  function findFinderPatterns(bin, w, h) {
    const candidates = [];
    const step = Math.max(1, Math.min(3, (h / 240) | 0));
    const counts = [0, 0, 0, 0, 0];

    function handleCandidate(y, endX) {
      const total = counts[0] + counts[1] + counts[2] + counts[3] + counts[4];
      let cx = centerFromEnd(counts, endX);
      const cy = crossCheckVertical(bin, w, h, y, cx, counts[2], total);
      if (isNaN(cy)) return;
      cx = crossCheckHorizontal(bin, w, h, cx | 0, cy, counts[2], total);
      if (isNaN(cx)) return;
      if (!crossCheckDiagonal(bin, w, h, cy | 0, cx | 0)) return;
      const modSize = total / 7;
      for (let i = 0; i < candidates.length; i++) {
        const p = candidates[i];
        if (Math.abs(cy - p.y) <= modSize && Math.abs(cx - p.x) <= modSize &&
            Math.abs(modSize - p.mod) <= Math.max(1, p.mod)) {
          const n = p.count + 1;
          p.x = (p.count * p.x + cx) / n;
          p.y = (p.count * p.y + cy) / n;
          p.mod = (p.count * p.mod + modSize) / n;
          p.count = n;
          return;
        }
      }
      candidates.push({ x: cx, y: cy, mod: modSize, count: 1 });
    }

    for (let y = step - 1; y < h; y += step) {
      counts[0] = counts[1] = counts[2] = counts[3] = counts[4] = 0;
      let state = 0;
      const row = y * w;
      for (let x = 0; x < w; x++) {
        if (bin[row + x]) {
          if (state & 1) state++;
          counts[state]++;
        } else {
          if ((state & 1) === 0) {
            if (state === 4) {
              if (checkRatio(counts)) {
                handleCandidate(y, x);
                state = 0;
                counts[0] = counts[1] = counts[2] = counts[3] = counts[4] = 0;
              } else {
                counts[0] = counts[2];
                counts[1] = counts[3];
                counts[2] = counts[4];
                counts[3] = 1;
                counts[4] = 0;
                state = 3;
              }
            } else {
              counts[++state]++;
            }
          } else {
            counts[state]++;
          }
        }
      }
      if (state === 4 && checkRatio(counts)) handleCandidate(y, w);
    }

    if (candidates.length < 3) return null;
    // Prefer candidates with consistent module sizes & high hit counts
    candidates.sort((a, b) => b.count - a.count);
    const top = candidates.slice(0, Math.min(candidates.length, 12));
    let bestTri = null;
    let bestScore = Infinity;
    for (let i = 0; i < top.length; i++) {
      for (let j = i + 1; j < top.length; j++) {
        for (let k = j + 1; k < top.length; k++) {
          const a = top[i], b = top[j], c = top[k];
          const avgMod = (a.mod + b.mod + c.mod) / 3;
          const modSpread = (Math.abs(a.mod - avgMod) + Math.abs(b.mod - avgMod) + Math.abs(c.mod - avgMod)) / avgMod;
          if (modSpread > 0.6) continue;
          const dab = Math.hypot(a.x - b.x, a.y - b.y);
          const dbc = Math.hypot(b.x - c.x, b.y - c.y);
          const dca = Math.hypot(c.x - a.x, c.y - a.y);
          const ds = [dab, dbc, dca].sort((u, v) => u - v);
          if (ds[0] < avgMod * 10) continue;
          const isoErr = Math.abs(ds[0] - ds[1]) / ds[1];
          const diagErr = Math.abs(ds[2] - ds[0] * Math.SQRT2) / ds[2];
          if (isoErr > 0.25 || diagErr > 0.25) continue;
          const score = isoErr + diagErr + modSpread * 0.5 - Math.log(a.count + b.count + c.count) * 0.05;
          if (score < bestScore) {
            bestScore = score;
            bestTri = [a, b, c];
          }
        }
      }
    }
    if (!bestTri) return null;

    // Order into [topLeft, topRight, bottomLeft]
    const [p0, p1, p2] = bestTri;
    const d01 = Math.hypot(p0.x - p1.x, p0.y - p1.y);
    const d12 = Math.hypot(p1.x - p2.x, p1.y - p2.y);
    const d20 = Math.hypot(p2.x - p0.x, p2.y - p0.y);
    let tl, a, b;
    if (d12 >= d01 && d12 >= d20) { tl = p0; a = p1; b = p2; }
    else if (d20 >= d01 && d20 >= d12) { tl = p1; a = p0; b = p2; }
    else { tl = p2; a = p0; b = p1; }
    // Cross product (a - tl) x (b - tl) > 0 in screen coords (y down) means a is topRight, b is bottomLeft
    const cross = (a.x - tl.x) * (b.y - tl.y) - (a.y - tl.y) * (b.x - tl.x);
    return cross > 0 ? { tl, tr: a, bl: b } : { tl, tr: b, bl: a };
  }

  // ---- Alignment pattern finder (1:1:1 black-white-black near estimated position) ----
  function findAlignmentPattern(bin, w, h, estX, estY, modSize) {
    const allowance = Math.max(8, (modSize * 6) | 0);
    const minX = Math.max(0, (estX - allowance) | 0);
    const maxX = Math.min(w - 1, (estX + allowance) | 0);
    const minY = Math.max(0, (estY - allowance) | 0);
    const maxY = Math.min(h - 1, (estY + allowance) | 0);
    const tol = modSize * 0.7;

    let best = null;
    let bestDist = Infinity;
    for (let y = minY; y <= maxY; y++) {
      const row = y * w;
      const c = [0, 0, 0];
      let state = 0;
      for (let x = minX; x <= maxX; x++) {
        if (bin[row + x]) {
          if (state === 1) { c[1]++; }
          else if (state === 2) {
            if (Math.abs(c[0] - modSize) < tol && Math.abs(c[1] - modSize) < tol && Math.abs(c[2] - modSize) < tol) {
              const cx = x - c[2] - c[1] / 2;
              const cy = crossCheckAlignV(bin, w, h, y, cx | 0, modSize, tol);
              if (!isNaN(cy)) {
                const dist = Math.hypot(cx - estX, cy - estY);
                if (dist < bestDist) { bestDist = dist; best = { x: cx, y: cy }; }
              }
            }
            c[0] = c[2]; c[1] = 1; c[2] = 0; state = 1;
          } else {
            c[++state]++;
          }
        } else {
          if (state === 1) state++;
          c[state]++;
        }
      }
    }
    return best;
  }

  function crossCheckAlignV(bin, w, h, startY, cx, modSize, tol) {
    if (cx < 0 || cx >= w) return NaN;
    const maxC = Math.ceil(modSize * 2.5);
    const c = [0, 0, 0];
    let y = startY;
    while (y >= 0 && bin[y * w + cx] && c[1] <= maxC) { c[1]++; y--; }
    if (y < 0 || c[1] > maxC) return NaN;
    while (y >= 0 && !bin[y * w + cx] && c[0] <= maxC) { c[0]++; y--; }
    if (c[0] > maxC) return NaN;
    y = startY + 1;
    while (y < h && bin[y * w + cx] && c[1] <= maxC) { c[1]++; y++; }
    if (y === h || c[1] > maxC) return NaN;
    while (y < h && !bin[y * w + cx] && c[2] <= maxC) { c[2]++; y++; }
    if (c[2] > maxC) return NaN;
    if (Math.abs(c[0] - modSize) < tol && Math.abs(c[1] - modSize) < tol && Math.abs(c[2] - modSize) < tol) {
      return (y - c[2]) - c[1] / 2;
    }
    return NaN;
  }

  // ---- Projective homography: map 4 unit-square/grid points -> 4 image points ----
  function squareToQuad(x0, y0, x1, y1, x2, y2, x3, y3) {
    const dx3 = x0 - x1 + x2 - x3;
    const dy3 = y0 - y1 + y2 - y3;
    if (Math.abs(dx3) < 1e-9 && Math.abs(dy3) < 1e-9) {
      return [x1 - x0, x2 - x1, x0, y1 - y0, y2 - y1, y0, 0, 0, 1];
    }
    const dx1 = x1 - x2, dx2 = x3 - x2;
    const dy1 = y1 - y2, dy2 = y3 - y2;
    const den = dx1 * dy2 - dx2 * dy1;
    if (Math.abs(den) < 1e-9) return null;
    const a13 = (dx3 * dy2 - dx2 * dy3) / den;
    const a23 = (dx1 * dy3 - dx3 * dy1) / den;
    return [
      x1 - x0 + a13 * x1, x3 - x0 + a23 * x3, x0,
      y1 - y0 + a13 * y1, y3 - y0 + a23 * y3, y0,
      a13, a23, 1
    ];
  }

  function adjugate3(m) {
    return [
      m[4] * m[8] - m[5] * m[7], m[2] * m[7] - m[1] * m[8], m[1] * m[5] - m[2] * m[4],
      m[5] * m[6] - m[3] * m[8], m[0] * m[8] - m[2] * m[6], m[2] * m[3] - m[0] * m[5],
      m[3] * m[7] - m[4] * m[6], m[1] * m[6] - m[0] * m[7], m[0] * m[4] - m[1] * m[3]
    ];
  }

  function mul3(a, b) {
    const out = new Array(9);
    for (let r = 0; r < 3; r++) {
      for (let c = 0; c < 3; c++) {
        out[r * 3 + c] = a[r * 3] * b[c] + a[r * 3 + 1] * b[c + 3] + a[r * 3 + 2] * b[c + 6];
      }
    }
    return out;
  }

  function buildHomography(srcPts, dstPts) {
    const q2s = squareToQuad(srcPts[0].x, srcPts[0].y, srcPts[1].x, srcPts[1].y, srcPts[2].x, srcPts[2].y, srcPts[3].x, srcPts[3].y);
    const s2d = squareToQuad(dstPts[0].x, dstPts[0].y, dstPts[1].x, dstPts[1].y, dstPts[2].x, dstPts[2].y, dstPts[3].x, dstPts[3].y);
    if (!q2s || !s2d) return null;
    return mul3(s2d, adjugate3(q2s));
  }

  function sampleGrid(bin, w, h, dim, H) {
    const mat = new Uint8Array(dim * dim);
    for (let y = 0; y < dim; y++) {
      const gy = y + 0.5;
      for (let x = 0; x < dim; x++) {
        const gx = x + 0.5;
        const den = H[6] * gx + H[7] * gy + H[8];
        if (Math.abs(den) < 1e-9) return null;
        const px = Math.round((H[0] * gx + H[1] * gy + H[2]) / den);
        const py = Math.round((H[3] * gx + H[4] * gy + H[5]) / den);
        if (px < 0 || px >= w || py < 0 || py >= h) return null;
        mat[y * dim + x] = bin[py * w + px];
      }
    }
    return mat;
  }

  // ---- Format & Version Info Decoding ----
  function decodeFormatInfo(mat, dim) {
    let f1 = 0;
    for (let i = 0; i <= 5; i++) f1 = (f1 << 1) | mat[8 * dim + i];
    f1 = (f1 << 1) | mat[8 * dim + 7];
    f1 = (f1 << 1) | mat[8 * dim + 8];
    f1 = (f1 << 1) | mat[7 * dim + 8];
    for (let i = 5; i >= 0; i--) f1 = (f1 << 1) | mat[i * dim + 8];

    let f2 = 0;
    for (let i = dim - 1; i >= dim - 7; i--) f2 = (f2 << 1) | mat[i * dim + 8];
    for (let i = dim - 8; i < dim; i++) f2 = (f2 << 1) | mat[8 * dim + i];

    let bestIdx = -1, bestDist = 4;
    for (let i = 0; i < 32; i++) {
      const code = FORMAT_CODES[i];
      const d1 = popcount(f1 ^ code);
      const d2 = popcount(f2 ^ code);
      const d = Math.min(d1, d2);
      if (d < bestDist) { bestDist = d; bestIdx = i; }
    }
    if (bestIdx < 0) return null;
    return { ecIdx: EC_CODE_TO_IDX[(bestIdx >> 3) & 3], mask: bestIdx & 7 };
  }

  function decodeVersionInfo(mat, dim) {
    const estV = (dim - 17) / 4;
    if (estV < 7) return estV;
    let v1 = 0;
    for (let j = 5; j >= 0; j--) {
      for (let i = dim - 9; i >= dim - 11; i--) v1 = (v1 << 1) | mat[j * dim + i];
    }
    let v2 = 0;
    for (let i = 5; i >= 0; i--) {
      for (let j = dim - 9; j >= dim - 11; j--) v2 = (v2 << 1) | mat[j * dim + i];
    }
    let bestV = -1, bestDist = 4;
    for (let v = 7; v <= 40; v++) {
      const code = VERSION_CODES[v];
      const d = Math.min(popcount(v1 ^ code), popcount(v2 ^ code));
      if (d < bestDist) { bestDist = d; bestV = v; }
    }
    return bestV >= 7 ? bestV : estV;
  }

  function buildFunctionMask(version, dim) {
    const fn = new Uint8Array(dim * dim);
    function fill(x0, y0, w, h) {
      for (let y = y0; y < y0 + h; y++) {
        for (let x = x0; x < x0 + w; x++) {
          if (x >= 0 && x < dim && y >= 0 && y < dim) fn[y * dim + x] = 1;
        }
      }
    }
    // Finders + separators + format areas
    fill(0, 0, 9, 9);
    fill(dim - 8, 0, 8, 9);
    fill(0, dim - 8, 9, 8);
    // Timing patterns
    for (let i = 0; i < dim; i++) { fn[6 * dim + i] = 1; fn[i * dim + 6] = 1; }
    // Alignment patterns
    const centers = ALIGN_CENTERS[version] || [];
    for (let i = 0; i < centers.length; i++) {
      for (let j = 0; j < centers.length; j++) {
        if ((i === 0 && j === 0) || (i === 0 && j === centers.length - 1) || (i === centers.length - 1 && j === 0)) continue;
        fill(centers[i] - 2, centers[j] - 2, 5, 5);
      }
    }
    // Version info areas (V >= 7)
    if (version >= 7) {
      fill(dim - 11, 0, 3, 6);
      fill(0, dim - 11, 6, 3);
    }
    return fn;
  }

  function maskBit(mask, r, c) {
    switch (mask) {
      case 0: return ((r + c) & 1) === 0;
      case 1: return (r & 1) === 0;
      case 2: return (c % 3) === 0;
      case 3: return ((r + c) % 3) === 0;
      case 4: return (((r >> 1) + ((c / 3) | 0)) & 1) === 0;
      case 5: return ((r * c) & 1) + ((r * c) % 3) === 0;
      case 6: return ((((r * c) & 1) + ((r * c) % 3)) & 1) === 0;
      case 7: return ((((r + c) & 1) + ((r * c) % 3)) & 1) === 0;
      default: return false;
    }
  }

  function readCodewords(mat, version, dim, mask) {
    const fn = buildFunctionMask(version, dim);
    const bytes = [];
    let cur = 0, bits = 0, up = true;
    for (let right = dim - 1; right > 0; right -= 2) {
      if (right === 6) right--;
      for (let step = 0; step < dim; step++) {
        const y = up ? (dim - 1 - step) : step;
        for (let col = 0; col < 2; col++) {
          const x = right - col;
          if (!fn[y * dim + x]) {
            let bit = mat[y * dim + x];
            if (maskBit(mask, y, x)) bit ^= 1;
            cur = (cur << 1) | bit;
            if (++bits === 8) { bytes.push(cur); cur = 0; bits = 0; }
          }
        }
      }
      up = !up;
    }
    return new Uint8Array(bytes);
  }

  // ---- GF(256) Reed-Solomon Decoder (Syndrome + Berlekamp-Massey + Chien + Forney) ----
  function rsCorrect(block, ecLen) {
    const n = block.length;
    const synd = new Uint8Array(ecLen);
    let hasError = false;
    for (let i = 0; i < ecLen; i++) {
      let s = 0;
      const a = GF_EXP[i];
      for (let j = 0; j < n; j++) s = gfMul(s, a) ^ block[j];
      synd[i] = s;
      if (s !== 0) hasError = true;
    }
    if (!hasError) return true;

    // Berlekamp-Massey
    let C = [1], B = [1], L = 0, m = 1, b = 1;
    for (let r = 0; r < ecLen; r++) {
      let d = synd[r];
      for (let i = 1; i <= L; i++) d ^= gfMul(C[i], synd[r - i]);
      if (d === 0) {
        m++;
      } else {
        const T = C.slice();
        const coef = gfMul(d, gfInv(b));
        while (C.length < B.length + m) C.push(0);
        for (let i = 0; i < B.length; i++) C[i + m] ^= gfMul(coef, B[i]);
        if (2 * L <= r) { L = r + 1 - L; B = T; b = d; m = 1; }
        else { m++; }
      }
    }
    if (L > (ecLen >> 1)) return false;

    // Chien search for roots of C(x)
    const errPos = [];
    for (let i = 0; i < n; i++) {
      const xInv = GF_EXP[(255 - i) % 255];
      let val = 0;
      let pow = 1;
      for (let k = 0; k < C.length; k++) {
        val ^= gfMul(C[k], pow);
        pow = gfMul(pow, xInv);
      }
      if (val === 0) errPos.push(i);
    }
    if (errPos.length !== L) return false;

    // Compute error evaluator Omega(x) = (S(x) * C(x)) mod x^ecLen
    const omega = new Uint8Array(ecLen);
    for (let i = 0; i < ecLen; i++) {
      let v = 0;
      for (let j = 0; j < C.length && j <= i; j++) v ^= gfMul(C[j], synd[i - j]);
      omega[i] = v;
    }

    // Forney algorithm: e_k = X_k * Omega(X_k^-1) / C'(X_k^-1)
    for (let e = 0; e < errPos.length; e++) {
      const pos = errPos[e]; // power index from LSB (block[n - 1 - pos])
      const xInv = GF_EXP[(255 - pos) % 255];
      let num = 0, pow = 1;
      for (let i = 0; i < ecLen; i++) {
        num ^= gfMul(omega[i], pow);
        pow = gfMul(pow, xInv);
      }
      let den = 0;
      pow = 1;
      for (let i = 1; i < C.length; i += 2) {
        den ^= gfMul(C[i], pow);
        pow = gfMul(pow, gfMul(xInv, xInv));
      }
      if (den === 0) return false;
      const mag = gfMul(GF_EXP[pos % 255], gfMul(num, gfInv(den)));
      block[n - 1 - pos] ^= mag;
    }

    // Re-verify syndromes == 0
    for (let i = 0; i < ecLen; i++) {
      let s = 0;
      const a = GF_EXP[i];
      for (let j = 0; j < n; j++) s = gfMul(s, a) ^ block[j];
      if (s !== 0) return false;
    }
    return true;
  }

  function deinterleaveAndCorrect(raw, version, ecIdx) {
    const spec = EC_TABLE[ecIdx] && EC_TABLE[ecIdx][version];
    if (!spec) return null;
    const ecPerBlock = spec[0];
    const blocks = [];
    for (let i = 0; i < spec[1]; i++) blocks.push({ dataLen: spec[2], buf: new Uint8Array(spec[2] + ecPerBlock) });
    if (spec.length >= 5) {
      for (let i = 0; i < spec[3]; i++) blocks.push({ dataLen: spec[4], buf: new Uint8Array(spec[4] + ecPerBlock) });
    }
    const maxData = blocks[blocks.length - 1].dataLen;
    let off = 0;
    for (let col = 0; col < maxData; col++) {
      for (let b = 0; b < blocks.length; b++) {
        if (col < blocks[b].dataLen) {
          if (off >= raw.length) return null;
          blocks[b].buf[col] = raw[off++];
        }
      }
    }
    for (let col = 0; col < ecPerBlock; col++) {
      for (let b = 0; b < blocks.length; b++) {
        if (off >= raw.length) return null;
        blocks[b].buf[blocks[b].dataLen + col] = raw[off++];
      }
    }
    let totalData = 0;
    for (let b = 0; b < blocks.length; b++) {
      if (!rsCorrect(blocks[b].buf, ecPerBlock)) return null;
      totalData += blocks[b].dataLen;
    }
    const out = new Uint8Array(totalData);
    let p = 0;
    for (let b = 0; b < blocks.length; b++) {
      out.set(blocks[b].buf.subarray(0, blocks[b].dataLen), p);
      p += blocks[b].dataLen;
    }
    return out;
  }

  // ---- Bitstream Decoder ----
  const ALPHANUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

  function decodeDataBytes(data, version) {
    let bitPos = 0;
    const totalBits = data.length * 8;
    function readBits(n) {
      if (bitPos + n > totalBits) return -1;
      let v = 0;
      for (let i = 0; i < n; i++) {
        const byteIdx = bitPos >> 3;
        const bitIdx = 7 - (bitPos & 7);
        v = (v << 1) | ((data[byteIdx] >> bitIdx) & 1);
        bitPos++;
      }
      return v;
    }
    const vGroup = version <= 9 ? 0 : (version <= 26 ? 1 : 2);
    const numBits = [10, 12, 14][vGroup];
    const alphaBits = [9, 11, 13][vGroup];
    const byteBits = [8, 16, 16][vGroup];

    const rawChunks = [];
    let text = "";
    let hasRawBinary = false;

    while (bitPos + 4 <= totalBits) {
      const mode = readBits(4);
      if (mode === 0) break; // Terminator
      if (mode === 1) { // Numeric
        const count = readBits(numBits);
        if (count < 0) return null;
        let rem = count;
        while (rem >= 3) {
          const g = readBits(10);
          if (g < 0 || g >= 1000) return null;
          text += String(g).padStart(3, "0");
          rem -= 3;
        }
        if (rem === 2) {
          const g = readBits(7);
          if (g < 0 || g >= 100) return null;
          text += String(g).padStart(2, "0");
        } else if (rem === 1) {
          const g = readBits(4);
          if (g < 0 || g >= 10) return null;
          text += String(g);
        }
      } else if (mode === 2) { // Alphanumeric
        const count = readBits(alphaBits);
        if (count < 0) return null;
        let rem = count;
        while (rem >= 2) {
          const g = readBits(11);
          if (g < 0 || g >= 2025) return null;
          text += ALPHANUM[(g / 45) | 0] + ALPHANUM[g % 45];
          rem -= 2;
        }
        if (rem === 1) {
          const g = readBits(6);
          if (g < 0 || g >= 45) return null;
          text += ALPHANUM[g];
        }
      } else if (mode === 4) { // Byte
        const count = readBits(byteBits);
        if (count < 0) return null;
        const arr = new Uint8Array(count);
        for (let i = 0; i < count; i++) {
          const b = readBits(8);
          if (b < 0) return null;
          arr[i] = b;
        }
        rawChunks.push(arr);
        let decodedStr = "";
        try {
          decodedStr = new TextDecoder("utf-8", { fatal: true }).decode(arr);
          for (let i = 0; i < arr.length; i++) {
            if (arr[i] < 0x09 || (arr[i] > 0x0d && arr[i] < 0x20)) { hasRawBinary = true; break; }
          }
        } catch (_) {
          hasRawBinary = true;
        }
        if (!hasRawBinary) text += decodedStr;
      } else if (mode === 7) { // ECI
        const b1 = readBits(8);
        if (b1 < 0) return null;
        if ((b1 & 0xc0) === 0x80) { if (readBits(8) < 0) return null; }
        else if ((b1 & 0xe0) === 0xc0) { if (readBits(16) < 0) return null; }
      } else if (mode === 3) { // Structured append header
        if (readBits(16) < 0) return null;
      } else if (mode === 5 || mode === 9) { // FNC1
        // ignore indicator
      } else {
        return null;
      }
    }

    let totalRawLen = 0;
    for (let i = 0; i < rawChunks.length; i++) totalRawLen += rawChunks[i].length;
    const rawBytes = new Uint8Array(totalRawLen);
    let rOff = 0;
    for (let i = 0; i < rawChunks.length; i++) { rawBytes.set(rawChunks[i], rOff); rOff += rawChunks[i].length; }

    // Compact SeedQR is a 16-byte (12 words) or 32-byte (24 words) raw binary byte payload:
    // surface lowercase hex automatically when binary bytes cannot be represented as clean UTF-8.
    if (hasRawBinary && rawBytes.length > 0 && !text) {
      let hex = "";
      for (let i = 0; i < rawBytes.length; i++) hex += rawBytes[i].toString(16).padStart(2, "0");
      return { data: hex, bytes: rawBytes, binary: true };
    }
    if (!text && rawBytes.length === 0) return null;
    return { data: text, bytes: rawBytes, binary: false };
  }

  // ---- End-to-end single binary-matrix decode ----
  function decodeBinary(bin, w, h) {
    const fp = findFinderPatterns(bin, w, h);
    if (!fp) return null;
    const modSize = (fp.tl.mod + fp.tr.mod + fp.bl.mod) / 3;
    if (modSize < 1.0) return null;

    const topDist = Math.hypot(fp.tr.x - fp.tl.x, fp.tr.y - fp.tl.y);
    const leftDist = Math.hypot(fp.bl.x - fp.tl.x, fp.bl.y - fp.tl.y);
    const avgDist = (topDist + leftDist) / 2;
    let dimEst = Math.round(avgDist / modSize) + 7;
    // Snap to nearest valid 4*V + 17
    const rem = (dimEst - 17) & 3;
    if (rem === 1) dimEst -= 1;
    else if (rem === 2) dimEst += 2;
    else if (rem === 3) dimEst += 1;

    // Try dimEst first, then +/- 4 in case module-size estimate was slightly off
    const dimCandidates = [dimEst];
    if (dimEst - 4 >= 21) dimCandidates.push(dimEst - 4);
    if (dimEst + 4 <= 177) dimCandidates.push(dimEst + 4);

    for (let di = 0; di < dimCandidates.length; di++) {
      const dim = dimCandidates[di];
      if (dim < 21 || dim > 177 || ((dim - 17) & 3) !== 0) continue;
      const vEst = (dim - 17) >> 2;

      let H = null;
      if (vEst >= 2) {
        const alignCoord = dim - 6.5;
        const scale = (dim - 10) / (dim - 7);
        const estAlignX = fp.tl.x + (fp.tr.x - fp.tl.x + fp.bl.x - fp.tl.x) * scale;
        const estAlignY = fp.tl.y + (fp.tr.y - fp.tl.y + fp.bl.y - fp.tl.y) * scale;
        const align = findAlignmentPattern(bin, w, h, estAlignX, estAlignY, modSize);
        if (align) {
          H = buildHomography(
            [{ x: 3.5, y: 3.5 }, { x: dim - 3.5, y: 3.5 }, { x: alignCoord, y: alignCoord }, { x: 3.5, y: dim - 3.5 }],
            [fp.tl, fp.tr, align, fp.bl]
          );
        }
      }
      if (!H) {
        const br = { x: fp.tr.x + fp.bl.x - fp.tl.x, y: fp.tr.y + fp.bl.y - fp.tl.y };
        H = buildHomography(
          [{ x: 3.5, y: 3.5 }, { x: dim - 3.5, y: 3.5 }, { x: dim - 3.5, y: dim - 3.5 }, { x: 3.5, y: dim - 3.5 }],
          [fp.tl, fp.tr, br, fp.bl]
        );
      }
      if (!H) continue;

      const mat = sampleGrid(bin, w, h, dim, H);
      if (!mat) continue;

      const fmt = decodeFormatInfo(mat, dim);
      if (!fmt) continue;
      const version = decodeVersionInfo(mat, dim);
      if (version < 1 || version > 40 || (version * 4 + 17) !== dim) continue;

      const raw = readCodewords(mat, version, dim, fmt.mask);
      const data = deinterleaveAndCorrect(raw, version, fmt.ecIdx);
      if (!data) continue;
      const decoded = decodeDataBytes(data, version);
      if (decoded) return decoded;
    }
    return null;
  }

  function decodeImageData(imageData) {
    if (!imageData || !imageData.data || !imageData.width || !imageData.height) return null;
    const w = imageData.width | 0;
    const h = imageData.height | 0;
    if (w < 21 || h < 21) return null;
    const gray = toGrayscale(imageData.data, w, h);

    // Pass 1: Otsu global threshold (fastest & cleanest for digital screenshots / rendered QR)
    let res = decodeBinary(binarizeOtsu(gray, w, h, false), w, h);
    if (res) return res;
    // Pass 2: Adaptive local threshold (handles uneven webcam lighting / shadows)
    res = decodeBinary(binarizeAdaptive(gray, w, h, false), w, h);
    if (res) return res;
    // Pass 3: Inverted polarity (dark-background light-module QR screenshots)
    res = decodeBinary(binarizeOtsu(gray, w, h, true), w, h);
    if (res) return res;
    res = decodeBinary(binarizeAdaptive(gray, w, h, true), w, h);
    return res || null;
  }

  let _scratchCanvas = null;
  function decodeSource(src) {
    if (!src || typeof document === "undefined") return null;
    const sw = src.videoWidth || src.naturalWidth || src.width || 0;
    const sh = src.videoHeight || src.naturalHeight || src.height || 0;
    if (sw < 21 || sh < 21) return null;
    const maxDim = 960;
    const scale = (sw > maxDim || sh > maxDim) ? (maxDim / Math.max(sw, sh)) : 1;
    const cw = Math.max(21, Math.round(sw * scale));
    const ch = Math.max(21, Math.round(sh * scale));
    if (!_scratchCanvas) _scratchCanvas = document.createElement("canvas");
    if (_scratchCanvas.width !== cw) _scratchCanvas.width = cw;
    if (_scratchCanvas.height !== ch) _scratchCanvas.height = ch;
    const ctx = _scratchCanvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) return null;
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, cw, ch);
    ctx.drawImage(src, 0, 0, cw, ch);
    const imgData = ctx.getImageData(0, 0, cw, ch);
    return decodeImageData(imgData);
  }

  const api = { decodeImageData, decodeSource };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (root) root.BTCWitQrDecoder = api;
})(typeof window !== "undefined" ? window : globalThis);
