function() {
  /* X25519 (Curve25519 scalar multiplication), HSalsa20/XSalsa20-Poly1305
   * (NaCl secretbox) and SHA-256/HMAC-SHA256, ported to plain ES5 (no typed
   * arrays assumed unavailable, but only plain arrays of bytes are used so
   * this runs the same with or without them) from the public-domain
   * tweetnacl-js algorithms. Structure intentionally mirrors tweetnacl-js
   * so it stays diffable against the original for review. */

  /* ---------- gf (field element) arithmetic, 16 limbs base 2^16 ---------- */

  function gf(init) {
    var i, r = new Array(16);
    for (i = 0; i < 16; i++) r[i] = (init && init[i]) || 0;
    return r;
  }

  var gf0 = gf();
  var gf1 = gf([1]);
  var _121665 = gf([0xDB41, 1]);
  var _9 = (function() {
    var n = new Array(32);
    for (var i = 0; i < 32; i++) n[i] = 0;
    n[0] = 9;
    return n;
  })();

  function car25519(o) {
    var c;
    var i;
    for (i = 0; i < 16; i++) {
      o[i] += 65536;
      c = Math.floor(o[i] / 65536);
      o[(i + 1) * (i < 15 ? 1 : 0) % 16] += c - 1 + 37 * (c - 1) * (i === 15 ? 1 : 0);
      o[i] -= c * 65536;
    }
  }

  function sel25519(p, q, b) {
    var t, c = ~(b - 1);
    for (var i = 0; i < 16; i++) {
      t = c & (p[i] ^ q[i]);
      p[i] ^= t;
      q[i] ^= t;
    }
  }

  function pack25519(o, n) {
    var i, j, b;
    var m = gf(), t = gf();
    for (i = 0; i < 16; i++) t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (j = 0; j < 2; j++) {
      m[0] = t[0] - 0xffed;
      for (i = 1; i < 15; i++) {
        m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
        m[i - 1] &= 0xffff;
      }
      m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
      b = (m[15] >> 16) & 1;
      m[14] &= 0xffff;
      sel25519(t, m, 1 - b);
    }
    for (i = 0; i < 16; i++) {
      o[2 * i] = t[i] & 0xff;
      o[2 * i + 1] = t[i] >> 8;
    }
  }

  function unpack25519(o, n) {
    var i;
    for (i = 0; i < 16; i++) o[i] = n[2 * i] + (n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
  }

  function A(o, a, b) {
    for (var i = 0; i < 16; i++) o[i] = a[i] + b[i];
  }

  function Z(o, a, b) {
    for (var i = 0; i < 16; i++) o[i] = a[i] - b[i];
  }

  function M(o, a, b) {
    var i, j;
    var t = new Array(31);
    for (i = 0; i < 31; i++) t[i] = 0;
    for (i = 0; i < 16; i++) {
      for (j = 0; j < 16; j++) {
        t[i + j] += a[i] * b[j];
      }
    }
    for (i = 0; i < 15; i++) {
      t[i] += 38 * t[i + 16];
    }
    for (i = 0; i < 16; i++) o[i] = t[i];
    car25519(o);
    car25519(o);
  }

  function S(o, a) {
    M(o, a, a);
  }

  function inv25519(o, i) {
    var c = gf();
    var a;
    for (a = 0; a < 16; a++) c[a] = i[a];
    for (a = 253; a >= 0; a--) {
      S(c, c);
      if (a !== 2 && a !== 4) M(c, c, i);
    }
    for (a = 0; a < 16; a++) o[a] = c[a];
  }

  function crypto_scalarmult(q, n, p) {
    var z = new Array(32);
    var x = new Array(80);
    var r, i;
    var a = gf(), b = gf(), c = gf(), d = gf(), e = gf(), f = gf();
    for (i = 0; i < 31; i++) z[i] = n[i];
    z[31] = (n[31] & 127) | 64;
    z[0] &= 248;
    unpack25519(x, p);
    for (i = 0; i < 16; i++) {
      b[i] = x[i];
      d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;
    for (i = 254; i >= 0; --i) {
      r = (z[i >>> 3] >>> (i & 7)) & 1;
      sel25519(a, b, r);
      sel25519(c, d, r);
      A(e, a, c);
      Z(a, a, c);
      A(c, b, d);
      Z(b, b, d);
      S(d, e);
      S(f, a);
      M(a, c, a);
      M(c, b, e);
      A(e, a, c);
      Z(a, a, c);
      S(b, a);
      Z(c, d, f);
      M(a, c, _121665);
      A(a, a, d);
      M(c, c, a);
      M(a, d, f);
      M(d, b, x);
      S(b, e);
      sel25519(a, b, r);
      sel25519(c, d, r);
    }
    for (i = 0; i < 16; i++) {
      x[i + 16] = a[i];
      x[i + 32] = c[i];
      x[i + 48] = b[i];
      x[i + 64] = d[i];
    }
    var x32 = x.slice(32, 48);
    var x16 = x.slice(16, 32);
    inv25519(x32, x32);
    M(x16, x16, x32);
    pack25519(q, x16);
    return 0;
  }

  function crypto_scalarmult_base(q, n) {
    return crypto_scalarmult(q, n, _9);
  }

  /* ---------- Salsa20 / HSalsa20 / XSalsa20 ---------- */

  function L32(x, c) {
    return ((x << c) | (x >>> (32 - c))) | 0;
  }

  function ld32(x, i) {
    var u = x[i + 3] & 0xff;
    u = (u << 8) | (x[i + 2] & 0xff);
    u = (u << 8) | (x[i + 1] & 0xff);
    return ((u << 8) | (x[i + 0] & 0xff)) >>> 0;
  }

  function st32(x, i, u) {
    var j;
    for (j = 0; j < 4; j++) {
      x[i + j] = u & 0xff;
      u >>>= 8;
    }
  }

  var sigma = [101, 120, 112, 97, 110, 100, 32, 51, 50, 45, 98, 121, 116, 101, 32, 107];

  function core(out, inp, k, c, hsalsa) {
    var w = new Array(16), x = new Array(16), y = new Array(16), t = new Array(4);
    var i, j, m;

    for (i = 0; i < 4; i++) {
      x[5 * i] = ld32(c, 4 * i);
      x[1 + i] = ld32(k, 4 * i);
      x[6 + i] = ld32(inp, 4 * i);
      x[11 + i] = ld32(k, 16 + 4 * i);
    }

    for (i = 0; i < 16; i++) y[i] = x[i];

    for (i = 0; i < 20; i++) {
      for (j = 0; j < 4; j++) {
        for (m = 0; m < 4; m++) t[m] = x[(5 * j + 4 * m) % 16];
        t[1] ^= L32((t[0] + t[3]) | 0, 7);
        t[2] ^= L32((t[1] + t[0]) | 0, 9);
        t[3] ^= L32((t[2] + t[1]) | 0, 13);
        t[0] ^= L32((t[3] + t[2]) | 0, 18);
        for (m = 0; m < 4; m++) w[4 * j + (j + m) % 4] = t[m];
      }
      for (m = 0; m < 16; m++) x[m] = w[m];
    }

    if (hsalsa) {
      for (i = 0; i < 16; i++) x[i] = (x[i] + y[i]) | 0;
      for (i = 0; i < 4; i++) {
        x[5 * i] = (x[5 * i] - ld32(c, 4 * i)) >>> 0;
        x[6 + i] = (x[6 + i] - ld32(inp, 4 * i)) >>> 0;
      }
      for (i = 0; i < 4; i++) {
        st32(out, 4 * i, x[5 * i]);
        st32(out, 16 + 4 * i, x[6 + i]);
      }
    } else {
      for (i = 0; i < 16; i++) st32(out, 4 * i, (x[i] + y[i]) | 0);
    }
  }

  function crypto_core_salsa20(out, inp, k, c) {
    core(out, inp, k, c, false);
  }

  function crypto_core_hsalsa20(out, inp, k, c) {
    core(out, inp, k, c, true);
  }

  function crypto_stream_salsa20_xor(c, cpos, m, mpos, b, n, k) {
    var z = new Array(16), x = new Array(64);
    var u, i;
    for (i = 0; i < 16; i++) z[i] = 0;
    for (i = 0; i < 8; i++) z[i] = n[i];
    while (b >= 64) {
      crypto_core_salsa20(x, z, k, sigma);
      for (i = 0; i < 64; i++) c[cpos + i] = (m ? m[mpos + i] : 0) ^ x[i];
      u = 1;
      for (i = 8; i < 16; i++) {
        u = (u + (z[i] & 0xff)) | 0;
        z[i] = u & 0xff;
        u >>>= 8;
      }
      b -= 64;
      cpos += 64;
      if (m) mpos += 64;
    }
    if (b > 0) {
      crypto_core_salsa20(x, z, k, sigma);
      for (i = 0; i < b; i++) c[cpos + i] = (m ? m[mpos + i] : 0) ^ x[i];
    }
    return 0;
  }

  function crypto_stream_salsa20(c, cpos, b, n, k) {
    return crypto_stream_salsa20_xor(c, cpos, null, 0, b, n, k);
  }

  function crypto_stream_xsalsa20(c, cpos, d, n, k) {
    var s = new Array(32);
    crypto_core_hsalsa20(s, n, k, sigma);
    var sn = new Array(8);
    for (var i = 0; i < 8; i++) sn[i] = n[16 + i];
    return crypto_stream_salsa20(c, cpos, d, sn, s);
  }

  function crypto_stream_xsalsa20_xor(c, cpos, m, mpos, d, n, k) {
    var s = new Array(32);
    crypto_core_hsalsa20(s, n, k, sigma);
    var sn = new Array(8);
    for (var i = 0; i < 8; i++) sn[i] = n[16 + i];
    return crypto_stream_salsa20_xor(c, cpos, m, mpos, d, sn, s);
  }

  /* ---------- Poly1305 one-time authenticator ---------- */

  function poly1305(key) {
    this.buffer = new Array(16);
    this.r = new Array(10);
    this.h = new Array(10);
    this.pad = new Array(8);
    this.leftover = 0;
    this.fin = 0;
    var i;
    for (i = 0; i < 16; i++) this.buffer[i] = 0;
    for (i = 0; i < 10; i++) this.h[i] = 0;

    var t0, t1, t2, t3, t4, t5, t6, t7;

    t0 = key[0] & 0xff | (key[1] & 0xff) << 8; this.r[0] = (t0) & 0x1fff;
    t1 = key[2] & 0xff | (key[3] & 0xff) << 8; this.r[1] = ((t0 >>> 13) | (t1 << 3)) & 0x1fff;
    t2 = key[4] & 0xff | (key[5] & 0xff) << 8; this.r[2] = ((t1 >>> 10) | (t2 << 6)) & 0x1f03;
    t3 = key[6] & 0xff | (key[7] & 0xff) << 8; this.r[3] = ((t2 >>> 7) | (t3 << 9)) & 0x1fff;
    t4 = key[8] & 0xff | (key[9] & 0xff) << 8; this.r[4] = ((t3 >>> 4) | (t4 << 12)) & 0x00ff;
    this.r[5] = ((t4 >>> 1)) & 0x1ffe;
    t5 = key[10] & 0xff | (key[11] & 0xff) << 8; this.r[6] = ((t4 >>> 14) | (t5 << 2)) & 0x1fff;
    t6 = key[12] & 0xff | (key[13] & 0xff) << 8; this.r[7] = ((t5 >>> 11) | (t6 << 5)) & 0x1f81;
    t7 = key[14] & 0xff | (key[15] & 0xff) << 8; this.r[8] = ((t6 >>> 8) | (t7 << 8)) & 0x1fff;
    this.r[9] = ((t7 >>> 5)) & 0x007f;

    this.pad[0] = key[16] & 0xff | (key[17] & 0xff) << 8;
    this.pad[1] = key[18] & 0xff | (key[19] & 0xff) << 8;
    this.pad[2] = key[20] & 0xff | (key[21] & 0xff) << 8;
    this.pad[3] = key[22] & 0xff | (key[23] & 0xff) << 8;
    this.pad[4] = key[24] & 0xff | (key[25] & 0xff) << 8;
    this.pad[5] = key[26] & 0xff | (key[27] & 0xff) << 8;
    this.pad[6] = key[28] & 0xff | (key[29] & 0xff) << 8;
    this.pad[7] = key[30] & 0xff | (key[31] & 0xff) << 8;
  }

  poly1305.prototype.blocks = function(m, mpos, bytes) {
    var hibit = this.fin ? 0 : (1 << 11);
    var t0, t1, t2, t3, t4, t5, t6, t7, c;
    var d0, d1, d2, d3, d4, d5, d6, d7, d8, d9;

    var h0 = this.h[0], h1 = this.h[1], h2 = this.h[2], h3 = this.h[3], h4 = this.h[4],
        h5 = this.h[5], h6 = this.h[6], h7 = this.h[7], h8 = this.h[8], h9 = this.h[9];

    var r0 = this.r[0], r1 = this.r[1], r2 = this.r[2], r3 = this.r[3], r4 = this.r[4],
        r5 = this.r[5], r6 = this.r[6], r7 = this.r[7], r8 = this.r[8], r9 = this.r[9];

    while (bytes >= 16) {
      t0 = m[mpos + 0] & 0xff | (m[mpos + 1] & 0xff) << 8; h0 += (t0) & 0x1fff;
      t1 = m[mpos + 2] & 0xff | (m[mpos + 3] & 0xff) << 8; h1 += ((t0 >>> 13) | (t1 << 3)) & 0x1fff;
      t2 = m[mpos + 4] & 0xff | (m[mpos + 5] & 0xff) << 8; h2 += ((t1 >>> 10) | (t2 << 6)) & 0x1fff;
      t3 = m[mpos + 6] & 0xff | (m[mpos + 7] & 0xff) << 8; h3 += ((t2 >>> 7) | (t3 << 9)) & 0x1fff;
      t4 = m[mpos + 8] & 0xff | (m[mpos + 9] & 0xff) << 8; h4 += ((t3 >>> 4) | (t4 << 12)) & 0x1fff;
      h5 += ((t4 >>> 1)) & 0x1fff;
      t5 = m[mpos + 10] & 0xff | (m[mpos + 11] & 0xff) << 8; h6 += ((t4 >>> 14) | (t5 << 2)) & 0x1fff;
      t6 = m[mpos + 12] & 0xff | (m[mpos + 13] & 0xff) << 8; h7 += ((t5 >>> 11) | (t6 << 5)) & 0x1fff;
      t7 = m[mpos + 14] & 0xff | (m[mpos + 15] & 0xff) << 8; h8 += ((t6 >>> 8) | (t7 << 8)) & 0x1fff;
      h9 += ((t7 >>> 5)) | hibit;

      c = 0;

      d0 = c + h0 * r0 + h1 * (5 * r9) + h2 * (5 * r8) + h3 * (5 * r7) + h4 * (5 * r6);
      c = Math.floor(d0 / 8192); d0 &= 0x1fff;
      d0 += h5 * (5 * r5) + h6 * (5 * r4) + h7 * (5 * r3) + h8 * (5 * r2) + h9 * (5 * r1);
      c += Math.floor(d0 / 8192); d0 &= 0x1fff;

      d1 = c + h0 * r1 + h1 * r0 + h2 * (5 * r9) + h3 * (5 * r8) + h4 * (5 * r7);
      c = Math.floor(d1 / 8192); d1 &= 0x1fff;
      d1 += h5 * (5 * r6) + h6 * (5 * r5) + h7 * (5 * r4) + h8 * (5 * r3) + h9 * (5 * r2);
      c += Math.floor(d1 / 8192); d1 &= 0x1fff;

      d2 = c + h0 * r2 + h1 * r1 + h2 * r0 + h3 * (5 * r9) + h4 * (5 * r8);
      c = Math.floor(d2 / 8192); d2 &= 0x1fff;
      d2 += h5 * (5 * r7) + h6 * (5 * r6) + h7 * (5 * r5) + h8 * (5 * r4) + h9 * (5 * r3);
      c += Math.floor(d2 / 8192); d2 &= 0x1fff;

      d3 = c + h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * (5 * r9);
      c = Math.floor(d3 / 8192); d3 &= 0x1fff;
      d3 += h5 * (5 * r8) + h6 * (5 * r7) + h7 * (5 * r6) + h8 * (5 * r5) + h9 * (5 * r4);
      c += Math.floor(d3 / 8192); d3 &= 0x1fff;

      d4 = c + h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
      c = Math.floor(d4 / 8192); d4 &= 0x1fff;
      d4 += h5 * (5 * r9) + h6 * (5 * r8) + h7 * (5 * r7) + h8 * (5 * r6) + h9 * (5 * r5);
      c += Math.floor(d4 / 8192); d4 &= 0x1fff;

      d5 = c + h0 * r5 + h1 * r4 + h2 * r3 + h3 * r2 + h4 * r1;
      c = Math.floor(d5 / 8192); d5 &= 0x1fff;
      d5 += h5 * r0 + h6 * (5 * r9) + h7 * (5 * r8) + h8 * (5 * r7) + h9 * (5 * r6);
      c += Math.floor(d5 / 8192); d5 &= 0x1fff;

      d6 = c + h0 * r6 + h1 * r5 + h2 * r4 + h3 * r3 + h4 * r2;
      c = Math.floor(d6 / 8192); d6 &= 0x1fff;
      d6 += h5 * r1 + h6 * r0 + h7 * (5 * r9) + h8 * (5 * r8) + h9 * (5 * r7);
      c += Math.floor(d6 / 8192); d6 &= 0x1fff;

      d7 = c + h0 * r7 + h1 * r6 + h2 * r5 + h3 * r4 + h4 * r3;
      c = Math.floor(d7 / 8192); d7 &= 0x1fff;
      d7 += h5 * r2 + h6 * r1 + h7 * r0 + h8 * (5 * r9) + h9 * (5 * r8);
      c += Math.floor(d7 / 8192); d7 &= 0x1fff;

      d8 = c + h0 * r8 + h1 * r7 + h2 * r6 + h3 * r5 + h4 * r4;
      c = Math.floor(d8 / 8192); d8 &= 0x1fff;
      d8 += h5 * r3 + h6 * r2 + h7 * r1 + h8 * r0 + h9 * (5 * r9);
      c += Math.floor(d8 / 8192); d8 &= 0x1fff;

      d9 = c + h0 * r9 + h1 * r8 + h2 * r7 + h3 * r6 + h4 * r5;
      c = Math.floor(d9 / 8192); d9 &= 0x1fff;
      d9 += h5 * r4 + h6 * r3 + h7 * r2 + h8 * r1 + h9 * r0;
      c += Math.floor(d9 / 8192); d9 &= 0x1fff;

      c = ((c << 2) + c) | 0;
      c = (c + d0) | 0;
      d0 = c & 0x1fff;
      c = Math.floor(c / 8192);
      d1 += c;

      h0 = d0; h1 = d1; h2 = d2; h3 = d3; h4 = d4; h5 = d5; h6 = d6; h7 = d7; h8 = d8; h9 = d9;

      mpos += 16;
      bytes -= 16;
    }
    this.h[0] = h0; this.h[1] = h1; this.h[2] = h2; this.h[3] = h3; this.h[4] = h4;
    this.h[5] = h5; this.h[6] = h6; this.h[7] = h7; this.h[8] = h8; this.h[9] = h9;
  };

  poly1305.prototype.finish = function(mac, macpos) {
    var g = new Array(10);
    var c, mask, f, i;

    if (this.leftover) {
      i = this.leftover;
      this.buffer[i++] = 1;
      for (; i < 16; i++) this.buffer[i] = 0;
      this.fin = 1;
      this.blocks(this.buffer, 0, 16);
    }

    c = this.h[1] >>> 13;
    this.h[1] &= 0x1fff;
    for (i = 2; i < 10; i++) {
      this.h[i] += c;
      c = this.h[i] >>> 13;
      this.h[i] &= 0x1fff;
    }
    this.h[0] += (c * 5);
    c = this.h[0] >>> 13;
    this.h[0] &= 0x1fff;
    this.h[1] += c;
    c = this.h[1] >>> 13;
    this.h[1] &= 0x1fff;
    this.h[2] += c;

    g[0] = this.h[0] + 5;
    c = g[0] >>> 13;
    g[0] &= 0x1fff;
    for (i = 1; i < 10; i++) {
      g[i] = this.h[i] + c;
      c = g[i] >>> 13;
      g[i] &= 0x1fff;
    }
    g[9] -= (1 << 13);

    mask = (c ^ 1) - 1;
    for (i = 0; i < 10; i++) g[i] &= mask;
    mask = ~mask;
    for (i = 0; i < 10; i++) this.h[i] = (this.h[i] & mask) | g[i];

    this.h[0] = ((this.h[0]) | (this.h[1] << 13)) & 0xffff;
    this.h[1] = ((this.h[1] >>> 3) | (this.h[2] << 10)) & 0xffff;
    this.h[2] = ((this.h[2] >>> 6) | (this.h[3] << 7)) & 0xffff;
    this.h[3] = ((this.h[3] >>> 9) | (this.h[4] << 4)) & 0xffff;
    this.h[4] = ((this.h[4] >>> 12) | (this.h[5] << 1) | (this.h[6] << 14)) & 0xffff;
    this.h[5] = ((this.h[6] >>> 2) | (this.h[7] << 11)) & 0xffff;
    this.h[6] = ((this.h[7] >>> 5) | (this.h[8] << 8)) & 0xffff;
    this.h[7] = ((this.h[8] >>> 8) | (this.h[9] << 5)) & 0xffff;

    f = this.h[0] + this.pad[0];
    this.h[0] = f & 0xffff;
    for (i = 1; i < 8; i++) {
      f = (((this.h[i] + this.pad[i]) | 0) + (f >>> 16)) | 0;
      this.h[i] = f & 0xffff;
    }

    mac[macpos + 0] = (this.h[0] >>> 0) & 0xff;
    mac[macpos + 1] = (this.h[0] >>> 8) & 0xff;
    mac[macpos + 2] = (this.h[1] >>> 0) & 0xff;
    mac[macpos + 3] = (this.h[1] >>> 8) & 0xff;
    mac[macpos + 4] = (this.h[2] >>> 0) & 0xff;
    mac[macpos + 5] = (this.h[2] >>> 8) & 0xff;
    mac[macpos + 6] = (this.h[3] >>> 0) & 0xff;
    mac[macpos + 7] = (this.h[3] >>> 8) & 0xff;
    mac[macpos + 8] = (this.h[4] >>> 0) & 0xff;
    mac[macpos + 9] = (this.h[4] >>> 8) & 0xff;
    mac[macpos + 10] = (this.h[5] >>> 0) & 0xff;
    mac[macpos + 11] = (this.h[5] >>> 8) & 0xff;
    mac[macpos + 12] = (this.h[6] >>> 0) & 0xff;
    mac[macpos + 13] = (this.h[6] >>> 8) & 0xff;
    mac[macpos + 14] = (this.h[7] >>> 0) & 0xff;
    mac[macpos + 15] = (this.h[7] >>> 8) & 0xff;
  };

  poly1305.prototype.update = function(m, mpos, bytes) {
    var i, want;

    if (this.leftover) {
      want = (16 - this.leftover);
      if (want > bytes) want = bytes;
      for (i = 0; i < want; i++) this.buffer[this.leftover + i] = m[mpos + i];
      bytes -= want;
      mpos += want;
      this.leftover += want;
      if (this.leftover < 16) return;
      this.blocks(this.buffer, 0, 16);
      this.leftover = 0;
    }

    if (bytes >= 16) {
      want = bytes - (bytes % 16);
      this.blocks(m, mpos, want);
      mpos += want;
      bytes -= want;
    }

    if (bytes) {
      for (i = 0; i < bytes; i++) this.buffer[this.leftover + i] = m[mpos + i];
      this.leftover += bytes;
    }
  };

  function crypto_onetimeauth(out, outpos, m, mpos, n, k) {
    var s = new poly1305(k);
    s.update(m, mpos, n);
    s.finish(out, outpos);
    return 0;
  }

  function crypto_onetimeauth_verify(h, hpos, m, mpos, n, k) {
    var x = new Array(16);
    crypto_onetimeauth(x, 0, m, mpos, n, k);
    return verify16(h, hpos, x, 0);
  }

  function verify16(x, xi, y, yi) {
    var d = 0;
    for (var i = 0; i < 16; i++) d |= x[xi + i] ^ y[yi + i];
    return (1 & ((d - 1) >>> 8)) - 1;
  }

  /* ---------- secretbox (XSalsa20-Poly1305) ---------- */

  var ZEROBYTES = 32;
  var BOXZEROBYTES = 16;

  function crypto_secretbox(c, m, d, n, k) {
    var i;
    if (d < ZEROBYTES) return -1;
    crypto_stream_xsalsa20_xor(c, 0, m, 0, d, n, k);
    crypto_onetimeauth(c, 16, c, 32, d - 32, c);
    for (i = 0; i < 16; i++) c[i] = 0;
    return 0;
  }

  function crypto_secretbox_open(m, c, d, n, k) {
    var i;
    var x = new Array(32);
    if (d < ZEROBYTES) return -1;
    crypto_stream_xsalsa20(x, 0, 32, n, k);
    if (crypto_onetimeauth_verify(c, 16, c, 32, d - 32, x) !== 0) return -1;
    crypto_stream_xsalsa20_xor(m, 0, c, 0, d, n, k);
    for (i = 0; i < 32; i++) m[i] = 0;
    return 0;
  }

  function secretbox(msg, nonce, key) {
    var i;
    var m = new Array(ZEROBYTES + msg.length);
    var c = new Array(m.length);
    for (i = 0; i < ZEROBYTES; i++) m[i] = 0;
    for (i = 0; i < msg.length; i++) m[i + ZEROBYTES] = msg[i];
    crypto_secretbox(c, m, m.length, nonce, key);
    return c.slice(BOXZEROBYTES);
  }

  function secretboxOpen(box, nonce, key) {
    var i;
    var c = new Array(BOXZEROBYTES + box.length);
    var m = new Array(c.length);
    for (i = 0; i < BOXZEROBYTES; i++) c[i] = 0;
    for (i = 0; i < box.length; i++) c[i + BOXZEROBYTES] = box[i];
    if (c.length < 32) return undefined;
    if (crypto_secretbox_open(m, c, c.length, nonce, key) !== 0) return undefined;
    return m.slice(ZEROBYTES);
  }

  /* crypto_box_beforenm equivalent: derive a 32-byte symmetric key from a
   * remote public key and our private (scalar) key, via X25519 then
   * HSalsa20 (NaCl's standard construction). */
  var sigmaConst = sigma;
  function before(publicKey, secretKey) {
    var p = new Array(32);
    crypto_scalarmult(p, secretKey, publicKey);
    var k = new Array(32);
    var zero16 = new Array(16);
    for (var i = 0; i < 16; i++) zero16[i] = 0;
    crypto_core_hsalsa20(k, zero16, p, sigmaConst);
    return k;
  }

  function scalarmultBase(secretKey) {
    var pk = new Array(32);
    crypto_scalarmult_base(pk, secretKey);
    return pk;
  }

  /* ---------- SHA-256 / HMAC-SHA256 ---------- */

  var K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function rotr(x, n) {
    return ((x >>> n) | (x << (32 - n))) >>> 0;
  }

  function sha256(message) {
    var H = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];

    var bitLenHigh = 0;
    var bitLenLow = message.length * 8;
    if (bitLenLow > 0xffffffff) {
      bitLenHigh = Math.floor(message.length / 0x20000000);
      bitLenLow = bitLenLow >>> 0;
    }

    var padded = message.slice();
    padded.push(0x80);
    while ((padded.length % 64) !== 56) padded.push(0);
    padded.push((bitLenHigh >>> 24) & 0xff, (bitLenHigh >>> 16) & 0xff, (bitLenHigh >>> 8) & 0xff, bitLenHigh & 0xff);
    padded.push((bitLenLow >>> 24) & 0xff, (bitLenLow >>> 16) & 0xff, (bitLenLow >>> 8) & 0xff, bitLenLow & 0xff);

    var w = new Array(64);
    var chunkStart;
    for (chunkStart = 0; chunkStart < padded.length; chunkStart += 64) {
      var i;
      for (i = 0; i < 16; i++) {
        var o = chunkStart + i * 4;
        w[i] = ((padded[o] << 24) | (padded[o + 1] << 16) | (padded[o + 2] << 8) | padded[o + 3]) >>> 0;
      }
      for (i = 16; i < 64; i++) {
        var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }

      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];

      for (i = 0; i < 64; i++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var temp1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) >>> 0;

        h = g; g = f; f = e;
        e = (d + temp1) >>> 0;
        d = c; c = b; b = a;
        a = (temp1 + temp2) >>> 0;
      }

      H[0] = (H[0] + a) >>> 0;
      H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0;
      H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0;
      H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0;
      H[7] = (H[7] + h) >>> 0;
    }

    var out = new Array(32);
    for (var j = 0; j < 8; j++) {
      out[j * 4] = (H[j] >>> 24) & 0xff;
      out[j * 4 + 1] = (H[j] >>> 16) & 0xff;
      out[j * 4 + 2] = (H[j] >>> 8) & 0xff;
      out[j * 4 + 3] = H[j] & 0xff;
    }
    return out;
  }

  function hmacSha256(key, message) {
    var blockSize = 64;
    var k = key.slice();
    if (k.length > blockSize) k = sha256(k);
    while (k.length < blockSize) k.push(0);

    var ipad = new Array(blockSize);
    var opad = new Array(blockSize);
    var i;
    for (i = 0; i < blockSize; i++) {
      ipad[i] = k[i] ^ 0x36;
      opad[i] = k[i] ^ 0x5c;
    }

    var inner = sha256(ipad.concat(message));
    return sha256(opad.concat(inner));
  }

  /* ---------- PRNG ---------- */
  /* No native RNG is exposed by the SuuntoPlus/Duktape runtime. This mixes
   * caller-supplied entropy (system time, BLE event timing jitter, etc.)
   * through SHA-256 in counter mode. This is NOT a substitute for an OS
   * CSPRNG -- it is the best available primitive without native crypto, and
   * callers must seed it with as much real-world jitter as they can gather
   * before generating any key material or nonces. */

  var prngPool = [0];
  var prngCounter = 0;

  function addEntropy(bytes) {
    var combined = prngPool.concat(bytes, [prngCounter & 0xff, (prngCounter >> 8) & 0xff]);
    prngPool = sha256(combined);
  }

  function randomBytes(n) {
    var out = [];
    while (out.length < n) {
      prngCounter = (prngCounter + 1) >>> 0;
      var block = sha256(prngPool.concat([
        prngCounter & 0xff, (prngCounter >>> 8) & 0xff,
        (prngCounter >>> 16) & 0xff, (prngCounter >>> 24) & 0xff
      ]));
      out = out.concat(block);
    }
    prngPool = sha256(prngPool.concat([0xff]));
    return out.slice(0, n);
  }

  /* ---------- Nuki encrypted user-IO command framing ---------- */
  /* Mirrors scripts/nuki_mac.py's crc16()/command()/encrypted_command()/
   * decrypt_command(). Duplicates a tiny CRC-CCITT helper here (rather than
   * depending on ext3.js's protocol module) so ext3.js and ext4.js stay
   * independent of each other -- only main.js depends on both. */

  function crc16(bytes) {
    var crc = 0xffff;
    for (var i = 0; i < bytes.length; i++) {
      crc ^= bytes[i] << 8;
      for (var bit = 0; bit < 8; bit++) {
        crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) : (crc << 1);
        crc &= 0xffff;
      }
    }
    return crc;
  }

  function leBytes(value, length) {
    var out = [];
    for (var i = 0; i < length; i++) {
      out.push(value & 0xff);
      value = Math.floor(value / 256);
    }
    return out;
  }

  function padName(name) {
    var bytes = [];
    for (var i = 0; i < name.length && bytes.length < 32; i++) {
      bytes.push(name.charCodeAt(i) & 0xff);
    }
    while (bytes.length < 32) bytes.push(0);
    return bytes;
  }

  function encryptedCommand(authId, sharedKey, commandId, payload) {
    payload = payload || [];
    var authIdLe = leBytes(authId, 4);
    var plain = authIdLe.concat(leBytes(commandId, 2)).concat(payload);
    var crc = crc16(plain);
    plain = plain.concat(leBytes(crc, 2));

    var nonce = randomBytes(24);
    var encrypted = secretbox(plain, nonce, sharedKey);
    var length = leBytes(encrypted.length, 2);

    return nonce.concat(authIdLe).concat(length).concat(encrypted);
  }

  function decryptCommand(sharedKey, frame) {
    if (!frame || frame.length < 30) return undefined;
    var nonce = frame.slice(0, 24);
    var length = frame[28] | (frame[29] << 8);
    var encrypted = frame.slice(30, 30 + length);
    var plain = secretboxOpen(encrypted, nonce, sharedKey);
    if (!plain || plain.length < 6) return undefined;

    var body = plain.slice(0, plain.length - 2);
    var expectedCrc = crc16(body);
    var actualCrc = plain[plain.length - 2] | (plain[plain.length - 1] << 8);
    if (expectedCrc !== actualCrc) return undefined;

    return {
      commandId: plain[4] | (plain[5] << 8),
      payload: plain.slice(6, plain.length - 2)
    };
  }

  return {
    scalarmultBase: scalarmultBase,
    crypto_scalarmult: crypto_scalarmult,
    crypto_scalarmult_base: crypto_scalarmult_base,
    before: before,
    secretbox: secretbox,
    secretboxOpen: secretboxOpen,
    sha256: sha256,
    hmacSha256: hmacSha256,
    addEntropy: addEntropy,
    randomBytes: randomBytes,
    padName: padName,
    encryptedCommand: encryptedCommand,
    decryptCommand: decryptCommand
  };
}
