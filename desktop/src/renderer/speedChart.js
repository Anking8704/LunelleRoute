/* ==========================================================================
   Aurora Fjord 2.0 Smooth Bezier Real-Time Speed Chart (HiDPI Canvas)
   Zero-reflow cached palette, ring buffers & gradient cache
   ========================================================================== */

(function initSpeedChartModule() {
  const MAX_POINTS = 48;

  function formatRateShort(bytesPerSec) {
    const v = Math.max(0, Number(bytesPerSec) || 0);
    if (v < 1024) return `${Math.round(v)} B/s`;
    if (v < 1024 * 1024) return `${(v / 1024).toFixed(v < 10240 ? 1 : 0)} KB/s`;
    if (v < 1024 * 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(1)} MB/s`;
    return `${(v / (1024 * 1024 * 1024)).toFixed(2)} GB/s`;
  }

  class AuroraSpeedChart {
    constructor(canvas) {
      this.canvas = canvas;
      this.ctx = canvas ? canvas.getContext('2d') : null;
      this.down = new Float64Array(MAX_POINTS);
      this.up = new Float64Array(MAX_POINTS);
      this.head = 0; // Index of oldest slot in circular ring buffer
      this.xs = new Float32Array(MAX_POINTS);
      this.ys = new Float32Array(MAX_POINTS);
      this.rafId = null;
      this.resizeObserver = null;
      this.cssWidth = 0;
      this.cssHeight = 0;
      this.palette = null;
      this.gradKey = '';
      this.downGrad = null;
      this.upGrad = null;

      this.refreshTheme();

      if (this.canvas && typeof ResizeObserver !== 'undefined') {
        this.resizeObserver = new ResizeObserver((entries) => {
          const entry = entries[0];
          if (entry?.contentRect) {
            this.cssWidth = Math.floor(entry.contentRect.width);
            this.cssHeight = Math.floor(entry.contentRect.height);
          }
          if (this.cssWidth > 0 && this.cssHeight > 0) this.scheduleDraw();
        });
        this.resizeObserver.observe(this.canvas);
      }
      document.addEventListener('visibilitychange', () => {
        if (!document.hidden && this.cssWidth > 0 && this.cssHeight > 0) this.scheduleDraw();
      });
      this.scheduleDraw();
    }

    refreshTheme() {
      const cs = getComputedStyle(document.documentElement);
      this.palette = {
        downColor: cs.getPropertyValue('--aurora-down').trim() || '#1d4ed8',
        downFill: cs.getPropertyValue('--aurora-down-fill').trim() || 'rgba(37,99,235,0.22)',
        upColor: cs.getPropertyValue('--aurora-up').trim() || '#7c3aed',
        upFill: cs.getPropertyValue('--aurora-up-fill').trim() || 'rgba(124,58,237,0.18)',
        gridColor: cs.getPropertyValue('--chart-grid').trim() || 'rgba(100,116,139,0.16)',
        labelColor: cs.getPropertyValue('--chart-label').trim() || 'rgba(71,91,116,0.78)',
      };
      this.gradKey = '';
    }

    push(downBps, upBps) {
      this.down[this.head] = Math.max(0, Number(downBps) || 0);
      this.up[this.head] = Math.max(0, Number(upBps) || 0);
      this.head = (this.head + 1) % MAX_POINTS;
      if (!document.hidden && this.cssWidth > 0 && this.cssHeight > 0) {
        this.scheduleDraw();
      }
    }

    reset() {
      this.down.fill(0);
      this.up.fill(0);
      this.head = 0;
      this.scheduleDraw();
    }

    scheduleDraw() {
      if (this.rafId !== null) return;
      this.rafId = window.requestAnimationFrame(() => {
        this.rafId = null;
        this.draw();
      });
    }

    draw() {
      if (!this.canvas || !this.ctx || document.hidden) return;
      if (this.cssWidth <= 0 || this.cssHeight <= 0) {
        const rect = this.canvas.getBoundingClientRect();
        this.cssWidth = Math.floor(rect.width);
        this.cssHeight = Math.floor(rect.height);
        if (this.cssWidth <= 0 || this.cssHeight <= 0) return;
      }
      const width = Math.max(120, this.cssWidth);
      const height = Math.max(80, this.cssHeight);
      const dpr = Math.min(window.devicePixelRatio || 1, 2.5);

      const pixelW = Math.round(width * dpr);
      const pixelH = Math.round(height * dpr);
      if (this.canvas.width !== pixelW || this.canvas.height !== pixelH) {
        this.canvas.width = pixelW;
        this.canvas.height = pixelH;
      }

      const ctx = this.ctx;
      const p = this.palette;
      const padTop = 16;
      const padBottom = 10;
      const padLeft = 8;
      const padRight = 8;
      const plotW = Math.max(10, width - padLeft - padRight);
      const plotH = Math.max(10, height - padTop - padBottom);
      const baseline = padTop + plotH;

      const gradKey = `${baseline}|${p.downFill}|${p.upFill}`;
      if (this.gradKey !== gradKey) {
        this.gradKey = gradKey;
        this.downGrad = ctx.createLinearGradient(0, padTop, 0, baseline);
        this.downGrad.addColorStop(0, p.downFill);
        this.downGrad.addColorStop(1, 'rgba(0, 0, 0, 0)');
        this.upGrad = ctx.createLinearGradient(0, padTop, 0, baseline);
        this.upGrad.addColorStop(0, p.upFill);
        this.upGrad.addColorStop(1, 'rgba(0, 0, 0, 0)');
      }

      ctx.save();
      ctx.scale(dpr, dpr);
      ctx.clearRect(0, 0, width, height);

      let peak = 1024;
      for (let i = 0; i < MAX_POINTS; i += 1) {
        if (this.down[i] > peak) peak = this.down[i];
        if (this.up[i] > peak) peak = this.up[i];
      }
      const ceiling = peak * 1.18;

      // Dashed horizontal gridlines
      ctx.save();
      ctx.strokeStyle = p.gridColor;
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 4]);
      ctx.beginPath();
      for (let step = 0; step <= 3; step += 1) {
        const y = padTop + (plotH * step) / 3;
        ctx.moveTo(padLeft, y);
        ctx.lineTo(width - padRight, y);
      }
      ctx.stroke();
      ctx.restore();

      // Peak scale label
      ctx.font = '600 10.5px "Segoe UI Variable Text", system-ui, sans-serif';
      ctx.fillStyle = p.labelColor;
      ctx.textAlign = 'right';
      ctx.fillText(`峰值 ${formatRateShort(peak)}`, width - padRight - 2, 11);

      const xStep = plotW / (MAX_POINTS - 1);
      const xs = this.xs;
      const ys = this.ys;
      for (let i = 0; i < MAX_POINTS; i += 1) xs[i] = padLeft + xStep * i;

      const drawSeries = (series, strokeColor, fillGrad) => {
        const head = this.head;
        for (let i = 0; i < MAX_POINTS; i += 1) {
          const val = series[(head + i) % MAX_POINTS];
          const ratio = val >= ceiling ? 1 : val <= 0 ? 0 : val / ceiling;
          ys[i] = baseline - ratio * plotH;
        }

        const traceCurve = () => {
          ctx.beginPath();
          ctx.moveTo(xs[0], ys[0]);
          for (let i = 0; i < MAX_POINTS - 1; i += 1) {
            const midX = (xs[i] + xs[i + 1]) * 0.5;
            ctx.bezierCurveTo(midX, ys[i], midX, ys[i + 1], xs[i + 1], ys[i + 1]);
          }
        };

        traceCurve();
        ctx.lineTo(xs[MAX_POINTS - 1], baseline);
        ctx.lineTo(xs[0], baseline);
        ctx.closePath();
        ctx.fillStyle = fillGrad;
        ctx.fill();

        traceCurve();
        ctx.strokeStyle = strokeColor;
        ctx.lineWidth = 2.1;
        ctx.lineJoin = 'round';
        ctx.lineCap = 'round';
        ctx.stroke();
      };

      drawSeries(this.up, p.upColor, this.upGrad);
      drawSeries(this.down, p.downColor, this.downGrad);

      ctx.restore();
    }
  }

  window.AuroraSpeedChart = AuroraSpeedChart;
})();
