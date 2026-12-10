/* ==========================================================================
   Aurora Fjord 2.0 Smooth Bezier Real-Time Speed Chart (HiDPI Canvas)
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
      this.down = new Array(MAX_POINTS).fill(0);
      this.up = new Array(MAX_POINTS).fill(0);
      this.rafId = null;
      this.resizeObserver = null;

      if (this.canvas && typeof ResizeObserver !== 'undefined') {
        this.resizeObserver = new ResizeObserver(() => this.scheduleDraw());
        this.resizeObserver.observe(this.canvas);
      }
      document.addEventListener('visibilitychange', () => {
        if (!document.hidden) this.scheduleDraw();
      });
      this.scheduleDraw();
    }

    push(downBps, upBps) {
      this.down.push(Math.max(0, Number(downBps) || 0));
      this.up.push(Math.max(0, Number(upBps) || 0));
      if (this.down.length > MAX_POINTS) this.down.shift();
      if (this.up.length > MAX_POINTS) this.up.shift();
      if (!document.hidden) {
        this.scheduleDraw();
      }
    }

    reset() {
      this.down.fill(0);
      this.up.fill(0);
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
      if (!this.canvas || !this.ctx) return;
      const rect = this.canvas.getBoundingClientRect();
      const width = Math.max(120, Math.floor(rect.width));
      const height = Math.max(80, Math.floor(rect.height));
      const dpr = Math.min(window.devicePixelRatio || 1, 2.5);

      if (this.canvas.width !== Math.round(width * dpr) || this.canvas.height !== Math.round(height * dpr)) {
        this.canvas.width = Math.round(width * dpr);
        this.canvas.height = Math.round(height * dpr);
      }

      const ctx = this.ctx;
      ctx.save();
      ctx.scale(dpr, dpr);
      ctx.clearRect(0, 0, width, height);

      const cs = getComputedStyle(document.documentElement);
      const downColor = cs.getPropertyValue('--aurora-down').trim() || '#1d4ed8';
      const downFill = cs.getPropertyValue('--aurora-down-fill').trim() || 'rgba(37,99,235,0.22)';
      const upColor = cs.getPropertyValue('--aurora-up').trim() || '#7c3aed';
      const upFill = cs.getPropertyValue('--aurora-up-fill').trim() || 'rgba(124,58,237,0.18)';
      const gridColor = cs.getPropertyValue('--chart-grid').trim() || 'rgba(100,116,139,0.16)';
      const labelColor = cs.getPropertyValue('--chart-label').trim() || 'rgba(71,91,116,0.78)';

      const padTop = 16;
      const padBottom = 10;
      const padLeft = 8;
      const padRight = 8;
      const plotW = Math.max(10, width - padLeft - padRight);
      const plotH = Math.max(10, height - padTop - padBottom);
      const baseline = padTop + plotH;

      let peak = 1024;
      for (let i = 0; i < MAX_POINTS; i += 1) {
        if (this.down[i] > peak) peak = this.down[i];
        if (this.up[i] > peak) peak = this.up[i];
      }
      // Smooth ceiling headroom
      const ceiling = peak * 1.18;

      // Dashed horizontal gridlines
      ctx.save();
      ctx.strokeStyle = gridColor;
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 4]);
      for (let step = 0; step <= 3; step += 1) {
        const y = padTop + (plotH * step) / 3;
        ctx.beginPath();
        ctx.moveTo(padLeft, y);
        ctx.lineTo(width - padRight, y);
        ctx.stroke();
      }
      ctx.restore();

      // Peak scale label
      ctx.save();
      ctx.font = '600 10.5px "Segoe UI Variable Text", system-ui, sans-serif';
      ctx.fillStyle = labelColor;
      ctx.textAlign = 'right';
      ctx.fillText(`峰值 ${formatRateShort(peak)}`, width - padRight - 2, 11);
      ctx.restore();

      // Helper to trace smooth cubic Bezier path
      const drawSeries = (series, strokeColor, fillColor) => {
        const pts = series.map((val, idx) => {
          const x = padLeft + (plotW * idx) / (MAX_POINTS - 1);
          const ratio = Math.min(1, Math.max(0, val / ceiling));
          const y = baseline - ratio * plotH;
          return { x, y };
        });

        const buildCurve = () => {
          ctx.beginPath();
          ctx.moveTo(pts[0].x, pts[0].y);
          for (let i = 0; i < pts.length - 1; i += 1) {
            const p0 = pts[i];
            const p1 = pts[i + 1];
            const midX = (p0.x + p1.x) / 2;
            ctx.bezierCurveTo(midX, p0.y, midX, p1.y, p1.x, p1.y);
          }
        };

        // Gradient fill
        buildCurve();
        ctx.lineTo(pts[pts.length - 1].x, baseline);
        ctx.lineTo(pts[0].x, baseline);
        ctx.closePath();
        const grad = ctx.createLinearGradient(0, padTop, 0, baseline);
        grad.addColorStop(0, fillColor);
        grad.addColorStop(1, 'rgba(0, 0, 0, 0)');
        ctx.fillStyle = grad;
        ctx.fill();

        // Smooth stroke
        buildCurve();
        ctx.strokeStyle = strokeColor;
        ctx.lineWidth = 2.1;
        ctx.lineJoin = 'round';
        ctx.lineCap = 'round';
        ctx.stroke();
      };

      drawSeries(this.up, upColor, upFill);
      drawSeries(this.down, downColor, downFill);

      ctx.restore();
    }
  }

  window.AuroraSpeedChart = AuroraSpeedChart;
})();
