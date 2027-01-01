'use strict';
// Charts without a library, so the interface works on a network without Internet.
const Charts = (() => {
  const tip = document.getElementById('tip');
  const css = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  const all = new Set();

  function showTip(x, y, title, rows) {
    tip.replaceChildren();
    const head = document.createElement('div');
    head.className = 'soft';
    head.textContent = title;
    tip.append(head);
    for (const row of rows) {
      const line = document.createElement('div');
      line.className = 'row';
      if (row.color) {
        const key = document.createElement('i');
        key.style.setProperty('--c', row.color);
        line.append(key);
      }
      const value = document.createElement('b');
      value.textContent = row.value;
      const name = document.createElement('span');
      name.className = 'soft';
      name.textContent = row.name;
      line.append(value, name);
      tip.append(line);
    }
    tip.hidden = false;
    const box = tip.getBoundingClientRect();
    tip.style.left = Math.max(8, Math.min(x + 14, innerWidth - box.width - 8)) + 'px';
    tip.style.top = Math.max(8, y - box.height - 12) + 'px';
  }
  const hideTip = () => { tip.hidden = true; };

  function niceTop(max, base) {
    if (!(max > 0)) return 1;
    let unit = 1;
    while (max / unit >= base) unit *= base;
    const v = max / unit;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    const step = [1, 2, 3, 4, 5, 6, 8, 10].find(s => s * p >= v) || 10;
    return step * p * unit;
  }
  function timeTicks(from, to, count) {
    const steps = [5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 21600, 43200, 86400, 172800, 432000].map(s => s * 1000);
    const step = steps.find(s => (to - from) / s <= count) || steps[steps.length - 1];
    const shift = new Date(from).getTimezoneOffset() * 60000;
    const out = [];
    for (let t = Math.ceil((from - shift) / step) * step + shift; t <= to; t += step) out.push(t);
    return { ticks: out, step };
  }
  const two = n => String(n).padStart(2, '0');
  function clock(t, step) {
    const d = new Date(t);
    if (step >= 86400000) return two(d.getDate()) + '/' + two(d.getMonth() + 1);
    return two(d.getHours()) + ':' + two(d.getMinutes()) + (step < 60000 ? ':' + two(d.getSeconds()) : '');
  }
  const full = t => { const d = new Date(t); return two(d.getDate()) + '/' + two(d.getMonth() + 1) + ' ' + clock(t, 1000); };

  // options: height, format(v), base (1000 for rates), mode: 'line' | 'mirror' | 'stack', label
  class TimeChart {
    constructor(host, options) {
      this.o = Object.assign({ height: 220, base: 1000, mode: 'line', format: String }, options);
      this.host = host;
      host.classList.add('chart');
      host.style.height = this.o.height + 'px';
      host.tabIndex = 0;
      host.setAttribute('role', 'img');
      host.setAttribute('aria-label', this.o.label || '');
      this.canvas = document.createElement('canvas');
      this.empty = document.createElement('div');
      this.empty.className = 'void';
      host.replaceChildren(this.canvas, this.empty);
      this.x = [];
      this.series = [];
      this.at = -1;
      host.addEventListener('pointermove', e => {
        const box = host.getBoundingClientRect();
        this.pointer = [e.clientX, e.clientY];
        this.at = this.nearest(e.clientX - box.left);
        this.draw();
      });
      host.addEventListener('pointerleave', () => this.leave());
      host.addEventListener('blur', () => this.leave());
      host.addEventListener('keydown', e => {
        const move = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
        if (!move || !this.x.length) return;
        e.preventDefault();
        this.at = Math.max(0, Math.min(this.x.length - 1, (this.at < 0 ? this.x.length : this.at) + move));
        const box = host.getBoundingClientRect();
        this.pointer = [box.left + this.px(this.x[this.at]), box.top + 40];
        this.draw();
      });
      this.observer = new ResizeObserver(() => this.draw());
      this.observer.observe(host);
      all.add(this);
    }
    destroy() { this.observer.disconnect(); all.delete(this); hideTip(); }
    leave() { this.at = -1; this.pointer = null; hideTip(); this.draw(); }
    // x: times in ms; series: [{name, color: '--s1', values}]; null values are gaps
    set(x, series, range, emptyText) {
      const time = this.at >= 0 ? this.x[this.at] : null;
      this.x = x;
      this.series = series;
      this.range = range;
      this.empty.textContent = x.length ? '' : emptyText || '';
      if (time !== null) this.at = x.length ? this.nearest(this.px(time)) : -1;
      this.draw();
    }
    limits() {
      if (this.range) return this.range;
      const x = this.x;
      return x.length > 1 ? [x[0], x[x.length - 1]] : [(x[0] || 0) - 1000, (x[0] || 0) + 1000];
    }
    px(t) {
      const [from, to] = this.limits();
      return this.left + (t - from) / (to - from || 1) * (this.width - this.left - this.right);
    }
    nearest(px) {
      let best = -1, gap = Infinity;
      this.x.forEach((t, i) => { const d = Math.abs(this.px(t) - px); if (d < gap) { gap = d; best = i; } });
      return best;
    }
    draw() {
      const w = this.host.clientWidth, h = this.o.height;
      if (!w) return;
      const ratio = devicePixelRatio || 1;
      this.canvas.width = w * ratio;
      this.canvas.height = h * ratio;
      const g = this.canvas.getContext('2d');
      g.scale(ratio, ratio);
      this.width = w;
      this.left = 66;
      this.right = 12;
      const top = 10, bottom = h - 24;
      if (!this.x.length) return;
      const ink2 = css('--ink2'), line = css('--line'), surface = css('--surface');
      g.font = '12px ' + css('--font');
      const mirror = this.o.mode === 'mirror', stack = this.o.mode === 'stack';
      const sums = stack ? this.x.map((_, i) => this.series.reduce((n, s) => n + (s.values[i] || 0), 0)) : [];
      const max = niceTop(Math.max(...(stack ? sums : this.series.flatMap(s => s.values.map(v => v || 0))), this.o.floor || 0), this.o.base);
      const zero = mirror ? (top + bottom) / 2 : bottom;
      const scale = (mirror ? (bottom - top) / 2 : bottom - top) / max;
      g.lineWidth = 1;
      g.textAlign = 'right';
      g.textBaseline = 'middle';
      for (const part of mirror ? [-1, -.5, 0, .5, 1] : [0, .25, .5, .75, 1]) {
        const y = Math.round(zero - part * max * scale) + .5;
        g.strokeStyle = part === 0 ? ink2 : line;
        g.beginPath(); g.moveTo(this.left, y); g.lineTo(w - this.right, y); g.stroke();
        g.fillStyle = ink2;
        g.fillText(this.o.format(Math.abs(part * max)), this.left - 8, y);
      }
      const [from, to] = this.limits();
      const { ticks, step } = timeTicks(from, to, Math.max(2, Math.floor((w - 80) / 90)));
      g.textAlign = 'center';
      for (const t of ticks) {
        const x = this.px(t);
        if (x > this.left + 18 && x < w - 24) g.fillText(clock(t, step), x, h - 9);
      }
      g.save();
      g.beginPath(); g.rect(this.left, 0, w - this.left - this.right + 6, h); g.clip();
      if (stack) {
        const slot = (w - this.left - this.right) / Math.max(1, (to - from) / 1000 + 1);
        const thick = Math.max(1, Math.min(24, slot - 2));
        this.x.forEach((t, i) => {
          let y = bottom;
          for (const s of this.series) {
            const size = (s.values[i] || 0) * scale;
            if (size <= 0) continue;
            g.fillStyle = css(s.color);
            g.globalAlpha = this.at >= 0 && this.at !== i ? .55 : 1;
            g.fillRect(this.px(t) - thick / 2, y - size, thick, Math.max(1, size - (size > 4 ? 2 : 0)));
            y -= size;
          }
        });
        g.globalAlpha = 1;
      } else {
        this.series.forEach((s, k) => {
          const sign = mirror && k === 1 ? -1 : 1;
          const color = css(s.color);
          const runs = [];
          let run = null;
          s.values.forEach((v, i) => {
            const gap = i && this.o.gap && this.x[i] - this.x[i - 1] > this.o.gap;
            if (v === null || v === undefined) { run = null; return; }
            if (!run || gap) runs.push(run = []);
            run.push([this.px(this.x[i]), zero - sign * v * scale]);
          });
          for (const points of runs) {
            g.beginPath();
            points.forEach(([x, y], i) => i ? g.lineTo(x, y) : g.moveTo(x, y));
            if (mirror || this.series.length === 1) {
              const shape = new Path2D();
              points.forEach(([x, y], i) => i ? shape.lineTo(x, y) : shape.moveTo(x, y));
              shape.lineTo(points[points.length - 1][0], zero);
              shape.lineTo(points[0][0], zero);
              g.globalAlpha = mirror ? .18 : .1;
              g.fillStyle = color;
              g.fill(shape);
              g.globalAlpha = 1;
            }
            g.strokeStyle = color;
            g.lineWidth = 2;
            g.lineJoin = g.lineCap = 'round';
            g.stroke();
            if (points.length === 1) { g.fillStyle = color; g.beginPath(); g.arc(points[0][0], points[0][1], 3, 0, 7); g.fill(); }
          }
        });
      }
      g.restore();
      if (this.at >= 0 && this.at < this.x.length) {
        const t = this.x[this.at], x = this.px(t);
        if (!stack) {
          g.strokeStyle = ink2; g.lineWidth = 1;
          g.beginPath(); g.moveTo(x, top); g.lineTo(x, bottom); g.stroke();
          this.series.forEach((s, k) => {
            const v = s.values[this.at];
            if (v === null || v === undefined) return;
            g.beginPath(); g.arc(x, zero - (mirror && k === 1 ? -1 : 1) * v * scale, 4, 0, 7);
            g.fillStyle = css(s.color); g.fill();
            g.strokeStyle = surface; g.lineWidth = 2; g.stroke();
          });
        }
        if (this.pointer) {
          const rows = this.series.filter(s => !stack || s.values[this.at]).map(s => ({
            name: s.name, color: css(s.color),
            value: s.values[this.at] === null || s.values[this.at] === undefined ? (this.o.missing || '–') : this.o.format(s.values[this.at]),
          }));
          showTip(this.pointer[0], this.pointer[1], full(t), rows);
        }
      }
    }
  }

  function spark(values) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 120 28');
    svg.setAttribute('class', 'spark');
    svg.setAttribute('aria-hidden', 'true');
    const max = Math.max(1, ...values.filter(v => v !== null));
    let d = '', pen = false;
    values.forEach((v, i) => {
      const x = values.length > 1 ? 1 + i / (values.length - 1) * 118 : 60;
      if (v === null) {
        pen = false;
        const mark = document.createElementNS(ns, 'rect');
        mark.setAttribute('x', x - 1); mark.setAttribute('y', 2); mark.setAttribute('width', 2); mark.setAttribute('height', 24);
        mark.style.fill = 'var(--bad)'; mark.style.opacity = .7;
        svg.append(mark);
        return;
      }
      d += (pen ? 'L' : 'M') + x.toFixed(1) + ' ' + (25 - v / max * 21).toFixed(1);
      pen = true;
    });
    const path = document.createElementNS(ns, 'path');
    path.setAttribute('d', d || 'M0 0');
    path.style.fill = 'none'; path.style.stroke = 'var(--s1)'; path.style.strokeWidth = 1.75;
    svg.append(path);
    return svg;
  }
  return { TimeChart, spark, showTip, hideTip, full, redraw: () => all.forEach(c => c.draw()) };
})();
