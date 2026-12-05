import { useEffect, useRef } from 'react';

export function LiquidHolographicBackground() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const fine = window.matchMedia('(pointer: fine)').matches;
    let w = 0, h = 0, dpr = Math.min(window.devicePixelRatio || 1, 2);
    const resize = () => { w = window.innerWidth; h = window.innerHeight; canvas.width = w * dpr; canvas.height = h * dpr; canvas.style.width = w + 'px'; canvas.style.height = h + 'px'; ctx.setTransform(dpr, 0, 0, dpr, 0, 0); };
    resize();
    let mx = w / 2, my = h / 2, tx = mx, ty = my, t = 0, raf = 0;
    const onMove = (e: MouseEvent) => { tx = e.clientX; ty = e.clientY; };
    const onClick = (e: MouseEvent) => { tx = e.clientX; ty = e.clientY; };
    if (fine) { window.addEventListener('mousemove', onMove, { passive: true }); window.addEventListener('click', onClick); }
    const draw = () => {
      t += 0.002;
      mx += (tx - mx) * 0.06; my += (ty - my) * 0.06;
      ctx.clearRect(0, 0, w, h);
      // deep base
      const g = ctx.createLinearGradient(0, 0, w, h);
      g.addColorStop(0, '#08153a'); g.addColorStop(0.5, '#10235a'); g.addColorStop(1, '#1a1040');
      ctx.fillStyle = g; ctx.fillRect(0, 0, w, h);
      // flowing ribbons
      const ribbons = [
        { color: 'rgba(34,211,238,0.45)', speed: 0.6, amp: 90, y: 0.35, width: 260 },
        { color: 'rgba(167,139,250,0.4)', speed: 0.45, amp: 80, y: 0.55, width: 220 },
        { color: 'rgba(236,72,153,0.35)', speed: 0.7, amp: 70, y: 0.7, width: 200 },
        { color: 'rgba(59,130,246,0.4)', speed: 0.5, amp: 100, y: 0.2, width: 300 },
      ];
      ribbons.forEach((r, i) => {
        ctx.beginPath();
        const baseY = h * r.y;
        for (let x = 0; x <= w; x += 6) {
          const dx = x - mx, dy = baseY - my;
          const dist = Math.sqrt(dx * dx + dy * dy);
          const influence = Math.max(0, 1 - dist / 300) * 20;
          const y = baseY + Math.sin(x * 0.006 + t * r.speed + i) * r.amp + Math.cos(t * 0.8 + i) * 20 + (mx - w / 2) * 0.02 + influence;
          if (x === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        }
        ctx.lineWidth = r.width;
        ctx.strokeStyle = r.color;
        ctx.shadowBlur = 40; ctx.shadowColor = r.color;
        ctx.stroke();
        ctx.shadowBlur = 0;
      });
      // soft glow at cursor
      const rg = ctx.createRadialGradient(mx, my, 0, mx, my, 180);
      rg.addColorStop(0, 'rgba(34,211,238,0.18)'); rg.addColorStop(0.5, 'rgba(236,72,153,0.10)'); rg.addColorStop(1, 'transparent');
      ctx.fillStyle = rg; ctx.fillRect(mx - 180, my - 180, 360, 360);
      if (!reduced) raf = requestAnimationFrame(draw);
    };
    draw();
    window.addEventListener('resize', resize);
    return () => { window.removeEventListener('resize', resize); if (fine) { window.removeEventListener('mousemove', onMove); window.removeEventListener('click', onClick); } cancelAnimationFrame(raf); };
  }, []);
  return <canvas ref={canvasRef} className="fixed inset-0 z-0 pointer-events-none" />;
}
