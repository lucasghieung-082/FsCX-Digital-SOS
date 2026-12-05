import { useEffect, useRef } from 'react';

export function DigitalWaveBackground() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let width = window.innerWidth;
    let height = window.innerHeight;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    let mouse = { x: 0, y: 0 };
    let raf = 0;
    let running = true;

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = width * dpr;
      canvas.height = height * dpr;
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const onMove = (e: MouseEvent) => {
      mouse = { x: (e.clientX / width - 0.5) * 2, y: (e.clientY / height - 0.5) * 2 };
    };
    const onVisibility = () => { running = !document.hidden; };
    resize();
    window.addEventListener('resize', resize);
    window.addEventListener('mousemove', onMove);
    document.addEventListener('visibilitychange', onVisibility);

    const cols = Math.max(40, Math.floor(width / 24));
    const rows = Math.max(20, Math.floor(height / 30));
    const points: { x: number; y: number; z: number }[] = [];
    for (let r = 0; r < rows; r++) {
      for (let c = 0; c < cols; c++) {
        points.push({ x: c / (cols - 1), y: r / (rows - 1), z: 0 });
      }
    }

    const draw = (t: number) => {
      if (!running) { raf = requestAnimationFrame(draw); return; }
      ctx.clearRect(0, 0, width, height);
      ctx.fillStyle = '#020B16';
      ctx.fillRect(0, 0, width, height);

      const time = reduced ? 0 : t * 0.00035;
      const parallaxX = mouse.x * 12;
      const parallaxY = mouse.y * 8;

      for (let i = 0; i < points.length; i++) {
        const p = points[i];
        const wave = Math.sin(p.x * 6 + time * 2 + p.y * 4) * 0.08 + Math.sin(p.y * 8 - time * 1.5) * 0.05;
        p.z = wave;
      }

      // connections
      ctx.lineWidth = 0.6;
      for (let r = 0; r < rows; r++) {
        for (let c = 0; c < cols - 1; c++) {
          const a = points[r * cols + c];
          const b = points[r * cols + c + 1];
          const ax = a.x * width + parallaxX * (1 - a.y);
          const ay = a.y * height + a.z * height * 0.35 + parallaxY * (1 - a.y);
          const bx = b.x * width + parallaxX * (1 - b.y);
          const by = b.y * height + b.z * height * 0.35 + parallaxY * (1 - b.y);
          const depth = 1 - a.y;
          ctx.strokeStyle = `rgba(0, 229, 255, ${0.05 + depth * 0.12})`;
          ctx.beginPath();
          ctx.moveTo(ax, ay);
          ctx.lineTo(bx, by);
          ctx.stroke();
        }
      }

      // particles
      for (let i = 0; i < points.length; i++) {
        const p = points[i];
        const x = p.x * width + parallaxX * (1 - p.y);
        const y = p.y * height + p.z * height * 0.35 + parallaxY * (1 - p.y);
        const depth = 1 - p.y;
        const size = 0.8 + depth * 1.6;
        ctx.fillStyle = `rgba(0, 229, 255, ${0.25 + depth * 0.55})`;
        ctx.beginPath();
        ctx.arc(x, y, size, 0, Math.PI * 2);
        ctx.fill();
      }

      raf = requestAnimationFrame(draw);
    };
    raf = requestAnimationFrame(draw);

    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', resize);
      window.removeEventListener('mousemove', onMove);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, []);

  return       <canvas ref={canvasRef} className="fixed inset-0 z-0 pointer-events-none" aria-hidden="true" />;
}
