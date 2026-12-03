import express from 'express';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { createTriageApiApp } from './server/appFactory.ts';

const PORT = 3000;

async function startServer() {
  const rootDir = process.cwd();
  const { app } = createTriageApiApp({
    dbPath: path.join(rootDir, 'arun_triage.db'),
    vaultDir: path.join(rootDir, 'vault'),
    demoDir: path.join(rootDir, 'demo_dataset'),
    demoIocsPath: path.join(rootDir, 'demo_iocs.json'),
    seedInitialCase: true,
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(rootDir, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Arun Cyber Triage (ACT) running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start Arun Cyber Triage server:', err);
  process.exit(1);
});
