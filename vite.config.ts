import fs from 'fs';
import path from 'path';
import {defineConfig} from 'vite';

const STATIC_FILES = [
  'styles.css',
  'triage-engine.js',
  'samples-data.js',
  'script.js',
  'README.md',
];

export default defineConfig(() => {
  return {
    plugins: [
      {
        name: 'copy-static-site-assets',
        apply: 'build',
        closeBundle(error?: Error): void {
          if (error) {
            return;
          }
          const distDir = path.resolve(__dirname, 'dist');
          if (!fs.existsSync(distDir)) {
            return;
          }
          for (const file of STATIC_FILES) {
            const srcFile = path.resolve(__dirname, file);
            const destFile = path.resolve(distDir, file);
            if (fs.existsSync(srcFile)) {
              fs.copyFileSync(srcFile, destFile);
            }
          }
          const srcSamples = path.resolve(__dirname, 'samples');
          const distSamples = path.resolve(distDir, 'samples');
          if (fs.existsSync(srcSamples)) {
            fs.cpSync(srcSamples, distSamples, {recursive: true, force: true});
          }
        },
      },
    ],
    server: {
      hmr: process.env.DISABLE_HMR !== 'true',
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
  };
});
