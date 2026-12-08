import { EventEmitter } from 'node:events';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDirectory = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SOURCE_SCRIPT = path.join(currentDirectory, '..', 'scripts', 'inotify-source.py');
const READY_TIMEOUT_MS = 10_000;

export class InotifySource extends EventEmitter {
  constructor(roots, options = {}) {
    super();
    this.roots = roots.map((root) => (typeof root === 'string' ? root : root.path));
    this.pythonCommand = options.python ?? process.env.PYTHON ?? 'python3';
    this.pythonArguments = options.pythonArguments ?? ['-S', '-B'];
    this.scriptPath = options.scriptPath ?? DEFAULT_SOURCE_SCRIPT;
    this.child = null;
    this.ready = false;
  }

  get pid() {
    return this.child?.pid ?? null;
  }

  start() {
    if (this.child) return Promise.resolve();

    return new Promise((resolve, reject) => {
      const argumentsList = [...this.pythonArguments, this.scriptPath];
      for (const root of this.roots) {
        argumentsList.push('--root', root);
      }

      const child = spawn(this.pythonCommand, argumentsList, {
        cwd: path.dirname(this.scriptPath),
        env: process.env,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      this.child = child;
      let buffer = '';
      let settled = false;

      const readyTimer = setTimeout(() => {
        if (settled) return;
        settled = true;
        reject(new Error(`inotify source did not become ready within ${READY_TIMEOUT_MS}ms`));
      }, READY_TIMEOUT_MS);
      readyTimer.unref?.();

      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (chunk) => {
        buffer += chunk;
        let newlineIndex = buffer.indexOf('\n');
        while (newlineIndex >= 0) {
          const line = buffer.slice(0, newlineIndex).trim();
          buffer = buffer.slice(newlineIndex + 1);
          newlineIndex = buffer.indexOf('\n');
          if (!line) continue;

          let message;
          try {
            message = JSON.parse(line);
          } catch (error) {
            this.emit('parse-error', { line, error: error.message });
            continue;
          }

          if (message.type === 'ready') {
            this.ready = true;
            if (!settled) {
              settled = true;
              clearTimeout(readyTimer);
              resolve();
            }
            this.emit('ready', message);
          } else if (message.type === 'overflow') {
            this.emit('overflow', message);
          } else {
            this.emit('event', message);
          }
        }
      });

      child.stderr.setEncoding('utf8');
      child.stderr.on('data', (chunk) => this.emit('stderr', chunk));

      child.once('error', (error) => {
        if (!settled) {
          settled = true;
          clearTimeout(readyTimer);
          reject(error);
        }
        this.emit('error', error);
      });

      child.once('exit', (code, signal) => {
        this.ready = false;
        clearTimeout(readyTimer);
        this.emit('exit', { code, signal });
      });
    });
  }

  pauseReader() {
    this.child?.stdout?.pause();
  }

  resumeReader() {
    this.child?.stdout?.resume();
  }

  async stop() {
    if (!this.child) return;
    const child = this.child;
    this.child = null;
    child.kill('SIGTERM');
    await new Promise((resolve) => child.once('exit', resolve));
  }
}
