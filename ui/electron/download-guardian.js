const fs = require('fs');
const path = require('path');

const PARTIAL_SUFFIXES = ['.crdownload', '.download', '.part', '.partial', '.tmp', '.opdownload'];

function isWithin(root, target) {
  const relative = path.relative(root, target);
  return relative !== '' && relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

class DownloadGuardian {
  constructor({ root, scan, recommend, onEvent, debounceMs = 1200, stableChecks = 3, stableIntervalMs = 1000, stabilityTimeoutMs = 120000 }) {
    this.root = path.resolve(root);
    this.scan = scan;
    this.recommend = recommend;
    this.onEvent = onEvent || (() => {});
    this.debounceMs = debounceMs;
    this.stableChecks = stableChecks;
    this.stableIntervalMs = stableIntervalMs;
    this.stabilityTimeoutMs = stabilityTimeoutMs;
    this.watcher = null;
    this.timers = new Map();
    this.lastScanned = new Map();
    this.deferred = new Map();
    this.active = false;
    this.queue = Promise.resolve();
  }

  start() {
    if (this.active) return this.root;
    if (process.platform !== 'win32') throw new Error('Automatic Downloads monitoring is currently supported on Windows only.');
    const realRoot = fs.realpathSync(this.root);
    if (!fs.statSync(realRoot).isDirectory()) throw new Error('The Downloads path is not a directory.');
    this.root = realRoot;
    this.watcher = fs.watch(this.root, { recursive: true, persistent: true }, (_eventType, fileName) => {
      if (!fileName) return;
      const relative = Buffer.isBuffer(fileName) ? fileName.toString() : String(fileName);
      const target = path.resolve(this.root, relative);
      if (isWithin(this.root, target)) this.schedule(target);
    });
    this.watcher.on('error', (error) => {
      this.stop();
      this.onEvent({ type: 'error', message: error.message });
    });
    this.active = true;
    return this.root;
  }

  stop() {
    this.active = false;
    if (this.watcher) this.watcher.close();
    this.watcher = null;
    for (const timer of this.timers.values()) clearTimeout(timer);
    this.timers.clear();
  }

  retryDeferred() {
    if (!this.active) return;
    for (const target of this.deferred.keys()) this.schedule(target);
  }

  schedule(target) {
    if (!this.active || PARTIAL_SUFFIXES.some((suffix) => target.toLowerCase().endsWith(suffix))) return;
    const prior = this.timers.get(target);
    if (prior) clearTimeout(prior);
    this.timers.set(target, setTimeout(() => {
      this.timers.delete(target);
      this.queue = this.queue.then(() => this.scanCompletedFile(target)).catch((error) => {
        this.onEvent({ type: 'error', path: target, message: error.message || String(error) });
      });
    }, this.debounceMs));
  }

  async waitUntilStable(target) {
    let previous = '';
    let stable = 0;
    const deadline = Date.now() + this.stabilityTimeoutMs;
    while (this.active && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, this.stableIntervalMs));
      if (!this.active) return null;
      let stats;
      let realTarget;
      try {
        const linkStats = fs.lstatSync(target);
        if (!linkStats.isFile() || linkStats.isSymbolicLink()) return null;
        realTarget = fs.realpathSync(target);
        if (!isWithin(this.root, realTarget)) return null;
        stats = fs.statSync(realTarget);
      } catch {
        return null;
      }
      const fingerprint = `${stats.size}:${stats.mtimeMs}`;
      if (fingerprint === previous) stable += 1;
      else stable = 0;
      if (stable >= this.stableChecks) return { fingerprint, size: stats.size, realPath: realTarget };
      previous = fingerprint;
    }
    return null;
  }

  async scanCompletedFile(target) {
    if (!this.active) return;
    const stableFile = await this.waitUntilStable(target);
    if (!stableFile) {
      this.deferred.delete(target);
      return;
    }
    if (!this.active || this.lastScanned.get(target) === stableFile.fingerprint) return;
    this.onEvent({ type: 'scan-started', path: target, size: stableFile.size });
    let result;
    try {
      result = await this.scan(stableFile.realPath);
    } catch (error) {
      this.deferred.set(target, stableFile.fingerprint);
      this.onEvent({ type: 'scan-unavailable', path: target, message: error.message || String(error) });
      return;
    }
    if (!this.active) return;
    if (result?.pending === true) {
      this.lastScanned.set(target, stableFile.fingerprint);
      this.deferred.delete(target);
      this.onEvent({ type: 'scan-requested', path: target, engine: result.engine || 'Windows Defender' });
      return;
    }
    const detections = Array.isArray(result?.findings) ? result.findings.filter((finding) => finding?.infected === true) : [];
    if ((!result || result.executed !== true) && detections.length === 0) {
      this.deferred.set(target, stableFile.fingerprint);
      this.onEvent({ type: 'scan-unavailable', path: target, message: result?.error || 'No configured scanner completed this file.' });
      return;
    }
    this.lastScanned.set(target, stableFile.fingerprint);
    this.deferred.delete(target);
    if (!detections.length) {
      this.onEvent({ type: 'clean', path: target });
      return;
    }
    for (const finding of detections) {
      if (!this.active) return;
      try {
        const file = stableFile.realPath;
        if (path.relative(file, path.resolve(finding.target || target)) || !isWithin(this.root, file)) throw Error('Unexpected detection path.');
        const stat = fs.statSync(file);
        if (stat.size + ':' + stat.mtimeMs !== stableFile.fingerprint) throw Error('File changed during scan.');
        await this.recommend(file, finding.signature || 'Scanner detection');
        this.onEvent({type:'review', path:file, signature:finding.signature});
      } catch (error) {
        this.onEvent({type:'error',path:target,message:error.message});
      }
    }
    try {
      const current = fs.statSync(target);
      const currentFingerprint = `${current.size}:${current.mtimeMs}`;
      if (currentFingerprint !== stableFile.fingerprint) this.schedule(target);
    } catch {
      // A detected file may have moved to quarantine after a clean scan result.
    }
  }
}

module.exports = { DownloadGuardian, isWithin };
