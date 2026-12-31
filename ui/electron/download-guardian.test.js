const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const test = require('node:test');
const { DownloadGuardian } = require('./download-guardian');

function waitFor(events, predicate, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const existing = events.find(predicate);
    if (existing) return resolve(existing);
    let poll;
    const timeout = setTimeout(() => {
      if (poll) clearInterval(poll);
      reject(new Error('Timed out waiting for download guardian event.'));
    }, timeoutMs);
    poll = setInterval(() => {
      const event = events.find(predicate);
      if (event) {
        clearInterval(poll);
        clearTimeout(timeout);
        resolve(event);
      }
    }, 20);
  });
}

function createGuardian(root, options = {}) {
  const events = [];
  const scans = [];
  const quarantines = [];
  const guardian = new DownloadGuardian({
    root,
    debounceMs: 30,
    stableChecks: 1,
    stableIntervalMs: 20,
    stabilityTimeoutMs: 1000,
    scan: async (file) => {
      scans.push(file);
      return options.scan ? options.scan(file) : { executed: true, findings: [] };
    },
    recommend: async (file, reason) => {
      return;
    },
    quarantine: async (file, reason) => {
      quarantines.push({ file, reason });
      return options.quarantine ? options.quarantine(file, reason) : { message: 'moved' };
    },
    onEvent: (event) => events.push(event)
  });
  return { guardian, events, scans, quarantines };
}

const windowsOnly = { skip: process.platform !== 'win32' ? 'Node recursive filesystem watch behavior is Windows-specific.' : false };

test('scans a completed renamed download and queues a confirmed detection without moving it', windowsOnly, async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'paranoid-download-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const target = path.join(root, 'sample.exe');
  const partial = `${target}.crdownload`;
  const state = createGuardian(root, {
    scan: async () => ({ executed: true, findings: [{ target, signature: 'Test.Malware', infected: true }] })
  });
  t.after(() => state.guardian.stop());
  state.guardian.start();
  fs.writeFileSync(partial, 'controlled test payload');
  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.equal(state.scans.length, 0, 'partial browser download should not be scanned');
  fs.renameSync(partial, target);
  const event = await waitFor(state.events, (item) => item.type === 'review');
  assert.equal(event.signature, 'Test.Malware');
  assert.equal(state.scans.length, 1);
  assert.equal(state.quarantines.length, 0);
  state.guardian.stop();
});

test('does not quarantine when scanning is unavailable', windowsOnly, async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'paranoid-download-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const state = createGuardian(root, { scan: async () => ({ executed: false, findings: [], error: 'ClamAV unavailable' }) });
  t.after(() => state.guardian.stop());
  state.guardian.start();
  fs.writeFileSync(path.join(root, 'unknown.bin'), 'controlled test payload');
  const event = await waitFor(state.events, (item) => item.type === 'scan-unavailable');
  assert.match(event.message, /ClamAV unavailable/);
  assert.equal(state.quarantines.length, 0);
  state.guardian.stop();
});

test('retries deferred completed downloads after a scanner becomes available', windowsOnly, async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'paranoid-download-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  let scannerReady = false;
  const state = createGuardian(root, {
    scan: async () => scannerReady
      ? { executed: true, findings: [] }
      : { executed: false, findings: [], error: 'No scanner is ready' }
  });
  t.after(() => state.guardian.stop());
  state.guardian.start();
  fs.writeFileSync(path.join(root, 'deferred.bin'), 'controlled test payload');
  await waitFor(state.events, (item) => item.type === 'scan-unavailable');
  assert.equal(state.scans.length, 1);
  assert.equal(state.quarantines.length, 0);

  scannerReady = true;
  state.guardian.retryDeferred();
  await waitFor(state.events, (item) => item.type === 'clean');
  assert.equal(state.scans.length, 2, 'deferred file should be scanned again when a scanner is ready');
  assert.equal(state.quarantines.length, 0);
  state.guardian.stop();
});


const { Review, localFinding } = require('./review');
test('persistent manual review rejects a changed file and keeps failed moves pending', async t=>{
  const root = fs.mkdtempSync(path.join(os.tmpdir(),'paranoid-test-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const open=()=>new Review(path.join(root,'queue.json'),fs.writeFileSync);
  const file=path.join(root,'stub.pdf.exe');
  fs.writeFileSync(file,'harmless fixture');
  const first=await open().add(root,file,localFinding(file));
  assert.equal(first.id,open().list()[0].id);
  fs.writeFileSync(file,'changed');
  let moves=0;
  await assert.rejects(open().decide(first.id,true,()=>moves++),/changed/);
  assert.equal(moves,0);
  const updated=await open().add(root,file,localFinding(file));
  await assert.rejects(open().decide(updated.id,true,()=>{throw Error('trusted')}),/trusted/);
  assert.equal(open().list().length,1);
  await open().decide(updated.id,true,()=>moves++);
  assert.equal(moves,1);
  const last=await open().add(root,file,'sample');
  await open().decide(last.id,false,()=>moves++);
  assert.equal(moves,1);
  assert.deepEqual(open().list(),[]);
});
