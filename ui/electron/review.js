const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { isWithin } = require('./download-guardian');

async function fingerprint(file) {
  const st = await fs.promises.lstat(file);
  if (!st.isFile() || st.isSymbolicLink() || st.nlink !== 1 || path.relative(file, await fs.promises.realpath(file))) {
    throw Error('Refusing a link or non-regular file.');
  }
  const hash = crypto.createHash('sha256');
  for await (const chunk of fs.createReadStream(file)) hash.update(chunk);
  return hash.digest('hex');
}

function localFinding(file) {
  if (/[\u202a-\u202e\u2066-\u2069]/u.test(path.basename(file))) return 'Review directional controls in filename';
  if (/\.(pdf|docx?|xlsx?|txt|jpe?g|png|mp[34]|zip)\s*\.(exe|scr|com|bat|cmd|vbs|js|ps1|lnk|msi|hta)$/i.test(file))
    return 'Document or media name with executable extension';
}

class Review {
  constructor(file, write) { this.file = file; this.write = write; }
  list() {
    if (!fs.existsSync(this.file)) return [];
    const rows = JSON.parse(fs.readFileSync(this.file,'utf8'));
    if (!Array.isArray(rows)) throw Error('Unreadable review queue');
    return rows;
  }
  save(rows) { this.write(this.file, JSON.stringify(rows,null,2)); }
  async add(root, file, reason) {
    const base = fs.realpathSync(root);
    const target = path.resolve(file);
    if (path.relative(base,target) && (!fs.statSync(base).isDirectory() || !isWithin(base,target))) throw Error('Outside scan scope');
    const sha256 = await fingerprint(target);
    const row = { id: crypto.randomUUID(), path:target, sha256, reason, at:new Date().toISOString() };
    this.save([row,...this.list().filter(x=>x.path!==target)]);
    return row;
  }
  async decide(id, move, quarantine) {
    const row = this.list().find(x=>x.id===id);
    if (!row) throw Error('Refresh the review list.');
    if (move) {
      if (await fingerprint(row.path)!==row.sha256 || !this.list().some(x=>x.id===id)) throw Error('File changed. Rescan before moving.');
      await quarantine(row);
    }
    this.save(this.list().filter(x=>x.id!==id));
    return row;
  }
}
module.exports = {Review, localFinding};
