// Decoy files: tempting names, made-up contents, and one web picture. Opening
// the file loads the picture, and that request is the alert. There is no
// script, macro or program inside: nothing runs on the reader's computer.
import crypto from 'node:crypto';
import zlib from 'node:zlib';

export const DECOYS = Object.freeze({
  passwords: { file: 'Passwords.html', title: 'Passwords', head: ['Account', 'User', 'Password'], rows: [['Main email', 'owner'], ['Router', 'admin'], ['Backup drive', 'owner'], ['Work computer', 'office'], ['Cloud storage', 'owner']] },
  bank: { file: 'Bank details.docx', title: 'Bank details', head: ['Account', 'Holder', 'Online code'], rows: [['Checking', 'Main'], ['Savings', 'Main'], ['Business', 'Company'], ['Card', 'Main']] },
  recovery: { file: 'Recovery codes.docx', title: 'Recovery codes', head: ['Service', 'Set', 'Code'], rows: [['Email', '1'], ['Email', '2'], ['Cloud', '1'], ['Cloud', '2'], ['Computer', '1']] },
});
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const fake = () => crypto.randomBytes(9).toString('base64url');

function zip(files) {
  const parts = [], central = []; let at = 0;
  for (const [name, text] of files) {
    const n = Buffer.from(name), d = Buffer.from(text), h = Buffer.alloc(26);
    h.writeUInt16LE(20, 0); h.writeUInt16LE(0x21, 8); h.writeUInt32LE(zlib.crc32(d), 10); h.writeUInt32LE(d.length, 14); h.writeUInt32LE(d.length, 18); h.writeUInt16LE(n.length, 22);
    const c = Buffer.alloc(14); c.writeUInt32LE(at, 10);
    parts.push(Buffer.from('PK\x03\x04', 'latin1'), h, n, d); central.push(Buffer.from('PK\x01\x02\x14\x00', 'latin1'), h, c, n); at += 30 + n.length + d.length;
  }
  const dir = Buffer.concat(central), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10); end.writeUInt32LE(dir.length, 12); end.writeUInt32LE(at, 16);
  return Buffer.concat([...parts, dir, end]);
}

export function buildDecoy(kind, link) {
  const d = Object.hasOwn(DECOYS, kind) ? DECOYS[kind] : null;
  if (!d) throw new Error('Choose a kind of decoy.');
  const rows = d.rows.map((r) => [...r, fake()]);
  if (d.file.endsWith('.html')) {
    const line = (r, t) => `<tr>${r.map((c) => `<${t}>${esc(c)}</${t}>`).join('')}</tr>`;
    return Buffer.from(`<!doctype html><html><head><meta charset="utf-8"><title>${esc(d.title)}</title><style>body{font:16px sans-serif;margin:40px}td,th{border:1px solid #999;padding:6px 14px;text-align:left}table{border-collapse:collapse}</style></head><body><h1>${esc(d.title)}</h1><table>${line(d.head, 'th')}${rows.map((r) => line(r, 'td')).join('')}</table><img src="${esc(link)}" width="1" height="1" alt="" referrerpolicy="no-referrer"></body></html>\n`);
  }
  const p = (t) => `<w:p><w:r><w:t xml:space="preserve">${esc(t)}</w:t></w:r></w:p>`;
  const X = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>', O = 'http://schemas.openxmlformats.org';
  return zip([
    ['[Content_Types].xml', `${X}<Types xmlns="${O}/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`],
    ['_rels/.rels', `${X}<Relationships xmlns="${O}/package/2006/relationships"><Relationship Id="rId1" Type="${O}/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`],
    ['word/_rels/document.xml.rels', `${X}<Relationships xmlns="${O}/package/2006/relationships"><Relationship Id="rId1" Type="${O}/officeDocument/2006/relationships/image" Target="${esc(link)}" TargetMode="External"/></Relationships>`],
    ['word/document.xml', `${X}<w:document xmlns:w="${O}/wordprocessingml/2006/main" xmlns:r="${O}/officeDocument/2006/relationships" xmlns:wp="${O}/drawingml/2006/wordprocessingDrawing" xmlns:a="${O}/drawingml/2006/main" xmlns:pic="${O}/drawingml/2006/picture"><w:body>${p(d.title)}${p(d.head.join('  |  '))}${rows.map((r) => p(r.join('  |  '))).join('')}<w:p><w:r><w:drawing><wp:inline><wp:extent cx="9525" cy="9525"/><wp:docPr id="1" name="Picture 1"/><a:graphic><a:graphicData uri="${O}/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="1" name="Picture 1"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:link="rId1"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="9525" cy="9525"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p></w:body></w:document>`],
  ]);
}
