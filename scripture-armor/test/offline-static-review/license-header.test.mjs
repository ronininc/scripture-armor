import assert from 'node:assert/strict';
import test from 'node:test';
import {
  parseLegacyWorkerResult,parseLicenseHeaderWorkerResult,parsePngWorkerResult,reviewUploadedFile,
} from '../../offline-static-review/sandbox-review.mjs';

const mode = 'license-header-v1';
const schema = 'scripture-armor.license-header-review/1';
const check = (text,name='LICENSE') => reviewUploadedFile(Buffer.from(text),name,{mode});

test('Seatbelt inventory returns exactly a fixed opening-header token without raw data', async () => {
  for (const [name, text, header] of [
    ['LICENSE','\ufeff\nMIT License\nsynthetic-content-canary','MIT'],
    ['LICENCE.txt','\r\nApache License\r\nVersion 2.0, January 2004\r\nsynthetic-content-canary','Apache-2.0'],
    ['COPYING.md','SPDX-License-Identifier: AGPL-3.0-only\nsynthetic-content-canary','AGPL-3.0-only'],
    ['LICENSE.md','Mozilla Public License Version 2.0\nsynthetic-content-canary','MPL-2.0'],
  ]) {
    const result=await check(text,name);
    assert.deepEqual(result,{schema,header});
    assert.equal(JSON.stringify(result).includes('canary'),false);
  }
});

test('merely mentioning a license, an ambiguous header, or a compound license stays unknown', async () => {
  for (const text of [
    'a note citing the MIT License',
    'synthetic-readme\nMIT License',
    'Apache License\nVersion 1.0',
    'GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007',
    'SPDX-License-Identifier: MIT OR Apache-2.0',
    'SPDX-License-Identifier: GPL-3.0-or-later',
    'All rights reserved. This mentions MIT License.',
    'a'.repeat(20*1024),
  ]) assert.deepEqual(await check(text),{schema,header:'unknown'});
});

test('only exact leaf names and bounded UTF-8 text enter the opt-in worker', async () => {
  for (const name of ['dir/LICENSE','../LICENSE','/LICENSE','dir\\LICENSE','license','LICENSE.json','COPYRIGHT','COPYING.md.tmp'])
    await assert.rejects(check('MIT License',name),/no review receipt/);
  for (const bytes of [Buffer.from([0xff,0xfe]),Buffer.from('MIT License\0tail'),Buffer.alloc(20*1024+1,65)])
    await assert.rejects(reviewUploadedFile(bytes,'LICENSE',{mode}),/no review receipt/);
  await assert.rejects(reviewUploadedFile(Buffer.from('MIT License'),'LICENSE',{mode:'license-header-v2'}));
  const regular = await reviewUploadedFile(Buffer.from('MIT License\ndebug=true\n'),'LICENSE');
  assert.equal(regular.schema,'scripture-armor.file-review/1');
  assert.deepEqual(regular.findings,[{rule:'DEBUG_ENABLED',line:2}]);
  assert.equal(Object.hasOwn(regular,'header'),false);
});

test('worker protocols reject legacy, PNG, unknown mode and any extra metadata field', () => {
  const receipt = {mode,header:'MIT'};
  const text = JSON.stringify(receipt);
  assert.deepEqual(parseLicenseHeaderWorkerResult(text),{schema,header:'MIT'});
  for (const bad of [null, [], {...receipt,mode:'auto'}, {...receipt,header:'URL_CANARY'},
    {...receipt,source:'name-canary'}, {...receipt,redistributable:true},
    {mode:'png-structure-v1',reason:'png_chunk_framing_only',findings:[]},
    {reason:'narrow_static_checks_only',findings:[],moreFindings:false}])
    assert.throws(() => parseLicenseHeaderWorkerResult(JSON.stringify(bad)));
  assert.throws(() => parseLicenseHeaderWorkerResult('{'));
  assert.throws(() => parseLegacyWorkerResult(text,false),/no review receipt/);
  assert.throws(() => parsePngWorkerResult(text,100),/no review receipt/);
});
