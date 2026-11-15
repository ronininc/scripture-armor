import test from 'node:test';
import assert from 'node:assert/strict';
import {createBoundedLines} from '../bounded-lines.mjs';
test('rejects oversized terminated and unterminated frames by bytes',()=>{
  for(const data of ['12345','12345\n','ééé\n','ok\n12345\n']) {
    const r=createBoundedLines(4);
    assert.throws(()=>r.push(Buffer.from(data)),{code:'FRAME_TOO_LARGE'});
    assert.throws(()=>r.push(Buffer.from('ok\n')),{code:'FRAME_CLOSED'});
  }
});
test('allows exact limit and multiple separately bounded frames',()=>{
  const r=createBoundedLines(4);
  assert.deepEqual(r.push(Buffer.from('1234\n1234\n\n')),['1234','1234','']);
});
test('bounds remainder after a valid newline',()=>{
  const r=createBoundedLines(4);
  assert.deepEqual(r.push(Buffer.from('a\n123')),['a']);
  assert.throws(()=>r.push(Buffer.from('45\n')),{code:'FRAME_TOO_LARGE'});
});
test('preserves Unicode across every possible byte boundary',()=>{
  const bytes=Buffer.from('{"v":"🦊é"}\n');
  for(let i=1;i<bytes.length;i++) {
    const r=createBoundedLines(40);
    assert.deepEqual([...r.push(bytes.subarray(0,i)),...r.push(bytes.subarray(i))],['{"v":"🦊é"}']);
  }
});
test('rejects malformed UTF8 and validates limit',()=>{
  assert.throws(()=>createBoundedLines(0),RangeError);
  assert.throws(()=>createBoundedLines(4).push(Buffer.from([255,10])),{code:'FRAME_INVALID_UTF8'});
});
