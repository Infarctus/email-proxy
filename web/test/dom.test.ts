import { test } from 'node:test';
import assert from 'node:assert/strict';
import { esc } from '../src/dom';

test('esc escapes every HTML metacharacter', () => {
  assert.equal(
    esc(`<script>"x" & 'y'</script>`),
    '&lt;script&gt;&quot;x&quot; &amp; &#39;y&#39;&lt;/script&gt;',
  );
});

test('esc stringifies nullish and primitive values', () => {
  assert.equal(esc(null), '');
  assert.equal(esc(undefined), '');
  assert.equal(esc(42), '42');
  assert.equal(esc(false), 'false');
});
