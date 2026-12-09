import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

test('style.css uses color literals only in design tokens', () => {
  const css = readFileSync(new URL('../style.css', import.meta.url), 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/--[\w-]+\s*:[^;]*;/g, '');
  const literals = css.match(/[\w-]+\s*:[^;{}]*(?:#[0-9a-f]{3,8}\b|\b(?:rgba?|hsla?)\()[^;{}]*;/gi) ?? [];
  assert.deepEqual(literals, []);
});
