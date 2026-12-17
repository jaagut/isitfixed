import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rowPositions, slideRows } from '../src/motion.js';

function row(id, top, height = 40, list = 'case-list') {
  const r = { id, top, height, list, animations: [] };
  r.querySelector = () => ({ dataset: { case: id } });
  r.closest = () => ({ id: r.list });
  r.getBoundingClientRect = () => ({ left: 0, top: r.top, height: r.height });
  r.animate = (frames) => {
    const animation = { frames, cancelled: false, cancel: () => (animation.cancelled = true) };
    r.animations.push(animation);
    return animation;
  };
  return r;
}

test('slideRows moves rows from their previous place and fades in new ones', () => {
  const a = row('CVE-2024-0001', 0),
    b = row('CVE-2024-0002', 40);
  const before = rowPositions([a, b]);
  const added = row('CVE-2024-0003', 0);
  a.top = 40;
  b.top = 80;
  slideRows([added, a, b], before);
  assert.deepEqual(added.animations[0].frames, [{ opacity: 0 }, { opacity: 1 }]);
  assert.equal(a.animations[0].frames[0].transform, 'translate(0px, -40px)');
  assert.equal(b.animations[0].frames[0].transform, 'translate(0px, -40px)');
});

test('slideRows leaves unmoved and hidden rows alone and skips fades on request', () => {
  const still = row('CVE-2024-0001', 0),
    hidden = row('CVE-2024-0002', 40);
  const before = rowPositions([still, hidden]);
  hidden.height = 0;
  const added = row('CVE-2024-0003', 80);
  slideRows([still, hidden, added], before, { fadeIn: false });
  assert.deepEqual(
    [still, hidden, added].map((r) => r.animations.length),
    [0, 0, 0],
  );
});

test('slideRows cancels a running slide before measuring again', () => {
  const a = row('CVE-2024-0001', 0);
  let before = rowPositions([a]);
  a.top = 40;
  slideRows([a], before);
  before = rowPositions([a]);
  a.top = 80;
  slideRows([a], before);
  assert.equal(a.animations[0].cancelled, true);
  assert.equal(a.animations.length, 2);
});

test('slideRows lets a fade finish when the next render does not move the row', () => {
  const added = row('CVE-2024-0001', 0);
  slideRows([added], new Map());
  slideRows([added], rowPositions([added]));
  assert.equal(added.animations.length, 1);
  assert.equal(added.animations[0].cancelled, false);
});

test('slideRows fades in a row that moved to the other list', () => {
  const a = row('CVE-2024-0001', 0);
  const before = rowPositions([a]);
  a.top = 300;
  a.list = 'archived-list';
  slideRows([a], before);
  assert.deepEqual(a.animations[0].frames, [{ opacity: 0 }, { opacity: 1 }]);
});
