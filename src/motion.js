// FLIP: measure sidebar rows before a re-render, then animate each row from its old place to its new one.
const SLIDE = { duration: 200, easing: 'ease-out' };
const running = new WeakMap();

const caseId = (row) => row.querySelector('[data-case]')?.dataset.case;

export function rowPositions(rows) {
  const positions = new Map();
  for (const row of rows) {
    const id = caseId(row);
    const { left, top, height } = row.getBoundingClientRect();
    if (id && height) positions.set(id, { left, top });
  }
  return positions;
}

export function slideRows(rows, before, { fadeIn = true } = {}) {
  for (const row of rows) {
    running.get(row)?.cancel();
    const { left, top, height } = row.getBoundingClientRect();
    if (!height) continue;
    const from = before.get(caseId(row));
    let frames;
    if (from) {
      const dx = from.left - left,
        dy = from.top - top;
      if (Math.abs(dx) < 1 && Math.abs(dy) < 1) continue;
      frames = [{ transform: `translate(${dx}px, ${dy}px)` }, { transform: 'none' }];
    } else if (fadeIn) {
      frames = [{ opacity: 0 }, { opacity: 1 }];
    } else continue;
    running.set(row, row.animate(frames, SLIDE));
  }
}
