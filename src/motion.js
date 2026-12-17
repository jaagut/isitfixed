// FLIP: measure sidebar rows before a re-render, then animate each row from its old place to its new one.
const SLIDE = { duration: 200, easing: 'ease-out' };
const running = new WeakMap();

const caseId = (row) => row.querySelector('[data-case]')?.dataset.case;
// Each list clips its rows, so a row that changes lists would slide in hidden: it fades in instead.
const listOf = (row) => row.closest?.('nav')?.id;

export function rowPositions(rows) {
  const positions = new Map();
  for (const row of rows) {
    const id = caseId(row);
    const { left, top, height } = row.getBoundingClientRect();
    if (id && height) positions.set(id, { left, top, list: listOf(row) });
  }
  return positions;
}

export function slideRows(rows, before, { fadeIn = true } = {}) {
  for (const row of rows) {
    const previous = running.get(row);
    // A running slide offsets the measured position; a running fade does not and may finish.
    if (previous?.slide) previous.animation.cancel();
    const { left, top, height } = row.getBoundingClientRect();
    if (!height) continue;
    const from = before.get(caseId(row));
    const slide = Boolean(from) && from.list === listOf(row);
    let frames;
    if (slide) {
      const dx = from.left - left,
        dy = from.top - top;
      if (Math.abs(dx) < 1 && Math.abs(dy) < 1) continue;
      frames = [{ transform: `translate(${dx}px, ${dy}px)` }, { transform: 'none' }];
    } else if (fadeIn) {
      frames = [{ opacity: 0 }, { opacity: 1 }];
    } else continue;
    previous?.animation.cancel();
    running.set(row, { animation: row.animate(frames, SLIDE), slide });
  }
}
