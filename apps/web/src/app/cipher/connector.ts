type Box = { x: number; y: number; width: number; height: number };
const clamp = (value: number, low: number, high: number) => Math.max(low, Math.min(value, high));

export function connector(panel: Box, target: Box): string {
  const px = panel.x + panel.width / 2, py = panel.y + panel.height / 2;
  const tx = target.x + target.width / 2, ty = target.y + target.height / 2;
  const horizontalGap = Math.max(target.x - panel.x - panel.width, panel.x - target.x - target.width);
  const verticalGap = Math.max(target.y - panel.y - panel.height, panel.y - target.y - target.height);
  if (verticalGap >= 0 && (horizontalGap < 0 || verticalGap < horizontalGap)) {
    const sharedLeft = Math.max(panel.x + 16, target.x + 6);
    const sharedRight = Math.min(panel.x + panel.width - 16, target.x + target.width - 6);
    const sx = sharedLeft <= sharedRight ? clamp(tx, sharedLeft, sharedRight) : clamp(tx, panel.x + 16, panel.x + panel.width - 16);
    const ex = clamp(sx, target.x, target.x + target.width);
    const sy = py < ty ? panel.y + panel.height : panel.y;
    const ey = py < ty ? target.y - 5 : target.y + target.height + 5;
    const middle = (sy + ey) / 2;
    return `${sx},${sy} ${sx},${middle} ${ex},${middle} ${ex},${ey}`;
  }
  const sharedTop = Math.max(panel.y + 16, target.y + 6);
  const sharedBottom = Math.min(panel.y + panel.height - 16, target.y + target.height - 6);
  const sy = sharedTop <= sharedBottom ? clamp(ty, sharedTop, sharedBottom) : clamp(ty, panel.y + 16, panel.y + panel.height - 16);
  const ey = clamp(sy, target.y, target.y + target.height);
  const sx = px < tx ? panel.x + panel.width : panel.x;
  const ex = px < tx ? target.x - 5 : target.x + target.width + 5;
  const middle = (sx + ex) / 2;
  return `${sx},${sy} ${middle},${sy} ${middle},${ey} ${ex},${ey}`;
}
