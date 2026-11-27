import { test } from "node:test";
import assert from "node:assert/strict";
import { connector } from "../../apps/web/src/app/cipher/connector.ts";

const target = { x: 400, y: 300, width: 700, height: 250 };
const panels = [
  { x: 450, y: 600, width: 330, height: 220 },
  { x: 450, y: 40, width: 330, height: 220 },
  { x: 30, y: 320, width: 330, height: 220 },
  { x: 1140, y: 320, width: 330, height: 220 },
  { x: 30, y: 600, width: 330, height: 220 },
  { x: 1140, y: 600, width: 330, height: 220 },
  { x: 30, y: 40, width: 330, height: 220 },
  { x: 1140, y: 40, width: 330, height: 220 },
];
test("guide connectors stay outside both the highlighted content and speech bubble", () => {
  for (const panel of panels) {
    const points = connector(panel, target).split(" ").map((pair) => pair.split(",").map(Number));
    for (let index = 1; index < points.length; index++) {
      const [ax, ay] = points[index - 1], [bx, by] = points[index];
      assert.ok(ax === bx || ay === by, "each segment has one direction");
      for (let step = 0; step <= 100; step++) {
        const x = ax + (bx - ax) * step / 100, y = ay + (by - ay) * step / 100;
        for (const rect of [panel, target]) assert.ok(!(x > rect.x && x < rect.x + rect.width && y > rect.y && y < rect.y + rect.height), "line must not cross content");
      }
    }
  }
});
test("a guide below a wide section connects to the bottom edge directly", () => {
  const points = connector(panels[0], target).split(" ").map((pair) => pair.split(",").map(Number));
  assert.equal(points.at(-1)[1], target.y + target.height + 5);
  assert.ok(points.every(([x]) => x === points[0][0]));
});
