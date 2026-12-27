export type GraphPoint = { x: number; y: number };

export function constrainGraphPoint({x, y}: GraphPoint): GraphPoint {
  return {
    x: Math.max(10, Math.min(90, x)),
    y: Math.max(10, Math.min(90, y)),
  };
}

// The graph caps the number of visible nodes. A bounded relaxation pass
// settles the graph once per topology change rather than on every frame.
export function layoutEvidenceGraph(
  keys: string[],
  edges: { from: string; to: string }[],
  pins: ReadonlyMap<string, GraphPoint>,
): Map<string, GraphPoint> {
  const slots = new Map(keys.map((key, index) => [key, index]));
  const points = keys.map((key, index) => {
    const angle = index * Math.PI * (3 - Math.sqrt(5));
    const radius = index ? 10 + 23 * Math.sqrt(index / keys.length) : 0;
    return pins.get(key) ?? {x:50+Math.sin(angle)*radius, y:50+Math.cos(angle)*radius};
  });
  const fixed = keys.map((key, index) => index === 0 || pins.has(key));
  const links: [number, number][] = [];
  const seen = new Set<string>();
  for (const {from, to} of edges) {
    const left = slots.get(from);
    const right = slots.get(to);
    if (left === undefined || right === undefined || left === right) continue;
    const key = Math.min(left,right) + ":" + Math.max(left,right);
    if (seen.has(key)) continue;
    seen.add(key);
    links.push([left,right]);
  }

  for (let tick=0; tick<64; tick++) {
    const forces = points.map(({x,y}) => ({x:(50-x)*.012, y:(50-y)*.012}));
    for (let left=0; left<points.length; left++) {
      for (let right=left+1; right<points.length; right++) {
        let dx = points[left]!.x - points[right]!.x;
        const dy = points[left]!.y - points[right]!.y;
        if (!dx && !dy) dx = 1;
        const distance = Math.max(1, Math.hypot(dx,dy));
        const repulsion = Math.min(3, 280/(distance*distance))/distance;
        forces[left]!.x += dx*repulsion;
        forces[left]!.y += dy*repulsion;
        forces[right]!.x -= dx*repulsion;
        forces[right]!.y -= dy*repulsion;
      }
    }
    for (const [left,right] of links) {
      const dx = points[right]!.x - points[left]!.x;
      const dy = points[right]!.y - points[left]!.y;
      const distance = Math.max(1, Math.hypot(dx,dy));
      const attraction = .075*(distance-24)/distance;
      forces[left]!.x += dx*attraction;
      forces[left]!.y += dy*attraction;
      forces[right]!.x -= dx*attraction;
      forces[right]!.y -= dy*attraction;
    }
    const step = .9*(1-tick/64)+.08;
    for (let index=0; index<points.length; index++) {
      if (fixed[index]) continue;
      const point = points[index]!;
      const force = forces[index]!;
      points[index] = constrainGraphPoint({x:point.x+force.x*step, y:point.y+force.y*step});
    }
  }
  return new Map(keys.map((key,index) => [key,points[index]!]));
}
