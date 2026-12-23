import { useState } from "react";

// Round up in whole units, keeping zero on the axis for sparse SOC data.
export function countAxis(peak: number) {
  const intervals = peak <= 3 ? Math.max(1, peak) : 4;
  const raw = peak / intervals;
  const magnitude = 10 ** Math.floor(Math.log10(Math.max(1, raw)));
  const step = Math.ceil(([1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find(n => n * magnitude >= raw) ?? 10) * magnitude);
  return Array.from({length: intervals + 1}, (_, index) => step * (intervals - index));
}

export const severityLevels = ["critical", "high", "medium", "low"] as const;
type Severity = typeof severityLevels[number];
type Bucket = Record<Severity, number>;

export function SeverityMix({buckets}: {buckets: Bucket[]}) {
  const [focus, setFocus] = useState<Severity>();
  const totals = severityLevels.map(level => ({
    level, count: buckets.reduce((sum, bucket) => sum + bucket[level], 0),
  }));
  const total = totals.reduce((sum, item) => sum + item.count, 0);
  const value = totals.find(item => item.level === focus)?.count ?? total;
  const slices = totals.filter(item=>item.count>0).length;
  let offset = 0;
  return <figure className="severity-ring">
    <figcaption>Alert severity mix</figcaption>
    <svg viewBox="0 0 120 120" aria-hidden="true">
      <circle cx="60" cy="60" r="48" fill="none" stroke="var(--line)" strokeWidth="12"/>
      {totals.map(({level,count}) => {
        const start = offset;
        const length = total ? count / total * 100 : 0;
        offset += length;
        const gap = slices > 1 ? Math.min(0.65,length/4) : 0;
        return count > 0 && <circle key={level} className={level} cx="60" cy="60" r="48" fill="none"
          stroke="currentColor" opacity={focus && focus !== level ? .18 : 1}
          strokeWidth={focus === level ? 15 : 12} transform="rotate(-90 60 60)" pathLength="100"
          strokeDasharray={(length-gap)+" 100"} strokeDashoffset={-start-gap/2}/>;
      })}
      <text x="60" y="63" textAnchor="middle" fill="var(--text)" fontSize={value>9999 ? 14 : 23} fontWeight="650">{value.toLocaleString()}</text>
      <text x="60" y="78" textAnchor="middle" fill="var(--muted)" fontSize="10">{focus ? focus.toUpperCase() : "Alerts"}</text>
    </svg>
    <ul className="severity-mix-legend">
      {totals.map(({level,count}) => <li key={level}>
        <button type="button" aria-pressed={focus===level} onClick={()=>setFocus(focus===level ? undefined : level)}>
          <i className={"ring-key "+level}/><span>{level}</span><strong>{count.toLocaleString()}</strong>
          <small>{total ? (100*count/total).toFixed(0)+"%" : "—"}</small>
        </button>
      </li>)}
    </ul>
  </figure>;
}

export function Distribution({label,items}: {label:string; items:{name:string; count:number; color:string}[]}) {
  const total = items.reduce((sum,item)=>sum+item.count,0);
  return <figure className="distribution">
    <figcaption>{label}</figcaption>
    <div aria-hidden="true">{items.map(item=>item.count>0 &&
      <i key={item.name} style={{width:(100*item.count/total)+"%",background:item.color}}/>)}</div>
    <ul>{items.map(item=><li key={item.name}><i style={{background:item.color}}/>{item.name} <b>{item.count.toLocaleString()}</b></li>)}</ul>
  </figure>;
}
