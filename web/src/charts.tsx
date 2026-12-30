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
          <i className={"ring-key "+level}/><span>{level}</span>
          <span className={"mix-track "+level} aria-hidden="true"><i style={{width:(total ? 100*count/total : 0)+"%"}}/></span>
          <strong>{count.toLocaleString()}</strong>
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

// Horizontal tangents at bucket centers keep each segment within its two values.
export function trendPath(values: number[], peak: number) {
  const width = 1000 / values.length;
  const y = (i: number) => 100 - (values[i] ?? 0) / peak * 100;
  return values.map((_, i) => {
    const x = i * width;
    const end = (i + .5) * width + " " + y(i);
    return i ? "C" + x + " " + y(i - 1) + " " + x + " " + y(i) + " " + end : "M" + end;
  }).join(" ");
}

type Metric = {name:string; count:number; color:string};

// Each lane uses the same denominator, including on partial result pages.
export function Comparison({label,items}: {label:string;items:Metric[]}) {
  const total=items.reduce((sum,item)=>sum+item.count,0);
  if(!total) return null;
  return <figure className="metric-lanes" aria-label={label}>
    {items.map(({name,count,color})=><div key={name}>
      <span>{name}</span><b>{count.toLocaleString()}</b>
      <i aria-hidden="true"><i style={{width:100*count/total+"%",background:color}}/></i>
    </div>)}
  </figure>;
}

export function EvidenceGauge({covered,total}:{covered:number;total:number}) {
  const ratio=total ? covered/total : 0;
  return <figure className="evidence-gauge">
    <svg viewBox="0 0 120 70" aria-hidden="true">
      <path d="M10 60 A50 50 0 0 1 110 60" fill="none" stroke="var(--line)" strokeWidth="10"/>
      <path d="M10 60 A50 50 0 0 1 110 60" fill="none" stroke="var(--series-events)" strokeWidth="10"
        pathLength="100" strokeDasharray={ratio*100+" 100"}/>
      <text x="60" y="57" textAnchor="middle" fill="var(--text)" fontSize="19" fontWeight="600">
        {total ? Math.floor(ratio*100)+"%" : "—"}
      </text>
    </svg>
    <figcaption><strong>Evidence availability by control</strong>
      <span>With evidence <b>{covered}</b> · No records <b>{total-covered}</b></span>
    </figcaption>
  </figure>;
}

// Segments use the actual source counts. Poll failures can overlap freshness
// categories, so they stay outside this partition.
export function Freshness({recent,stale,waiting,label}:{
  recent:number; stale:number; waiting:number; label:string;
}) {
  const total=recent+stale+waiting;
  const groups=[
    {name:"Recent",value:recent,start:0,color:"var(--healthy)"},
    {name:"Stale",value:stale,start:recent,color:"var(--sev-high)"},
    {name:"Waiting",value:waiting,start:recent+stale,color:"var(--muted)"}
  ];
  return <figure className="freshness">
    <figcaption>{label}</figcaption>
    <svg viewBox="0 0 104 104" aria-hidden="true">
      <circle cx="52" cy="52" r="44" fill="none" stroke="var(--line)" strokeWidth="9"/>
      {groups.map(g=>g.value>0 && <circle key={g.name} cx="52" cy="52" r="44" fill="none"
        stroke={g.color} strokeWidth="9" pathLength="100" transform="rotate(-90 52 52)"
        strokeDasharray={100*g.value/total+" 100"} strokeDashoffset={-100*g.start/total}/>)}
      <text x="52" y="53" fontWeight="650" fontSize={total>9999?14:22} fill="var(--text)" textAnchor="middle">{total.toLocaleString()}</text>
      <text x="52" y="68" fontSize="10" fill="var(--muted)" textAnchor="middle">Sources</text>
    </svg>
    <div>{groups.map(g=><span key={g.name}><i style={{background:g.color}}/>{g.name}<b>{g.value}</b></span>)}</div>
  </figure>;
}

export function ReceiptAge({checked,received,limit}:{checked:string;received:string;limit:number}) {
  const minutes=Math.max(0,(Date.parse(checked)-Date.parse(received))/60000);
  if (!Number.isFinite(minutes) || limit<=0) return null;
  const age=minutes<1?"<1 min":minutes<60?Math.floor(minutes)+" min":(minutes/60).toFixed(1)+" h";
  return <figure className="receipt-age">
    <figcaption>Last receipt <b>{age} ago</b></figcaption>
    <div aria-hidden="true"><i style={{width:Math.min(100,minutes/limit*100)+"%",
      background:minutes>=limit?"var(--sev-high)":"var(--healthy)"}}/></div>
    <small>Stale after {limit} min</small>
  </figure>;
}

// A compact activity histogram. Equal timestamps share one bin.
export function ActivityBins({events,linked,select}:{
  events:{key:string;event_time?:number}[]; linked:Set<string>; select:(key:string)=>void;
}) {
  const dated=events.flatMap(e=>e.event_time==null?[]:[{time:e.event_time,key:e.key}]);
  if(dated.length<2) return null;
  const start=dated[0]!.time, end=dated[dated.length-1]!.time;
  const bins=Array.from({length:start===end?1:16},()=>({keys:[] as string[],direct:0}));
  for(const event of dated){
    const bin=bins[Math.min(bins.length-1,Math.floor((event.time-start)*bins.length/Math.max(1,end-start)))]!;
    bin.keys.push(event.key);
    if(linked.has(event.key))bin.direct++;
  }
  const peak=Math.max(...bins.map(b=>b.keys.length));
  const clock=(time:number)=>new Date(time).toISOString().slice(11,19);
  return <figure className="activity-bins">
    <figcaption><span>Linked</span><span>Related</span><small>Peak {peak} · UTC</small></figcaption>
    <div>{bins.map(({keys,direct},i)=>{
      const label=clock(start+(end-start)*i/bins.length)+" UTC · "+direct+" linked, "+(keys.length-direct)+" related";
      return <button key={i} type="button" title={label} disabled={!keys.length}
        aria-label={label+" · Inspect first event"} onClick={()=>select(keys[0]!)}>
        <i style={{height:100*(keys.length-direct)/peak+"%"}}/><i style={{height:100*direct/peak+"%"}}/>
      </button>;
    })}</div>
    <footer>{clock(start)}<span>{clock(end)}</span></footer>
  </figure>;
}

export function UsageCard({name,used,limit}:{name:string;used:number;limit:number}) {
  return <div className="usage-card">
    <span>{name}</span><b>{used.toLocaleString()}</b>
    {limit>0 ? <>
      <progress value={Math.min(used,limit)} max={limit} aria-label={name}/>
      <small>{(100*used/limit).toLocaleString(undefined,{maximumFractionDigits:1})}% of {limit.toLocaleString()}</small>
    </> : <small>No daily limit</small>}
  </div>;
}

// Keep lag and detection delay on independent axes. Dropouts are blank,
// and a negative ingestion lag remains visible below the zero line.
export function compactDuration(seconds: number, digits = 1) {
  const magnitude = Math.abs(seconds);
  if (magnitude < 60) return seconds.toFixed(digits) + " s";
  if (magnitude < 3600) return (seconds / 60).toFixed(digits) + " min";
  if (magnitude < 86400) return (seconds / 3600).toFixed(digits) + " h";
  return (seconds / 86400).toFixed(digits) + " d";
}

export function bucketTime(timestamp: string) {
  return timestamp.slice(5, 16).replace("T", " ");
}

export function BucketTimeAxis({buckets}:{buckets:{starts_at:string}[]}) {
  const first=buckets[0], last=buckets.at(-1);
  if (!first || !last) return null;
  return <div className="analytics-time-axis" aria-hidden="true"><span>{bucketTime(first.starts_at)}</span><span>{bucketTime(last.starts_at)} UTC</span></div>;
}

export function DelayPlots({buckets}:{buckets:{
  starts_at:string; ingestion_lag_seconds?:number; detection_delay_seconds?:number;
}[]}) {
  return <div className="delay-plots">
    {(["ingestion_lag_seconds","detection_delay_seconds"] as const).map(field=>{
      const samples=buckets.flatMap(b=>b[field]===undefined?[]:[b[field]]);
      const low=Math.min(0,...samples);
      const observedHigh=Math.max(0,...samples);
      const high=observedHigh===low ? low+1 : observedHigh;
      const scale=(n:number)=>100*(n-low)/(high-low);
      const format=(n:number)=>compactDuration(n,2);
      return <figure key={field}>
        <figcaption>{field==="ingestion_lag_seconds"?"Mean ingestion lag":"Mean detection delay"}</figcaption>
        {samples.length ? <>
          <div className="analytics-chart" aria-hidden="true">
            <div className="analytics-ticks">
              {[high,(high+low)/2,low].map(level=><span key={level}>{format(level)}</span>)}
            </div>
            <div className="delay-stems">
              <i className="delay-zero" style={{bottom:scale(0)+"%"}}/>
              {buckets.map(bucket=>{
                const value=bucket[field];
                return <span key={bucket.starts_at}>{value!==undefined && <>
                  <i style={{bottom:scale(Math.min(0,value))+"%",height:Math.abs(scale(value)-scale(0))+"%"}}/>
                  <b title={bucketTime(bucket.starts_at)+" UTC · "+format(value)} style={{bottom:scale(value)+"%"}}/>
                </>}</span>;
              })}
            </div>
            <BucketTimeAxis buckets={buckets}/>
          </div>
          <small>{samples.length} of {buckets.length} buckets measured · Missing samples leave gaps</small>
        </> : <small>No measurements in this period</small>}
      </figure>;
    })}
  </div>;
}
